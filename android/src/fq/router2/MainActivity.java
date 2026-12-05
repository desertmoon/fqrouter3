package fq.router2;

import android.app.*;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.preference.PreferenceManager;
import android.view.*;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;
import fq.router2.feedback.*;
import fq.router2.life_cycle.*;
import fq.router2.utils.*;

import java.io.File;
import java.lang.reflect.Method;


public class MainActivity extends Activity implements
        LaunchedIntent.Handler,
        UpdateFoundIntent.Handler,
        ExitedIntent.Handler,
        DownloadingIntent.Handler,
        DownloadedIntent.Handler,
        DownloadFailedIntent.Handler,
        HandleFatalErrorIntent.Handler,
        DnsPollutedIntent.Handler,
        HandleAlertIntent.Handler,
        ExitingIntent.Handler,
        LaunchingIntent.Handler, SocksVpnConnectedIntent.Handler {

    public final static int SHOW_AS_ACTION_IF_ROOM = 1;
    private final static int ITEM_ID_EXIT = 1;
    private final static int ITEM_ID_REPORT_ERROR = 2;
    private final static int ITEM_ID_SETTINGS = 3;
    private final static int ITEM_ID_UPGRADE_MANUALLY = 4;
    private final static int ITEM_ID_CLEAN_DNS = 5;
    private final static int ITEM_ID_ABOUT = 6;
    private final static int ITEM_ID_OPEN_FULL_GOOGLE_PLAY = 7;
    private final static int ITEM_ID_TOGGLE = 8;
    private final static int ASK_VPN_PERMISSION = 1;
    public static boolean isReady;
    /**
     * Mirrors "the manager answered /ping at least once". Only consulted in root mode, where the
     * tunnel is not used and {@link SocksVpnService#isRunning()} therefore cannot tell us anything.
     */
    private boolean managerAlive;
    private boolean launchHandled;
    private int webViewProgress;
    private Handler handler = new Handler();
    private String upgradeUrl;
    private boolean downloaded;
    private static boolean dnsPollutionAcked = false;

    private final static int ASK_POST_NOTIFICATIONS = 2;

    static {
        IOUtils.createCommonDirs();
    }

    private GestureDetector gestureDetector;
    private String shareUrl;


    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LogUtils.i("MainActivity.onCreate");
        setContentView(R.layout.main);
        PreferenceManager.setDefaultValues(this, R.xml.preferences, true);
        setTitle("fqrouter " + LaunchService.getMyVersion(this));
        LaunchedIntent.register(this);
        LaunchingIntent.register(this);
        UpdateFoundIntent.register(this);
        ExitedIntent.register(this);
        DownloadingIntent.register(this);
        DownloadedIntent.register(this);
        DownloadFailedIntent.register(this);
        HandleFatalErrorIntent.register(this);
        DnsPollutedIntent.register(this);
        HandleAlertIntent.register(this);
        ExitingIntent.register(this);
        SocksVpnConnectedIntent.register(this);
        gestureDetector = new GestureDetector(this, new MyGestureDetector());
        Button startButton = (Button) findViewById(R.id.startButton);
        startButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                toggleService();
            }
        });
        Button fullPowerButton = (Button) findViewById(R.id.fullPowerButton);
        fullPowerButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                if (Build.VERSION.SDK_INT < 14) {
                    Uri uri = Uri.parse("http://127.0.0.1:" + ConfigUtils.getHttpManagerPort());
                    startActivity(new Intent(Intent.ACTION_VIEW, uri));
                } else {
                    showWebView();
                }
            }
        });
        if (isReady) {
            onReady();
            showWebView();
        } else {
            LaunchService.execute(this);
            watchLaunchProgress();
        }
        askPostNotifications();
    }

    /**
     * Android 13 introduced a runtime permission for notifications; without it the status
     * notification is silently dropped. Ask once, on first launch.
     */
    /**
     * The launch happens on a background thread inside LaunchService and reports back with a
     * broadcast. On some devices those broadcasts are enqueued but never dispatched, which left
     * the activity stuck on the splash screen ("VPN启动中") with a working tunnel behind it.
     * Polling real state is deterministic, so use it as the fallback and keep broadcasts as the
     * fast path.
     *
     * The poll must not run on the UI thread: probing the process table spawns a shell, and doing
     * that from a Handler froze the activity.
     */
    private void watchLaunchProgress() {
        final String pingUrl = "http://127.0.0.1:" + ConfigUtils.getHttpManagerPort() + "/ping";
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                final boolean rooted = ShellUtils.checkRooted();
                boolean vpnRequested = false;
                for (int i = 0; i < 180; i++) {
                    if (isReady || isFinishing()) {
                        return;
                    }
                    if (rooted) {
                        if (pong(pingUrl)) {
                            ready(!rooted, "manager answered after " + i + "s");
                            return;
                        }
                    } else if (LaunchService.isVpnRunning(MainActivity.this)) {
                        ready(true, "vpn is running after " + i + "s");
                        return;
                    } else if (!vpnRequested && pong(pingUrl)) {
                        // The manager is up, so ask for the VPN consent now. SocksVpnConnectedIntent
                        // is a broadcast too, hence keep polling for the tunnel below.
                        vpnRequested = true;
                        LogUtils.i("watchLaunchProgress: manager is up, starting vpn");
                        handler.post(new Runnable() {
                            @Override
                            public void run() {
                                if (!isReady && !launchHandled) {
                                    onLaunched(true);
                                }
                            }
                        });
                    }
                    try {
                        Thread.sleep(1000);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                LogUtils.i("watchLaunchProgress: gave up waiting for the manager");
            }
        }, "launch-watch");
        thread.setDaemon(true);
        thread.start();
    }

    private boolean pong(String pingUrl) {
        try {
            String content = HttpUtils.get(pingUrl);
            return content != null && content.contains("PONG");
        } catch (Exception e) {
            return false;
        }
    }

    private void ready(final boolean isVpnMode, final String reason) {
        LogUtils.i("watchLaunchProgress: " + reason);
        handler.post(new Runnable() {
            @Override
            public void run() {
                if (isReady) {
                    return;
                }
                if (!launchHandled) {
                    launchHandled = true;
                    onLaunched(isVpnMode);
                } else {
                    onReady();
                    showWebView();
                }
            }
        });
    }

    private void askPostNotifications() {
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }
        if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED) {
            return;
        }
        requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                ASK_POST_NOTIFICATIONS);
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        this.gestureDetector.onTouchEvent(event);
        return super.onTouchEvent(event);
    }

    @Override
    public void onStart() {
        super.onStart();
    }

    @Override
    public void onStop() {
        super.onStop();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (isReady) {
            WebView webView = (WebView) findViewById(R.id.webView);
            webView.loadUrl("javascript:onPause()");
            android.webkit.CookieManager.getInstance().flush();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (isReady) {
            CheckDnsPollutionService.execute(this);
            WebView webView = (WebView) findViewById(R.id.webView);
            webView.loadUrl("javascript:onResume()");
            showWebView();
        }
    }

    private void loadWebView() {
        if (Build.VERSION.SDK_INT < 14) {
            return;
        }
        WebView webView = (WebView) findViewById(R.id.webView);
        // A WebView that is GONE never gets a surface, so its renderer is never spawned and
        // the page stalls at progress 10. Make it visible before the first load.
        if (webView.getVisibility() != View.VISIBLE) {
            webView.setVisibility(View.VISIBLE);
        }
        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setDomStorageEnabled(true);
        webView.getSettings().setCacheMode(android.webkit.WebSettings.LOAD_NO_CACHE);
        LogUtils.i("webview package: " + WebView.getCurrentWebViewPackage());
        LogUtils.i("webview user agent: " + webView.getSettings().getUserAgentString());
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                if (url != null && url.startsWith("http://127.0.0.1")) {
                    return false;
                }
                LogUtils.i("url: " + url);
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                } catch (Exception e) {
                    LogUtils.e("failed to open " + url, e);
                }
                return true;
            }

            @Override
            public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
                LogUtils.i("onPageStarted: " + url);
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                LogUtils.i("onPageFinished: " + url + ", progress=" + view.getProgress());
            }

            @Override
            public void onReceivedError(WebView view, int errorCode, String description, String failingUrl) {
                LogUtils.e("onReceivedError: " + errorCode + " " + description + " " + failingUrl);
            }

            @Override
            public void onReceivedHttpError(WebView view, android.webkit.WebResourceRequest request,
                                            android.webkit.WebResourceResponse errorResponse) {
                LogUtils.e("onReceivedHttpError: " + request.getUrl() + " " + errorResponse.getStatusCode());
            }

            @Override
            public boolean onRenderProcessGone(WebView view, android.webkit.RenderProcessGoneDetail detail) {
                LogUtils.e("onRenderProcessGone: didCrash=" + detail.didCrash() + " rendererPriority="
                        + detail.rendererPriorityAtExit());
                return true;
            }
        });
        webView.setWebChromeClient(new android.webkit.WebChromeClient() {
            @Override
            public boolean onConsoleMessage(android.webkit.ConsoleMessage message) {
                LogUtils.i("console: " + message.messageLevel() + " " + message.message()
                        + " @" + message.lineNumber());
                return true;
            }

            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                webViewProgress = newProgress;
                LogUtils.i("progress: " + newProgress);
            }
        });
        final String homeUrl = "http://127.0.0.1:" + ConfigUtils.getHttpManagerPort() + "/home";
        // A WebView that has never been laid out has no surface yet, and Chromium refuses to spawn
        // its renderer for it: the load then sits at progress 10 forever. Post the load so it runs
        // after the first layout pass, and keep a watchdog that reloads if the page never commits.
        webView.post(new Runnable() {
            @Override
            public void run() {
                webView.loadUrl(homeUrl);
            }
        });
        startWebViewWatchdog(homeUrl);
    }

    private void startWebViewWatchdog(final String homeUrl) {
        final WebView webView = (WebView) findViewById(R.id.webView);
        webViewProgress = 0;
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (isFinishing() || isReady == false) {
                    return;
                }
                if (webViewProgress >= 100) {
                    return;
                }
                LogUtils.e("webview stalled at progress " + webViewProgress + ", reloading " + homeUrl);
                webView.loadUrl(homeUrl);
            }
        }, 12000);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        try {
            LogUtils.i("onActivityResult: " + requestCode + " " + resultCode);
            if (ASK_VPN_PERMISSION == requestCode) {
                if (resultCode == RESULT_OK) {
                    if (LaunchService.SOCKS_VPN_SERVICE_CLASS == null) {
                        onHandleFatalError("vpn class not loaded");
                    } else {
                        updateStatus(_(R.string.status_launch_vpn), 80);
                        stopService(new Intent(this, LaunchService.SOCKS_VPN_SERVICE_CLASS));
                        startService(new Intent(this, LaunchService.SOCKS_VPN_SERVICE_CLASS));
                    }
                } else {
                    onHandleFatalError(_(R.string.status_vpn_rejected));
                    LogUtils.e("failed to start vpn service: " + resultCode);
                }
            } else {
                super.onActivityResult(requestCode, resultCode, data);
            }
        } catch (Exception e) {
            LogUtils.e("failed to handle onActivityResult", e);
        }
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        if (isReady) {
            menu.add(Menu.NONE, ITEM_ID_SETTINGS, Menu.NONE, R.string.menu_settings);
            menu.add(Menu.NONE, ITEM_ID_CLEAN_DNS, Menu.NONE, R.string.menu_clean_dns);
            menu.add(Menu.NONE, ITEM_ID_OPEN_FULL_GOOGLE_PLAY, Menu.NONE, R.string.menu_open_full_google_play);
        }
        if (upgradeUrl != null) {
            menu.add(Menu.NONE, ITEM_ID_UPGRADE_MANUALLY, Menu.NONE, R.string.menu_upgrade_manually);
        }
        menu.add(Menu.NONE, ITEM_ID_REPORT_ERROR, Menu.NONE, R.string.menu_report_error);
        menu.add(Menu.NONE, ITEM_ID_ABOUT, Menu.NONE, R.string.menu_about);
        // the toggle sits to the left of Exit and mirrors the actual state, so a stopped tunnel
        // shows "Start" instead of a dead "Stop"
        addMenuItem(menu, ITEM_ID_TOGGLE, _(isServiceRunning() ? R.string.menu_stop : R.string.menu_start));
        addMenuItem(menu, ITEM_ID_EXIT, _(R.string.menu_exit));
        return super.onCreateOptionsMenu(menu);
    }

    private MenuItem addMenuItem(Menu menu, int menuItemId, String caption) {
        MenuItem menuItem = menu.add(Menu.NONE, menuItemId, Menu.NONE, caption);
        try {
            Method method = MenuItem.class.getMethod("setShowAsAction", int.class);
            try {
                method.invoke(menuItem, SHOW_AS_ACTION_IF_ROOM);
            } catch (Exception e) {
            }
        } catch (NoSuchMethodException e) {
        }
        return menuItem;
    }

    @Override
    public boolean onMenuItemSelected(int featureId, MenuItem item) {
        if (ITEM_ID_TOGGLE == item.getItemId()) {
            toggleService();
        } else if (ITEM_ID_EXIT == item.getItemId()) {
            exit();
        } else if (ITEM_ID_REPORT_ERROR == item.getItemId()) {
            new ErrorReportEmail(this).send();
        } else if (ITEM_ID_SETTINGS == item.getItemId()) {
            startActivity(new Intent(this, MainSettingsActivity.class));
        } else if (ITEM_ID_UPGRADE_MANUALLY == item.getItemId()) {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(upgradeUrl)));
        } else if (ITEM_ID_CLEAN_DNS == item.getItemId()) {
            showDnsPollutedAlert();
        } else if (ITEM_ID_ABOUT == item.getItemId()) {
            openAbout();
        } else if (ITEM_ID_OPEN_FULL_GOOGLE_PLAY == item.getItemId()) {
            openFullGooglePlay();
        }
        return super.onMenuItemSelected(featureId, item);
    }

    private void openAbout() {
        WebView web = new WebView(this);
        web.loadUrl(_(R.string.about_page));
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                return true;
            }
        });
        new AlertDialog.Builder(this)
                .setTitle(String.format(_(R.string.about_info_title), LaunchService.getMyVersion(this)))
                .setCancelable(false)
                .setPositiveButton(R.string.about_info_share, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialogInterface, int i) {
                        Intent intent = new Intent(android.content.Intent.ACTION_SEND);
                        intent.setType("text/plain");
                        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_WHEN_TASK_RESET);
                        intent.putExtra(Intent.EXTRA_SUBJECT, _(R.string.share_subject));
                        if (null == shareUrl || shareUrl.trim().isEmpty()) {
                            shareUrl = "https://s3-ap-southeast-1.amazonaws.com/fqrouter/fqrouter-latest.apk";
                        }
                        intent.putExtra(Intent.EXTRA_TEXT, String.format(_(R.string.share_content), shareUrl));
                        startActivity(Intent.createChooser(intent, _(R.string.share_channel)));
                    }
                })
                .setNegativeButton(R.string.about_info_close, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialogInterface, int i) {
                        dialogInterface.cancel();
                    }
                })
                .setView(web)
                .create()
                .show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    shareUrl = DnsUtils.resolveTXT(_(R.string.share_url_domain));
                } catch (Exception e) {
                    LogUtils.e("failed to resolve share url");
                }
            }
        }).start();
    }

    public static void displayNotification(Context context, String text) {
        if (!PreferenceManager.getDefaultSharedPreferences(context).getBoolean("NotificationEnabled", true)) {
            clearNotification(context);
            return;
        }
        if (LaunchService.isVpnRunning(context)) {
            clearNotification(context);
            return;
        }
        try {
            Intent openIntent = new Intent(context, MainActivity.class);
            int flags = 0;
            if (Build.VERSION.SDK_INT >= 23) {
                flags |= PendingIntent.FLAG_IMMUTABLE;
            }
            Notification.Builder builder = Build.VERSION.SDK_INT >= 26 ?
                    new Notification.Builder(context, ensureNotificationChannel(context)) :
                    new Notification.Builder(context);
            Notification notification = builder
                    .setSmallIcon(R.drawable.icon)
                    .setContentTitle(context.getResources().getString(R.string.notification_title))
                    .setContentText(text)
                    .setContentIntent(PendingIntent.getActivity(context, 0, openIntent, flags))
                    .addAction(
                            android.R.drawable.ic_menu_close_clear_cancel,
                            context.getResources().getString(R.string.menu_exit),
                            PendingIntent.getService(context, 0, new Intent(context, ExitService.class), flags))
                    .addAction(
                            android.R.drawable.ic_menu_manage,
                            context.getResources().getString(R.string.menu_status),
                            PendingIntent.getActivity(context, 0, new Intent(context, MainActivity.class), flags))
                    .build();
            NotificationManager notificationManager =
                    (NotificationManager) context.getSystemService(NOTIFICATION_SERVICE);
            notification.flags |= Notification.FLAG_ONGOING_EVENT;
            notificationManager.notify(1983, notification);
        } catch (Exception e) {
            LogUtils.e("failed to display notification " + text, e);
        }
    }

    public final static String NOTIFICATION_CHANNEL_ID = "fqrouter-status";

    public static String ensureNotificationChannel(Context context) {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager notificationManager =
                    (NotificationManager) context.getSystemService(NOTIFICATION_SERVICE);
            if (notificationManager.getNotificationChannel(NOTIFICATION_CHANNEL_ID) == null) {
                NotificationChannel channel = new NotificationChannel(
                        NOTIFICATION_CHANNEL_ID,
                        context.getResources().getString(R.string.notification_title),
                        NotificationManager.IMPORTANCE_LOW);
                channel.setShowBadge(false);
                notificationManager.createNotificationChannel(channel);
            }
        }
        return NOTIFICATION_CHANNEL_ID;
    }

    public static void clearNotification(Context context) {
        try {
            NotificationManager notificationManager =
                    (NotificationManager) context.getSystemService(NOTIFICATION_SERVICE);
            notificationManager.cancel(1983);
        } catch (Exception e) {
            LogUtils.e("failed to clear notification", e);
        }
    }

    public void updateStatus(String status, int progress) {
        LogUtils.i(status);
        TextView textView = (TextView) findViewById(R.id.statusTextView);
        textView.setText(status);
        ProgressBar progressBar = (ProgressBar) findViewById(R.id.progressBar);
        progressBar.setProgress(progress);
    }

    public void exit() {
        if (LaunchService.isVpnRunning(this)) {
            Toast.makeText(this, R.string.vpn_exit_hint, 5000).show();
            return;
        }
        ExitService.execute(this);
        displayNotification(this, _(R.string.status_exiting));
    }

    private String _(int id) {
        return getResources().getString(id);
    }

    /**
     * True while the tunnel is up, or while the manager is up in root mode where there is no tun.
     * {@link #isReady} is the cheapest signal and is maintained by {@link #onReady()},
     * {@link #onStopped()} and {@link #onExiting()}, so the menu never has to probe the process
     * table from the UI thread.
     */
    private boolean isServiceRunning() {
        return isReady || SocksVpnService.isRunning() || managerAlive;
    }

    private void toggleService() {
        if (isServiceRunning()) {
            stopService();
        } else {
            startService();
        }
    }

    /**
     * Stops the tunnel and the manager but keeps this activity, so the user can start again from
     * the same screen. The payload stays deployed on disk, so the restart skips the unzip step.
     */
    private void stopService() {
        updateStatus(_(R.string.status_stopping), 50);
        displayNotification(this, _(R.string.status_stopping));
        ExitService.execute(this, true);
        managerAlive = false;
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (!SocksVpnService.isRunning()) {
                    onStopped();
                }
            }
        }, 2500);
    }

    private void startService() {
        isReady = false;
        launchHandled = false;
        managerAlive = false;
        webViewProgress = 0;
        invalidateOptionsMenu();
        updateStatus(_(R.string.status_launching), 10);
        findViewById(R.id.startButton).setVisibility(View.GONE);
        findViewById(R.id.statusTextView).setVisibility(View.VISIBLE);
        findViewById(R.id.progressBar).setVisibility(View.VISIBLE);
        LaunchService.execute(this);
        watchLaunchProgress();
    }

    /**
     * Mirrors {@link #onExiting()} but keeps the activity usable: the splash widgets come back and
     * the start button replaces the web view.
     */
    private void onStopped() {
        LogUtils.i("onStopped");
        isReady = false;
        invalidateOptionsMenu();
        findViewById(R.id.webView).setVisibility(View.GONE);
        findViewById(R.id.progressBar).setVisibility(View.GONE);
        findViewById(R.id.hintTextView).setVisibility(View.GONE);
        findViewById(R.id.fullPowerButton).setVisibility(View.GONE);
        findViewById(R.id.startButton).setVisibility(View.VISIBLE);
        TextView statusTextView = (TextView) findViewById(R.id.statusTextView);
        statusTextView.setText(_(R.string.status_stopped));
        statusTextView.setVisibility(View.VISIBLE);
        displayNotification(this, _(R.string.status_stopped));
    }

    @Override
    public void onLaunched(boolean isVpnMode) {
        LogUtils.i("onLaunched: isVpnMode=" + isVpnMode + ", vpnRunning=" + LaunchService.isVpnRunning(this));
        launchHandled = true;
        invalidateOptionsMenu();
        if (isVpnMode) {
            updateStatus(_(R.string.status_acquire_vpn_permission), 75);
            clearNotification(this);
            if (LaunchService.isVpnRunning(this)) {
                onReady();
            } else {
                startVpn();
            }
        } else {
            onReady();
        }
    }

    public void onReady() {
        isReady = true;
        managerAlive = true;
        invalidateOptionsMenu();
        updateStatus(_(R.string.status_ready), 100);
        displayNotification(this, _(R.string.status_ready));
        findViewById(R.id.progressBar).setVisibility(View.GONE);
        loadWebView();
        // The page is what the user came for, so go straight to it. Showing the hint and the
        // "open more features" button here left them floating on top of the web view, because
        // nothing hid them again on this code path.
        showWebView();
        checkUpdate();
    }

    private void checkUpdate() {
        SharedPreferences preferences = PreferenceManager.getDefaultSharedPreferences(this);
        boolean AutoUpdateEnabled = preferences.getBoolean("AutoUpdateEnabled", true);
        if (AutoUpdateEnabled && upgradeUrl == null) {
            CheckUpdateService.execute(this);
        }
    }

    @Override
    public void onUpdateFound(String latestVersion, final String upgradeUrl) {
        final String downloadTo = "/sdcard/fqrouter-latest.apk";
        if (downloaded) {
            onDownloaded(upgradeUrl, downloadTo);
            return;
        }
        this.upgradeUrl = upgradeUrl;
        invalidateOptionsMenu();
        new AlertDialog.Builder(this)
                .setIcon(android.R.drawable.ic_dialog_alert)
                .setTitle(R.string.new_version_alert_title)
                .setMessage(R.string.new_version_alert_message)
                .setPositiveButton(R.string.new_version_alert_yes, new DialogInterface.OnClickListener() {

                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        updateStatus(_(R.string.status_downloading) + " " + Uri.parse(upgradeUrl).getLastPathSegment(), 5);
                        DownloadService.execute(
                                MainActivity.this, upgradeUrl, downloadTo);
                    }

                })
                .setNegativeButton(R.string.new_version_alert_no, null)
                .show();
    }

    @Override
    public void onExited() {
        clearNotification(this);
        finish();
    }

    @Override
    public void onDownloadFailed(final String url, String downloadTo) {
        invalidateOptionsMenu();
        onHandleFatalError(_(R.string.status_download_failed) + " " + Uri.parse(url).getLastPathSegment());
        Toast.makeText(this, R.string.upgrade_via_browser_hint, 3000).show();
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            }
        }, 3000);
    }

    @Override
    public void onDownloaded(String url, String downloadTo) {
        downloaded = true;
        invalidateOptionsMenu();
        updateStatus(_(R.string.status_downloaded) + " " + Uri.parse(url).getLastPathSegment(), 5);
        onExiting();
        try {
            ManagerProcess.kill();
        } catch (Exception e) {
            LogUtils.e("failed to kill manager", e);
        }
        ApkUtils.install(this, downloadTo);
    }

    @Override
    public void onDownloading(String url, String downloadTo, int percent) {
        if (System.currentTimeMillis() % (2 * 1000) == 0) {
            displayNotification(this, _(R.string.status_downloading) + " " + Uri.parse(url).getLastPathSegment() + ": " + percent + "%");
        }
        TextView textView = (TextView) findViewById(R.id.statusTextView);
        textView.setText(_(R.string.status_downloaded) + " " + percent + "%");
    }

    private void startVpn() {
        LogUtils.i("startVpn entered");
        if (LaunchService.isVpnRunning(this)) {
            LogUtils.e("vpn is already running, do not start it again");
            return;
        }
        String[] fds = new File("/proc/self/fd").list();
        if (null == fds) {
            LogUtils.e("failed to list /proc/self/fd");
            onHandleFatalError(_(R.string.status_vpn_rejected));
            return;
        }
        if (fds.length > 500) {
            LogUtils.e("too many fds before start: " + fds.length);
            onHandleFatalError(_(R.string.status_vpn_rejected));
            return;
        }
        LogUtils.i("startVpn: fds=" + fds.length);
        Intent intent = VpnService.prepare(MainActivity.this);
        LogUtils.i("startVpn: prepare=" + (intent == null ? "null" : "consent"));
        if (intent == null) {
            onActivityResult(ASK_VPN_PERMISSION, RESULT_OK, null);
        } else {
            startActivityForResult(intent, ASK_VPN_PERMISSION);
        }
    }

    @Override
    public void onHandleFatalError(String message) {
        LogUtils.e("fatal error: " + message);
        findViewById(R.id.progressBar).setVisibility(View.GONE);
        TextView statusTextView = (TextView) findViewById(R.id.statusTextView);
        statusTextView.setTextColor(Color.RED);
        statusTextView.setText(message);
        checkUpdate();
    }

    @Override
    public void onDnsPolluted(final long pollutedAt) {
        if (!dnsPollutionAcked) {
            showDnsPollutedAlert();
        }
    }

    private void showDnsPollutedAlert() {
        new AlertDialog.Builder(MainActivity.this)
                .setIcon(android.R.drawable.ic_dialog_alert)
                .setTitle(R.string.dns_polluted_alert_title)
                .setMessage(R.string.dns_polluted_alert_message)
                .setPositiveButton(R.string.dns_polluted_alert_fix, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialogInterface, int i) {
                        dnsPollutionAcked = true;
                        new Thread(new Runnable() {
                            @Override
                            public void run() {
                                try {
                                    AirplaneModeUtils.toggle(MainActivity.this);
                                    showToast(R.string.dns_polluted_alert_toggle_succeed);
                                } catch (Exception e) {
                                    LogUtils.e("failed to toggle airplane mode", e);
                                    showToast(R.string.dns_polluted_alert_toggle_failed);
                                }
                            }
                        }).start();
                    }
                })
                .setNegativeButton(R.string.dns_polluted_alert_ack, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialogInterface, int i) {
                        dnsPollutionAcked = true;
                    }
                })
                .show();
    }

    private void showToast(final int message) {
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                Toast.makeText(MainActivity.this, message, 5000).show();
            }
        }, 0);
    }

    @Override
    public void onExiting() {
        displayNotification(this, _(R.string.status_exiting));
        isReady = false;
        invalidateOptionsMenu();
        findViewById(R.id.webView).setVisibility(View.GONE);
        findViewById(R.id.progressBar).setVisibility(View.GONE);
        findViewById(R.id.hintTextView).setVisibility(View.GONE);
        findViewById(R.id.fullPowerButton).setVisibility(View.GONE);
        findViewById(R.id.startButton).setVisibility(View.GONE);
        findViewById(R.id.statusTextView).setVisibility(View.VISIBLE);
        TextView statusTextView = (TextView) findViewById(R.id.statusTextView);
        statusTextView.setText(_(R.string.status_exiting));
    }

    private class MyGestureDetector extends GestureDetector.SimpleOnGestureListener {
        private static final int SWIPE_MIN_DISTANCE = 120;
        private static final int SWIPE_MAX_OFF_PATH = 250;
        private static final int SWIPE_THRESHOLD_VELOCITY = 200;

        @Override
        public boolean onFling(MotionEvent e1, MotionEvent e2, float velocityX, float velocityY) {
            try {
                if (Math.abs(e1.getY() - e2.getY()) > SWIPE_MAX_OFF_PATH)
                    return false;
                // right to left swipe
                if (e1.getX() - e2.getX() > SWIPE_MIN_DISTANCE && Math.abs(velocityX) > SWIPE_THRESHOLD_VELOCITY) {
                    showWebView();
                }
            } catch (Exception e) {
                LogUtils.e("failed to swipe", e);
            }
            return false;
        }
    }

    private void showWebView() {
        if (Build.VERSION.SDK_INT < 14) {
            return;
        }
        if (isReady) {
            final TextView statusTextView = (TextView) findViewById(R.id.statusTextView);
            statusTextView.setText(R.string.status_loading_page);
            statusTextView.setVisibility(View.VISIBLE);
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    statusTextView.setVisibility(View.GONE);
                }
            }, 2000);
            findViewById(R.id.progressBar).setVisibility(View.GONE);
            findViewById(R.id.hintTextView).setVisibility(View.GONE);
            findViewById(R.id.fullPowerButton).setVisibility(View.GONE);
            findViewById(R.id.webView).setVisibility(View.VISIBLE);
        }
    }

    private void openFullGooglePlay() {
        if (ShellUtils.isRooted()) {
            new AlertDialog.Builder(this)
                    .setIcon(android.R.drawable.ic_dialog_info)
                    .setTitle(R.string.full_google_play_title)
                    .setMessage(R.string.full_google_play_message)
                    .setPositiveButton(R.string.full_google_play_open, new DialogInterface.OnClickListener() {

                        @Override
                        public void onClick(DialogInterface dialogInterface, int i) {
                            killGooglePlay();
                            openGooglePlay();
                        }
                    })
                    .setNegativeButton(R.string.full_google_play_clean_and_open, new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialogInterface, int i) {
                            killGooglePlay();
                            try {
                                ShellUtils.sudo(ShellUtils.BUSYBOX_FILE.getAbsolutePath(), "rm", "-rf", "/data/data/com.android.vending/*");
                            } catch (Exception e) {
                                LogUtils.e("failed to clear google play data", e);
                                showToast(R.string.failed_to_open_google_play);
                                return;
                            }
                            openGooglePlay();
                        }
                    })
                    .show();
        } else {
            new AlertDialog.Builder(this)
                    .setIcon(android.R.drawable.ic_dialog_info)
                    .setTitle(R.string.stop_google_play_title)
                    .setMessage(R.string.stop_google_play_message)
                    .setPositiveButton(R.string.stop_google_play_done, new DialogInterface.OnClickListener() {

                        @Override
                        public void onClick(DialogInterface dialogInterface, int i) {
                            openGooglePlay();
                        }
                    })
                    .setNegativeButton(R.string.stop_google_play_do, new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialogInterface, int i) {
                            ApkUtils.showInstalledAppDetails(MainActivity.this, "com.android.vending");
                        }
                    })
                    .show();
        }
    }

    private void killGooglePlay() {
        try {
            ShellUtils.sudo(ShellUtils.BUSYBOX_FILE.getAbsolutePath(), "killall", "com.android.vending");
        } catch (Exception e) {
            LogUtils.e("failed to stop google play", e);
        }
    }

    private void openGooglePlay() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    HttpUtils.post("http://127.0.0.1:" + ConfigUtils.getHttpManagerPort() + "/force-us-ip");
                    Intent LaunchIntent = getPackageManager().getLaunchIntentForPackage("com.android.vending");
                    startActivity(LaunchIntent);
                } catch (Exception e) {
                    LogUtils.e("failed to open google play", e);
                    showToast(R.string.failed_to_open_google_play);
                }
            }
        }).start();
    }
}
