package fq.router2.life_cycle;

import android.app.IntentService;
import android.content.Context;
import android.content.Intent;
import fq.router2.MainActivity;
import fq.router2.R;
import fq.router2.SocksVpnService;
import fq.router2.feedback.DownloadService;
import fq.router2.utils.*;
import fq.router2.wifi_repeater.AcquireWifiLockService;

import java.io.File;

public class ExitService extends IntentService {

    public ExitService() {
        super("Exit");
    }

    /**
     * When true the manager and the tunnel are torn down but the activity stays alive so the user
     * can start the service again from the same screen.
     */
    public final static String EXTRA_KEEP_ACTIVITY = "keepActivity";

    @Override
    protected void onHandleIntent(Intent intent) {
        boolean keepActivity = intent != null && intent.getBooleanExtra(EXTRA_KEEP_ACTIVITY, false);
        if (keepActivity) {
            stop();
        } else {
            exit();
        }
    }

    /**
     * Stops everything the user started but leaves the activity on screen, with a Start button.
     */
    private void stop() {
        try {
            LogUtils.i("Stopping service");
            sendBroadcast(new ExitingIntent());
            SocksVpnService.stopTunnel(this);
            stopService(new Intent(this, DownloadService.class));
            stopService(new Intent(this, AcquireWifiLockService.class));
            ManagerProcess.kill();
            MainActivity.clearNotification(this);
        } catch (Exception e) {
            LogUtils.e("failed to stop service", e);
        } finally {
            MainActivity.isReady = false;
        }
    }

    private void exit() {
        try  {
            MainActivity.displayNotification(this, getResources().getString(R.string.status_exiting));
            sendBroadcast(new ExitingIntent());
            long elapsedTime = StartedAtFlag.delete();
            LogUtils.i("Exiting, session life " + elapsedTime + "..." );
            SocksVpnService.stopTunnel(this);
            new Thread(new Runnable() {
                @Override
                public void run() {
                    stopService(new Intent(ExitService.this, DownloadService.class));
                    stopService(new Intent(ExitService.this, AcquireWifiLockService.class));
                    if (ShellUtils.isRooted()) {
                        for (File file : new File[]{IOUtils.ETC_DIR, IOUtils.LOG_DIR, IOUtils.VAR_DIR}) {
                            if (file.listFiles().length > 0) {
                                try {
                                    ShellUtils.sudo(ShellUtils.BUSYBOX_FILE.getAbsolutePath() + " chmod 666 " + file + "/*");
                                } catch (Exception e) {
                                    LogUtils.e("failed to chmod files to non-root", e);
                                }
                            }
                        }
                    }
                }
            }).start();
            try {
                ManagerProcess.kill();
            } catch (Exception e) {
                LogUtils.e("failed to kill manager process", e);
            }
            sendBroadcast(new ExitedIntent());
            MainActivity.clearNotification(this);
        } finally {
            MainActivity.isReady = false;
        }
    }

    public static void execute(Context context) {
        context.startService(new Intent(context, ExitService.class));
    }

    public static void execute(Context context, boolean keepActivity) {
        Intent intent = new Intent(context, ExitService.class);
        intent.putExtra(EXTRA_KEEP_ACTIVITY, keepActivity);
        context.startService(intent);
    }

}
