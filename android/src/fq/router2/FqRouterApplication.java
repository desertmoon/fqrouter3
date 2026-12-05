package fq.router2;

import android.app.Application;

import java.io.File;

import fq.router2.utils.IOUtils;
import fq.router2.utils.LogUtils;
import fq.router2.utils.NativeBin;

/**
 * Resolves the native library directory once, before any service or activity runs, and makes the
 * exec-capable copies of busybox / python / fqproxy-helper reachable at their legacy paths.
 */
public class FqRouterApplication extends Application {

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            IOUtils.createCommonDirs();
            NativeBin.init(this);
            NativeBin.install();
        } catch (Throwable e) {
            LogUtils.e("failed to initialize native binaries", e);
        }
        clearWebViewState();
    }

    /**
     * Chromium refuses to spawn its renderer for this app once the profile directory has been left
     * behind by a previous launch: the load then sits at progress 10 forever and no
     * SandboxedProcessService is ever bound. Only a zygote restart used to clear it. The directory
     * holds nothing worth keeping (cookies for the local manager UI, caches), so drop it before
     * WebView is initialized in this process.
     */
    private void clearWebViewState() {
        File webViewState = new File(getApplicationInfo().dataDir, "app_webview");
        if (!webViewState.exists()) {
            return;
        }
        try {
            IOUtils.deleteRecursively(webViewState);
            LogUtils.i("cleared stale webview state: " + webViewState);
        } catch (Throwable e) {
            LogUtils.e("failed to clear webview state " + webViewState, e);
        }
    }
}
