package fq.router2.utils;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.File;

/**
 * Since Android 10 the SELinux policy for untrusted apps forbids execve() on files that live in
 * the app's private data directory (app_data_file). The only place an app may still execve from is
 * the native library directory (apk_data_file), which the platform populates from lib/<abi>/*.so
 * inside the APK.
 *
 * So the three programs we actually exec -- busybox, the python launcher and fqproxy-helper -- are
 * shipped as lib*.so in the APK, and we expose them at their historical paths through symlinks.
 * Symlinks are resolved by the kernel, so the exec still lands on the apk_data_file inode and is
 * allowed; every hard coded /data/data/fq.router2/... path keeps working.
 */
public class NativeBin {

    public static final String BUSYBOX_LIB = "libfqbusybox.so";
    public static final String PYTHON_LIB = "libfqpython.so";
    public static final String HELPER_LIB = "libfqproxyhelper.so";

    private static File nativeLibraryDir = null;

    public static void init(Context context) {
        try {
            ApplicationInfo info = context.getApplicationInfo();
            nativeLibraryDir = new File(info.nativeLibraryDir);
            LogUtils.i("nativeLibraryDir: " + nativeLibraryDir.getAbsolutePath());
        } catch (Exception e) {
            LogUtils.e("failed to resolve nativeLibraryDir", e);
        }
    }

    public static File getNativeLibraryDir() {
        return nativeLibraryDir;
    }

    public static File busybox() {
        return nativeLibraryDir == null ? null : new File(nativeLibraryDir, BUSYBOX_LIB);
    }

    public static File python() {
        return nativeLibraryDir == null ? null : new File(nativeLibraryDir, PYTHON_LIB);
    }

    public static File proxyHelper() {
        return nativeLibraryDir == null ? null : new File(nativeLibraryDir, HELPER_LIB);
    }

    public static String proxyHelperPath() {
        File helper = proxyHelper();
        if (helper != null && helper.exists()) {
            return helper.getAbsolutePath();
        }
        return new File(ShellUtils.DATA_DIR, "proxy-tools/fqproxy-helper").getAbsolutePath();
    }

    /**
     * Creates every symlink the runtime depends on. Safe to call repeatedly.
     */
    public static void install() {
        if (nativeLibraryDir == null) {
            LogUtils.e("nativeLibraryDir is unknown, cannot install native binaries", null);
            return;
        }
        link(new File(ShellUtils.DATA_DIR, "busybox"), busybox());
        File pythonBin = new File(ShellUtils.DATA_DIR, "python/bin");
        link(new File(pythonBin, "python"), python());
        link(new File(pythonBin, "python3"), python());
        link(new File(pythonBin, "python3.14"), python());
        link(new File(pythonBin, "busybox"), busybox());
        link(new File(pythonBin, "ash"), busybox());
        link(new File(ShellUtils.DATA_DIR, "proxy-tools/fqproxy-helper"), proxyHelper());
    }

    public static boolean link(File link, File target) {
        if (target == null || !target.exists()) {
            LogUtils.e("missing native binary " + target, null);
            return false;
        }
        try {
            if (isSymlink(link)) {
                String existing = Os.readlink(link.getAbsolutePath());
                if (target.getAbsolutePath().equals(existing)) {
                    return true;
                }
                // The APK was reinstalled, so nativeLibraryDir moved and the old link dangles.
                LogUtils.i("relinking " + link + ": " + existing + " -> " + target);
                if (!link.delete()) {
                    LogUtils.e("failed to remove stale link " + link, null);
                    return false;
                }
            }
            if (link.exists() && !link.delete()) {
                LogUtils.e("failed to remove " + link + " before linking", null);
                return false;
            }
            File parent = link.getParentFile();
            if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.exists()) {
                LogUtils.e("failed to create " + parent, null);
                return false;
            }
            Os.symlink(target.getAbsolutePath(), link.getAbsolutePath());
            LogUtils.i("linked " + link + " -> " + target);
            return true;
        } catch (ErrnoException e) {
            LogUtils.e("failed to link " + link + " -> " + target, e);
            return false;
        } catch (Exception e) {
            LogUtils.e("failed to link " + link + " -> " + target, e);
            return false;
        }
    }

    public static boolean isSymlink(File file) {
        try {
            return (Os.lstat(file.getAbsolutePath()).st_mode & OsConstants.S_IFMT) == OsConstants.S_IFLNK;
        } catch (Exception e) {
            return false;
        }
    }

    private static final String LEGACY_BUSYBOX = "/data/data/fq.router2/busybox";
    private static final String LEGACY_PYTHON = "/data/data/fq.router2/python/bin/python";
    private static final String LEGACY_HELPER = "/data/data/fq.router2/proxy-tools/fqproxy-helper";

    /**
     * Left in place for callers, but intentionally a no-op: busybox and python pick their applet
     * and prefix from argv[0], so rewriting "/data/data/fq.router2/busybox" to
     * ".../libfqbusybox.so" makes busybox report "applet not found". The legacy paths are symlinks
     * into nativeLibraryDir (apk_data_file), which already carries execute_no_trans, and executing
     * through a symlink keeps argv[0] intact.
     */
    public static String[] rewrite(String[] command) {
        return command;
    }
}
