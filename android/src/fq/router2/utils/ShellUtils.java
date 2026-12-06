package fq.router2.utils;

import java.io.*;
import java.util.*;


public class ShellUtils {

    private final static String[] BINARY_PLACES = {"/data/bin/", "/system/bin/", "/system/xbin/", "/sbin/",
            "/data/local/xbin/", "/data/local/bin/", "/system/sd/xbin/", "/system/bin/failsafe/",
            "/data/local/"};
    private final static String PYTHON_HOME = "/data/data/fq.router2/python";
    public static File DATA_DIR = new File("/data/data/fq.router2");
    public static File BUSYBOX_FILE = new File(DATA_DIR, "busybox");
    private static Boolean IS_ROOTED = null;

    public static String execute(String... command) throws Exception {
        Process process = executeNoWait(new HashMap<String, String>(), command);
        return waitFor(Arrays.toString(command), process);
    }

    public static String execute(Map<String, String> env, String... command) throws Exception {
        return waitFor(Arrays.toString(command), executeNoWait(env, command));
    }

    public static Process executeNoWait(Map<String, String> env, String... command) throws IOException {
        LogUtils.i("command: " + Arrays.toString(command));
        command = NativeBin.rewrite(command);
        List<String> envp = new ArrayList<String>();
        for (Map.Entry<String, String> entry : env.entrySet()) {
            envp.add(entry.getKey() + "=" + entry.getValue());
        }
        return Runtime.getRuntime().exec(command, envp.toArray(new String[envp.size()]));
    }

    public static String sudo(Map<String, String> env, String... command) throws Exception {
        if (Boolean.FALSE.equals(IS_ROOTED)) {
            if (BUSYBOX_FILE.exists()) {
                Process process = ShellUtils.executeNoWait(env, BUSYBOX_FILE.getAbsolutePath(), "sh");
                OutputStreamWriter stdin = new OutputStreamWriter(process.getOutputStream());
                try {
                    LogUtils.i("write to stdin: " + Arrays.toString(command));
                    for (String c : command) {
                        stdin.write(c);
                        stdin.write(" ");
                    }
                    stdin.write("\nexit\n");
                } finally {
                    stdin.close();
                }
                return waitFor(Arrays.toString(command), process);
            } else {
                return waitFor(Arrays.toString(command), executeNoWait(env, command));
            }
        } else {
            Process process = sudoNoWait(env, command);
            return waitFor(Arrays.toString(command), process);
        }
    }

    public static String sudo(String... command) throws Exception {
        return sudo(new HashMap<String, String>(), command);
    }


    public static Process sudoNoWait(Map<String, String> env, String... command) throws Exception {
        if (Boolean.FALSE.equals(IS_ROOTED)) {
            return executeNoWait(env, command);
        }
        LogUtils.i("sudo: " + Arrays.toString(command));
        ProcessBuilder processBuilder = new ProcessBuilder();
        Process process = processBuilder
                .command(findCommand("su"))
                .redirectErrorStream(true)
                .start();
        OutputStreamWriter stdin = new OutputStreamWriter(process.getOutputStream());
        try {
            for (Map.Entry<String, String> entry : env.entrySet()) {
                stdin.write(entry.getKey());
                stdin.write("=");
                stdin.write(entry.getValue());
                stdin.write(" ");
            }
            for (String c : command) {
                stdin.write(c);
                stdin.write(" ");
            }
            stdin.write("\nexit\n");
        } finally {
            stdin.close();
        }
        return process;
    }

    public static String findCommand(String command) {
        for (String binaryPlace : BINARY_PLACES) {
            String path = binaryPlace + command;
            if (new File(path).exists()) {
                return path;
            }
        }
        return command;
    }

    public static String waitFor(String command, Process process) throws Exception {
        BufferedReader stdout = new BufferedReader(new InputStreamReader(process.getInputStream()));
        StringBuilder output = new StringBuilder();
        try {
            String line;
            while (null != (line = stdout.readLine())) {
                output.append(line);
                output.append("\n");
            }
        } finally {
            stdout.close();
        }
        process.waitFor();
        int exitValue = process.exitValue();
        if (0 != exitValue) {
            throw new Exception("failed to execute: " + command + ", exit value: " + exitValue + ", output: " + output);
        }
        return output.toString();
    }

    public static Map<String, String> pythonEnv() {
        return new HashMap<String, String>() {{
            String libs = PYTHON_HOME + "/lib:" + PYTHON_HOME + "/lib/python3.14/lib-dynload";
            String systemLibs = System.getenv("LD_LIBRARY_PATH");
            if (null != systemLibs && systemLibs.length() > 0 && !"null".equals(systemLibs)) {
                libs = libs + ":" + systemLibs;
            }
            put("PYTHONHOME", PYTHON_HOME);
            put("PYTHONPATH", PYTHON_HOME + "/lib/python3.14/lib-dynload:" +
                    PYTHON_HOME + "/lib/python3.14:" +
                    PYTHON_HOME + "/lib/python3.14/site-packages:" +
                    DATA_DIR.getAbsolutePath());
            put("PATH", PYTHON_HOME + "/bin:" + System.getenv("PATH"));
            put("LD_LIBRARY_PATH", libs);
            put("PYTHONUNBUFFERED", "1");
            // the directory must exist: python's tempfile.gettempdir() raises
            // instead of falling back when TMPDIR points at a missing path
            File tmpDir = new File(DATA_DIR, "tmp");
            if (!tmpDir.isDirectory()) {
                tmpDir.mkdirs();
            }
            put("TMPDIR", tmpDir.getAbsolutePath());
            put("PURE_PYTHON", "1");
            put("GEVENT_PURE_PYTHON", "1");
            // In root mode the manager runs as uid 0, so every __pycache__ it
            // writes is owned by root and the app (u0_aNNN) can never delete
            // it. That breaks redeploys: clearDataDirectory() fails on the
            // first directory it cannot remove, and the new payload is then
            // silently skipped. Writing no bytecode at all avoids the whole
            // class of problem, and a 30MB payload is deployed once anyway.
            put("PYTHONDONTWRITEBYTECODE", "1");
            put("SSL_CERT_FILE", PYTHON_HOME + "/etc/tls/cert.pem");
            put("SSL_CERT_DIR", PYTHON_HOME + "/etc/tls/certs");
            // fqsocks' helper.py looks the sidecar up here before falling back to its own search
            put("FQPROXY_HELPER", NativeBin.proxyHelperPath());
            // manager/shell.py, manager/wifi.py and manager/config.py hard code the busybox and
            // python paths; these let the python side use the exec-capable copies when present
            put("FQROUTER_BUSYBOX", new File(DATA_DIR, "busybox").getAbsolutePath());
            put("FQROUTER_PYTHON", new File(PYTHON_HOME, "bin/python").getAbsolutePath());
        }};
    }

    public static boolean checkRooted() {
        IS_ROOTED = null;
        try {
            IS_ROOTED = sudo("echo", "hello").contains("hello");
        } catch (Exception e) {
            IS_ROOTED = false;
        }
        return IS_ROOTED;
    }

    public static boolean isRooted() {
        return Boolean.TRUE.equals(IS_ROOTED);
    }
}
