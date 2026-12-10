package dev.lukag.timemygalaxy;

/**
 * The one place the payload is launched from, so the manual run and the boot
 * run cannot drift apart. Everything runs through Shell, which means either
 * transport now works.
 */
final class Runner {

    static final String LOAD_LOG = PayloadStore.REMOTE_DIR + "/wr_load.log";
    static final String RUN_LOG = PayloadStore.REMOTE_DIR + "/run.log";
    static final String SHELL_PATH =
            "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                    + "/apex/com.android.virt/bin:/system_ext/bin:/system/bin:/system/xbin:"
                    + "/odm/bin:/vendor/bin:/vendor/xbin";

    private Runner() {
    }

    /**
     * New session and file-backed stdio, so neither a transport's process group
     * nor its log pipe can end the exploit when it restarts.
     */
    static String launchCommand() {
        return "cd " + quote(PayloadStore.REMOTE_DIR)
                + " && trap '' 1 13"
                + " && if command -v setsid >/dev/null 2>&1"
                + " && setsid true 2>/dev/null; then"
                + " echo 'launcher: setsid' >> " + quote(RUN_LOG) + ";"
                + " setsid ./wr_timerfd >> " + quote(RUN_LOG)
                + " 2>&1 < /dev/null &"
                + " else echo 'launcher: fallback' >> " + quote(RUN_LOG) + ";"
                + " ./wr_timerfd >> " + quote(RUN_LOG)
                + " 2>&1 < /dev/null & fi";
    }

    /** The environment the payload expects, as shell exports for any transport. */
    static String exportedLaunchCommand() {
        return "export PATH=" + quote(SHELL_PATH)
                + "; export HOME=" + quote(PayloadStore.REMOTE_DIR)
                + "; export TK_SPRAY=socket; " + launchCommand();
    }

    /** null when the shell cannot be reached, empty when no payload is running. */
    static String pid(Shell.Log log) {
        String out = Shell.capture("pidof wr_timerfd timer_s25fe 2>/dev/null", 5000L,
                PayloadStore.REMOTE_DIR, log).out;
        if (out.startsWith("error:")) {
            return null;
        }
        for (String part : out.split("\\s+")) {
            if (part.matches("\\d+")) {
                return part;
            }
        }
        return "";
    }

    static String loadTail(Shell.Log log) {
        return Shell.capture("tail -c 4096 " + quote(LOAD_LOG) + " 2>/dev/null", 8000L,
                PayloadStore.REMOTE_DIR, log).out;
    }

    private static String quote(String value) {
        return ShizukuBridge.shellQuote(value);
    }
}
