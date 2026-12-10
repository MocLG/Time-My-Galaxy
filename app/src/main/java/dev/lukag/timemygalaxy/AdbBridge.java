package dev.lukag.timemygalaxy;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * The local adb shell: root turns adbd into a listener on PORT, the key adbd
 * trusts is written by root, and from then on the app has a uid-2000 shell
 * without Shizuku and across reboots, because persist.adb.tcp.port survives
 * one. Shizuku stays as the fallback for a device where this was never set up.
 */
final class AdbBridge {

    static final int PORT = 2071;
    private static final String HOST = "127.0.0.1";
    private static final String PREFS = "adb-transport";
    private static final String PREF_ENABLED = "enabled";
    private static final String PREF_SETUP_DONE = "setup-done";
    private static final long PING_TTL_MS = 5000L;
    private static final long FAIL_BACKOFF_MS = 60_000L;

    private static volatile Context app;
    private static volatile AdbKey key;
    private static volatile long pingedAt;
    private static volatile boolean pingOk;
    private static volatile long failedAt;

    private AdbBridge() {
    }

    static void init(Context context) {
        app = context.getApplicationContext();
    }

    static synchronized AdbKey key(Context context) throws Exception {
        if (key == null) {
            Context target = context == null ? app : context;
            if (target == null) {
                throw new IllegalStateException("adb bridge is not initialised");
            }
            key = AdbKey.load(target);
        }
        return key;
    }

    static boolean enabled(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        return prefs.getBoolean(PREF_ENABLED, true);
    }

    static void setEnabled(Context context, boolean value) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putBoolean(PREF_ENABLED, value).apply();
        invalidate();
    }

    /** True once this install has written the port and its key at least once. */
    static boolean setupDone(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(PREF_SETUP_DONE, false);
    }

    static void setSetupDone(Context context, boolean value) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putBoolean(PREF_SETUP_DONE, value).apply();
    }

    /**
     * A failed handshake is not retried on every command: without this, a port
     * that answers but does not trust this key costs a timeout per command and
     * floods the log with fallbacks.
     */
    static boolean backedOff() {
        return System.currentTimeMillis() - failedAt < FAIL_BACKOFF_MS;
    }

    static void noteFailure() {
        failedAt = System.currentTimeMillis();
        invalidate();
    }

    static void invalidate() {
        pingedAt = 0;
        pingOk = false;
    }

    /**
     * The last probe, for callers on the UI thread. A socket connect is a
     * 400 ms block when the port is filtered, which is not something a draw
     * should ever wait on.
     */
    static boolean lastKnown() {
        return pingOk && System.currentTimeMillis() - pingedAt < PING_TTL_MS * 4;
    }

    /** Refreshes the cached probe on a background thread, at most once per TTL. */
    static void refreshAsync() {
        long now = System.currentTimeMillis();
        if (now - pingedAt < PING_TTL_MS) {
            return;
        }
        pingedAt = now;
        Thread thread = new Thread(AdbBridge::probePort, "adb-ping");
        thread.setDaemon(true);
        thread.start();
    }

    private static void probePort() {
        boolean ok = false;
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 400);
            ok = true;
        } catch (IOException ignored) {
        }
        pingOk = ok;
        pingedAt = System.currentTimeMillis();
    }

    /** True when a listener answers on the port; cached so command bursts stay cheap. */
    static boolean listening() {
        long now = System.currentTimeMillis();
        if (now - pingedAt < PING_TTL_MS) {
            return pingOk;
        }
        boolean ok = false;
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 400);
            ok = true;
        } catch (IOException ignored) {
        }
        pingOk = ok;
        pingedAt = now;
        return ok;
    }

    static String exec(String command, long timeoutMs) throws Exception {
        Context context = app;
        if (context == null) {
            throw new IllegalStateException("adb bridge is not initialised");
        }
        if (!enabled(context) || !listening()) {
            throw new IOException("adb shell is off");
        }
        try (AdbClient client = AdbClient.connect(HOST, PORT, key(context), 1500)) {
            return client.exec(command, timeoutMs);
        } catch (IOException e) {
            noteFailure();
            throw e;
        }
    }

    /** Full handshake, used once after the port is enabled to prove it works. */
    static boolean probe(Context context, int timeoutMs) {
        if (!enabled(context)) {
            return false;
        }
        try (AdbClient client = AdbClient.connect(HOST, PORT, key(context), timeoutMs)) {
            // A handshake is the strongest proof there is that the port is ours.
            pingOk = true;
            pingedAt = System.currentTimeMillis();
            return true;
        } catch (Throwable t) {
            pingOk = false;
            pingedAt = System.currentTimeMillis();
            return false;
        }
    }

    /**
     * The command root runs: make the port persist across reboots and append
     * this app's key to the list adbd trusts. Nothing here needs the pairing
     * dialog, which is the point.
     *
     * The key line is inserted raw. It is base64 plus a plain comment, so no
     * word splitting or globbing applies, and quoting it would collide with the
     * single quotes the whole script is wrapped in for su -c.
     */
    /**
     * Everything that has to outlive the shell that starts it: the properties,
     * the adbd restart, the wait for the port, then the key. It goes into a
     * file as base64 so no quoting layer can mangle it, and it runs in its own
     * session, because a plain `su -c` child is killed when Shizuku is.
     *
     * Order matters. A restart takes Shizuku with it (it is started from an
     * adb shell), so any step after the restart must not need a shell at all:
     * the app only polls the port and handshakes over TCP afterwards. And an
     * adb_keys line written before adbd starts does not survive the start on
     * the S731B, while one written afterwards is picked up live, so the key is
     * written only once the port answers.
     */
    static String setupScript(AdbKey key) {
        String line = key.publicLine();
        String body = "#!/system/bin/sh\n"
                + "setprop persist.adb.tcp.port " + PORT + "\n"
                + "setprop service.adb.tcp.port " + PORT + "\n"
                + "if ! ss -ltn 2>/dev/null | grep -q ':" + PORT + "'; then\n"
                + "  stop adbd\n"
                + "  sleep 2\n"
                + "  start adbd\n"
                + "  sleep 2\n"
                + "  pidof adbd >/dev/null 2>&1 || start adbd\n"
                + "  n=0\n"
                + "  while ! ss -ltn 2>/dev/null | grep -q ':" + PORT + "'; do\n"
                + "    sleep 1\n"
                + "    n=$((n+1))\n"
                + "    [ $n -ge 12 ] && break\n"
                + "  done\n"
                + "fi\n"
                + "K=/data/misc/adb/adb_keys\n"
                + "mkdir -p /data/misc/adb\n"
                + "touch \"$K\"\n"
                + "grep -qxF \"" + line + "\" \"$K\" 2>/dev/null || echo \"" + line
                + "\" >> \"$K\"\n"
                + "chown system:shell \"$K\" 2>/dev/null\n"
                + "chmod 0640 \"$K\" 2>/dev/null\n"
                + "restorecon \"$K\" 2>/dev/null\n"
                + "echo \"port=$(getprop service.adb.tcp.port)"
                + " persist=$(getprop persist.adb.tcp.port)"
                + " keys=$(wc -l < \"$K\")"
                + " tmg=$(grep -c timemygalaxy \"$K\")\""
                + " > /data/local/tmp/tmg_setup.log\n";
        String b64 = android.util.Base64.encodeToString(
                body.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                android.util.Base64.NO_WRAP);
        return "echo " + b64 + " | base64 -d > /data/local/tmp/tmg_setup.sh"
                + "; chmod 755 /data/local/tmp/tmg_setup.sh"
                + "; setsid /system/bin/sh /data/local/tmp/tmg_setup.sh"
                + " </dev/null >/dev/null 2>&1 &";
    }

    static String setupLog() {
        return "cat /data/local/tmp/tmg_setup.log 2>/dev/null";
    }
}
