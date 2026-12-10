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
    private static final long PING_TTL_MS = 5000L;

    private static volatile Context app;
    private static volatile AdbKey key;
    private static volatile long pingedAt;
    private static volatile boolean pingOk;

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

    static void invalidate() {
        pingedAt = 0;
        pingOk = false;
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
            invalidate();
            throw e;
        }
    }

    /** Full handshake, used once after the port is enabled to prove it works. */
    static boolean probe(Context context, int timeoutMs) {
        if (!enabled(context)) {
            return false;
        }
        try (AdbClient client = AdbClient.connect(HOST, PORT, key(context), timeoutMs)) {
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            invalidate();
        }
    }

    /**
     * The command root runs: make the port persist across reboots, append this
     * app's key to the list adbd trusts, and restart adbd so it picks both up.
     * Nothing here needs the pairing dialog, which is the point.
     */
    static String enableScript(AdbKey key) {
        String line = key.publicLine();
        String quoted = ShizukuBridge.shellQuote(line);
        return "setprop persist.adb.tcp.port " + PORT
                + "; setprop service.adb.tcp.port " + PORT
                + "; K=/data/misc/adb/adb_keys"
                + "; mkdir -p /data/misc/adb"
                + "; touch $K"
                + "; grep -qxF " + quoted + " $K 2>/dev/null || echo " + quoted + " >> $K"
                + "; chown system:shell $K 2>/dev/null"
                + "; chmod 0640 $K 2>/dev/null"
                + "; restorecon $K 2>/dev/null"
                + "; stop adbd >/dev/null 2>&1"
                + "; start adbd >/dev/null 2>&1"
                + "; echo port=$(getprop service.adb.tcp.port) persist=$(getprop persist.adb.tcp.port)"
                + " keys=$(wc -l < $K 2>/dev/null)";
    }
}
