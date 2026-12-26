package dev.lukag.timemygalaxy;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The fallback root path: DFRoot (CVE-2026-43284, DirtyFrag), for a firmware
 * this app has no payload for. Its own kernelsu.ko is loaded through a page
 * cache write into a system library, so it needs none of this app's offsets.
 *
 * Adapted from mitschud/DirtyFrag (GPL-2.0-only, itself from diabl0w/DFRoot),
 * which is why the option names and marker conventions look like theirs.
 */
final class DfRoot {

    interface Log {
        void line(String text);
    }

    private static final String PREFS_NAME = "dfroot";
    private static final String NATIVE_BIN = "libdfroot.so";
    private static final String HOOK_MUTEX = "/dev/df";

    private DfRoot() {
    }

    /** Same shell the pin step gets, so both see the packages the same way. */
    interface Shell {
        String run(String command, long timeoutMs);
    }

    static String kernelRelease() {
        return System.getProperty("os.version", "unknown");
    }

    /**
     * Off 6.1 only, forced or not: DirtyFrag does not land there at all, so
     * offering it would just burn a boot that the firmware payload can still
     * use. The force switch picks this path early; it does not widen it.
     */
    static boolean eligible(Context context) {
        return !isKernel61(kernelRelease());
    }

    /**
     * The version numbers are compared, not a "6.1" prefix: the release string
     * of a 6.18 kernel starts with the same three characters, so a prefix test
     * took every 6.18 device for 6.1 and never offered the fallback there.
     */
    private static boolean isKernel61(String release) {
        int dot = release.indexOf('.');
        if (dot < 0) return false;
        return leadingInt(release, 0) == 6 && leadingInt(release, dot + 1) == 1;
    }

    /** The digits at {@code from}, or -1 when there is no digit there. */
    private static int leadingInt(String text, int from) {
        int end = from;
        while (end < text.length() && Character.isDigit(text.charAt(end))) end++;
        if (end == from) return -1;
        try {
            return Integer.parseInt(text.substring(from, end));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    static boolean suPresent() {
        return new File("/system/bin/su").exists();
    }

    static boolean hookedThisBoot() {
        return new File(HOOK_MUTEX).exists();
    }

    static int run(Context context, Shell shell, Log log) throws Exception {
        if (hookedThisBoot()) {
            if (suPresent()) {
                log.line("[i] DirtyFrag already rooted this boot\n");
                return 0;
            }
            log.line("[!] DirtyFrag's hook already ran this boot and no su appeared\n");
            log.line("[i] it cannot run twice in one boot; reboot first\n");
            return 2;
        }
        log.line("[i] fallback: DirtyFrag (CVE-2026-43284) on kernel " + kernelRelease() + "\n");
        if (Options.forceDirtyFrag(context)) {
            log.line("[i] forced in the settings, so the firmware payload is skipped\n");
        } else {
            log.line("[i] the firmware payload has no offsets for this build\n");
        }
        log.line("[i] app " + BuildConfig.VERSION_NAME + ", model " + Build.MODEL
                + ", android " + Build.VERSION.RELEASE + ", patch "
                + Build.VERSION.SECURITY_PATCH + "\n");

        // The hook fires from init's LOG(INFO) when it reaps the orphan, and
        // libbase asks liblog before it builds the libc++ stream. liblog reads
        // persist.log.tag.init, log.tag.init, persist.log.tag and then log.tag.
        // So persist.log.tag=WARN hides INFO even after log.tag=VERBOSE. Print
        // what the device holds, and lift the level just before the hook runs.
        logLogProperties(shell, log);
        String effective = effectiveInitLevel(shell);
        if (blocksInfo(effective)) {
            log.line("[i] init's INFO log is filtered (" + show(effective)
                    + "); the hook needs it; lifting before the run\n");
        }

        // DirtyFrag stages ksud from the manager, and on Samsung that is
        // required to be diabl0w's fork, which the caller has just pinned.
        // The lookup goes through pm, like the pin step: an in-app
        // getApplicationInfo() cannot see a package the manifest does not name
        // (Android 11+ package visibility), so it read as a missing manager
        // right after the pin had installed it.
        String suManagerPackage = Provider.SAMSUNG.packageName;
        File managerApk = managerApk(shell, suManagerPackage);
        if (managerApk == null) {
            log.line("[!] " + suManagerPackage + " is not installed; pin it first\n");
            return 2;
        }

        // Extracted at install (jniLibs.useLegacyPackaging in app/build.gradle):
        // nativeLibraryDir is the only place this process may execute from.
        File bin = new File(context.getApplicationInfo().nativeLibraryDir, NATIVE_BIN);
        if (!bin.isFile()) {
            log.line("[!] " + NATIVE_BIN + " is missing from "
                    + context.getApplicationInfo().nativeLibraryDir
                    + "; reinstall the app\n");
            return 2;
        }
        stage(context, shell, managerApk, log);

        IpSecManager ipsec = (IpSecManager) context.getSystemService(Context.IPSEC_SERVICE);
        if (ipsec == null) {
            log.line("[!] IpSecManager unavailable\n");
            return 2;
        }
        IpSecManager.UdpEncapsulationSocket encap = null;
        IpSecManager.SecurityParameterIndex spi = null;
        IpSecTransform transform = null;
        try {
            encap = ipsec.openUdpEncapsulationSocket();
            InetAddress loopback = InetAddress.getByName("127.0.0.1");
            spi = ipsec.allocateSecurityParameterIndex(loopback);
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            DatagramSocket sender = new DatagramSocket();
            int senderPort = sender.getLocalPort();
            sender.close();
            transform = new IpSecTransform.Builder(context)
                    .setEncryption(new IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, key))
                    .setIpv4Encapsulation(encap, senderPort)
                    .buildTransportModeTransform(loopback, spi);
            Map<String, String> changed = new LinkedHashMap<>();
            try {
                if (!liftInitLogLevel(shell, changed, log)) {
                    return 2;
                }
                return runBinary(bin, log, encap.getPort(), spi.getSpi(), key, senderPort);
            } finally {
                restoreProps(shell, changed, log);
            }
        } finally {
            if (transform != null) transform.close();
            if (spi != null) spi.close();
            if (encap != null) encap.close();
        }
    }

    /** The manager apk path from pm; null when pm does not list the package. */
    private static File managerApk(Shell shell, String pkg) {
        String out = shell.run("pm path " + pkg + " 2>/dev/null", 30_000L);
        File fallback = null;
        for (String line : out.split("\n")) {
            line = line.trim();
            if (!line.startsWith("package:")) {
                continue;
            }
            File apk = new File(line.substring("package:".length()));
            if (apk.getName().equals("base.apk")) {
                return apk;
            }
            if (fallback == null) {
                fallback = apk;
            }
        }
        return fallback;
    }

    /**
     * Where the bundled kernel module execs the bootstrap, rewritten into it by
     * exp.c. The module was built for upstream's package name and has only 31
     * bytes for that path, so this app's own data dir cannot be used directly.
     */
    private static final String BOOTSTRAP_STAGE = "/data/local/tmp/dfb";

    /**
     * The kernel-side helper reads its options out of the app's device
     * encrypted preferences, so the switches have to be written there before
     * the module can consult them.
     */
    private static void stage(Context context, Shell shell, File managerApk, Log log)
            throws Exception {
        // Everything here has to sit beside the prefs the helper reads: bootstrap
        // execs /data/user_de/0/<pkg>/ksud, so staging into the credential-protected
        // /data/user/0/<pkg>/ would leave it looking at a path that never exists.
        Context de = context.createDeviceProtectedStorageContext();
        File home = de.getFilesDir().getParentFile();
        SharedPreferences.Editor edit = de.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString("su_manager", Provider.SAMSUNG.packageName)
                .putBoolean("soft_reboot", Options.softReboot(context))
                .putBoolean("disable_modules", Options.disableModules(context));
        if (!edit.commit()) {
            log.line("[!] cannot write " + PREFS_NAME + ".xml for the helper\n");
        }
        stageKsud(managerApk, new File(home, "ksud"), log);
        File bootstrap = new File(home, "bootstrap");
        copy(new File(context.getApplicationInfo().nativeLibraryDir, "libbootstrap.so"),
                bootstrap);
        // A link, not a copy, so the executed file keeps the app's own label and
        // stays in place for the module, which runs it as init.
        String out = shell.run("ln -sf '" + bootstrap.getAbsolutePath() + "' "
                + BOOTSTRAP_STAGE + " 2>&1 && ls -l " + BOOTSTRAP_STAGE + " 2>&1", 15_000L);
        if (!out.contains(BOOTSTRAP_STAGE)) {
            log.line("[!] shell could not link " + BOOTSTRAP_STAGE + ": "
                    + out.trim() + "\n");
        }
    }

    /**
     * libksud.so sits either unpacked beside the manager apk or still inside
     * it. The apk is read as a zip, so nothing depends on the other app's
     * directory being readable.
     */
    private static void stageKsud(File managerApk, File target, Log log) throws Exception {
        File unpacked = new File(new File(managerApk.getParentFile(), "lib"), "arm64/libksud.so");
        if (unpacked.isFile()) {
            try {
                copy(unpacked, target);
                return;
            } catch (IOException e) {
                log.line("[i] manager: cannot read " + unpacked + " (" + e.getMessage()
                        + "); reading it from the apk\n");
            }
        }
        extract(managerApk, "libksud.so", target);
        log.line("[i] manager: ksud taken from " + managerApk.getName() + "\n");
    }

    private static void extract(File apk, String name, File target) throws Exception {
        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(apk)) {
            java.util.zip.ZipEntry hit = null;
            java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                java.util.zip.ZipEntry entry = entries.nextElement();
                if (entry.getName().endsWith("/" + name)) {
                    hit = entry;
                    break;
                }
            }
            if (hit == null) {
                throw new IOException(apk.getName() + " has no " + name);
            }
            try (InputStream in = zip.getInputStream(hit)) {
                Files.copy(in, target.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        }
        if (!target.setExecutable(true, false)) {
            throw new IOException("cannot make " + target + " executable");
        }
    }

    private static void copy(File source, File target) throws Exception {
        if (!source.isFile()) {
            throw new IOException(source + " not found");
        }
        Files.copy(source.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        if (!target.setExecutable(true, false)) {
            throw new IOException("cannot make " + target + " executable");
        }
    }

    private static int runBinary(File bin, Log log, int encapPort, int spi, byte[] key,
            int senderPort) throws Exception {
        List<String> command = new ArrayList<>();
        command.add(bin.getAbsolutePath());
        command.add("--encap-port");
        command.add(String.valueOf(encapPort));
        command.add("--sender-port");
        command.add(String.valueOf(senderPort));
        command.add("--spi");
        command.add(Integer.toUnsignedString(spi));
        command.add("--aes-key");
        command.add(hex(key));
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream()))) {
            for (String line; (line = reader.readLine()) != null; ) {
                log.line(line + "\n");
            }
        }
        return process.waitFor();
    }

    /** One property through the shell, trimmed; empty when it has no value. */
    private static String getprop(Shell shell, String key) {
        String out = shell.run("getprop " + key + " 2>/dev/null", 15_000L);
        if (out == null) {
            return "";
        }
        for (String line : out.split("\\R")) {
            line = line.trim();
            if (!line.isEmpty() && !line.startsWith("error: ")) {
                return line;
            }
        }
        return "";
    }

    private static void logLogProperties(Shell shell, Log log) {
        String persistInit = getprop(shell, "persist.log.tag.init");
        String initTag = getprop(shell, "log.tag.init");
        String persistTag = getprop(shell, "persist.log.tag");
        String logTag = getprop(shell, "log.tag");
        String persistLogSize = getprop(shell, "persist.logd.size");
        log.line("[i] log properties: persist.log.tag.init=" + show(persistInit)
                + ", log.tag.init=" + show(initTag)
                + ", persist.log.tag=" + show(persistTag)
                + ", log.tag=" + show(logTag)
                + ", persist.logd.size=" + show(persistLogSize) + "\n");
    }

    /** The level liblog picks for tag "init", in its own property order. */
    private static String effectiveInitLevel(Shell shell) {
        return firstLevel(
                getprop(shell, "persist.log.tag.init"),
                getprop(shell, "log.tag.init"),
                getprop(shell, "persist.log.tag"),
                getprop(shell, "log.tag"));
    }

    private static String firstLevel(String... values) {
        for (String value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return "";
    }

    /** True for W/E/F/A/S: levels that hide INFO before libbase builds the stream. */
    private static boolean blocksInfo(String level) {
        if (level == null || level.isEmpty()) {
            return false;
        }
        char c = Character.toUpperCase(level.charAt(0));
        return c == 'W' || c == 'E' || c == 'F' || c == 'A' || c == 'S';
    }

    /**
     * Sets a property liblog reads for init until its INFO log passes, and
     * records every changed value so the caller can put it back after the run.
     */
    private static boolean liftInitLogLevel(Shell shell, Map<String, String> changed, Log log) {
        String[] keys = {
                "log.tag.init", "log.tag", "persist.log.tag", "persist.log.tag.init",
        };
        for (String key : keys) {
            if (!blocksInfo(effectiveInitLevel(shell))) {
                break;
            }
            String before = getprop(shell, key);
            if ("VERBOSE".equals(before)) {
                continue;
            }
            shell.run("setprop " + key + " VERBOSE 2>&1", 15_000L);
            String after = getprop(shell, key);
            if ("VERBOSE".equals(after)) {
                changed.putIfAbsent(key, before);
                log.line("[i] set " + key + " to VERBOSE\n");
            } else {
                log.line("[!] setprop " + key + " VERBOSE refused (now "
                        + show(after) + ")\n");
            }
        }
        String effective = effectiveInitLevel(shell);
        if (!blocksInfo(effective)) {
            return true;
        }
        log.line("[!] init's INFO log is still filtered by " + show(effective)
                + ", so the hook cannot fire. Change Developer options > Logger buffer sizes, "
                + "then run again.\n");
        return false;
    }

    private static void restoreProps(Shell shell, Map<String, String> changed, Log log) {
        for (Map.Entry<String, String> entry : changed.entrySet()) {
            String value = entry.getValue() == null ? "" : entry.getValue();
            shell.run("setprop " + entry.getKey() + " "
                    + ShizukuBridge.shellQuote(value) + " 2>&1", 15_000L);
            String now = getprop(shell, entry.getKey());
            if (!now.equals(value)) {
                log.line("[!] could not restore " + entry.getKey() + " to "
                        + show(value) + " (now " + show(now) + ")\n");
            }
        }
    }

    private static String show(String value) {
        return value == null || value.isEmpty() ? "(empty)" : value;
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(String.format("%02x", b));
        }
        return out.toString();
    }
}
