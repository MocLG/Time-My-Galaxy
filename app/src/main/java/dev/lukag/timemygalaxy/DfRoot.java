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
import java.io.InputStreamReader;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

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

    static String kernelRelease() {
        return System.getProperty("os.version", "unknown");
    }

    /**
     * Off 6.1 only, forced or not: DirtyFrag does not land there at all, so
     * offering it would just burn a boot that the firmware payload can still
     * use. The force switch picks this path early; it does not widen it.
     */
    static boolean eligible(Context context) {
        return !kernelRelease().startsWith("6.1");
    }

    static boolean suPresent() {
        return new File("/system/bin/su").exists();
    }

    static boolean hookedThisBoot() {
        return new File(HOOK_MUTEX).exists();
    }

    static int run(Context context, Log log) throws Exception {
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

        String logTag = property("persist.log.tag", "");
        if (!logTag.isEmpty() && Character.toUpperCase(logTag.charAt(0)) == 'S') {
            log.line("[!] Developer options > Log buffer size is Off; set it to any "
                    + "other value and retry\n");
            return 2;
        }

        // DirtyFrag stages ksud from the manager, and on Samsung that is
        // required to be diabl0w's fork, which the caller has just pinned.
        String suManagerPackage = Provider.SAMSUNG.packageName;
        android.content.pm.ApplicationInfo manager;
        try {
            manager = context.getPackageManager().getApplicationInfo(suManagerPackage, 0);
        } catch (android.content.pm.PackageManager.NameNotFoundException e) {
            log.line("[!] " + suManagerPackage + " is not installed; pin it first\n");
            return 2;
        }
        if (manager.nativeLibraryDir == null
                || !new File(manager.nativeLibraryDir, "libksud.so").exists()) {
            log.line("[!] " + suManagerPackage + " ships no libksud.so; DirtyFrag stages "
                    + "ksud from the manager\n");
            return 2;
        }

        File bin = new File(context.getApplicationInfo().nativeLibraryDir, NATIVE_BIN);
        if (!bin.isFile()) {
            log.line("[!] " + NATIVE_BIN + " is missing from the APK\n");
            return 2;
        }
        stage(context, manager, log);

        IpSecManager ipsec = (IpSecManager) context.getSystemService(Context.IPSEC_SERVICE);
        if (ipsec == null) {
            log.line("[!] IpSecManager unavailable\n");
            return 2;
        }
        IpSecManager.UdpEncapsulationSocket encap = ipsec.openUdpEncapsulationSocket();
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        IpSecManager.SecurityParameterIndex spi = ipsec.allocateSecurityParameterIndex(loopback);
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        DatagramSocket sender = new DatagramSocket();
        int senderPort = sender.getLocalPort();
        sender.close();
        IpSecTransform transform = new IpSecTransform.Builder(context)
                .setEncryption(new IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, key))
                .setIpv4Encapsulation(encap, senderPort)
                .buildTransportModeTransform(loopback, spi);
        try {
            return runBinary(bin, log, encap.getPort(), spi.getSpi(), key, senderPort);
        } finally {
            transform.close();
            spi.close();
            encap.close();
        }
    }

    /**
     * The kernel-side helper reads its options out of the app's device
     * encrypted preferences, so the switches have to be written there before
     * the module can consult them.
     */
    private static void stage(Context context, android.content.pm.ApplicationInfo manager,
            Log log) throws Exception {
        // Everything here has to sit beside the prefs the helper reads: bootstrap
        // execs /data/user_de/0/<pkg>/ksud, so staging into the credential-protected
        // /data/user/0/<pkg>/ would leave it looking at a path that never exists.
        Context de = context.createDeviceProtectedStorageContext();
        File home = de.getFilesDir().getParentFile();
        SharedPreferences.Editor edit = de.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString("su_manager", manager.packageName)
                .putBoolean("soft_reboot", Options.softReboot(context))
                .putBoolean("disable_modules", Options.disableModules(context));
        if (!edit.commit()) {
            log.line("[!] cannot write " + PREFS_NAME + ".xml for the helper\n");
        }
        copy(new File(manager.nativeLibraryDir, "libksud.so"), new File(home, "ksud"));
        copy(new File(context.getApplicationInfo().nativeLibraryDir, "libbootstrap.so"),
                new File(home, "bootstrap"));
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

    private static String property(String key, String fallback) {
        try {
            Class<?> cls = Class.forName("android.os.SystemProperties");
            return (String) cls.getMethod("get", String.class, String.class)
                    .invoke(null, key, fallback);
        } catch (Exception e) {
            return fallback;
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(String.format("%02x", b));
        }
        return out.toString();
    }
}
