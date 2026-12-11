package dev.lukag.timemygalaxy;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Stages one build's exploit payload into /data/local/tmp/wr through Shizuku.
 * Everything runs as uid 2000; the app sandbox never executes anything.
 *
 * The source directory is the verified bundle in the app's files directory,
 * populated by PayloadChannel. Nothing is bundled in the APK.
 *
 * Both providers stage their daemon to the same remote name, because the
 * helper script always bind-mounts /data/local/tmp/wr/ksud. Which flavour is
 * in that file is told to the helper by /data/local/tmp/wr/provider.
 */
final class PayloadStore {

    interface Log {
        void line(String text);
    }

    static final String REMOTE_DIR = "/data/local/tmp/wr";
    static final String REMOTE_KSUD = REMOTE_DIR + "/ksud";
    static final String PROVIDER_REMOTE = REMOTE_DIR + "/provider";
    static final String OPTS_REMOTE = REMOTE_DIR + "/opts";

    /** Required in every bundle, whichever provider is selected. */
    static final String[] FILES = {"wr_timerfd", "wr_exec", "ksud"};

    private static volatile Context app;

    private PayloadStore() {
    }

    /** Called from the entry points that stage a payload, app or boot receiver. */
    static void init(Context context) {
        app = context.getApplicationContext();
    }

    static String remotePath(String name) {
        return REMOTE_DIR + "/" + name;
    }

    static File ksudFor(File dir, Provider provider) {
        return new File(dir, provider.payloadFile);
    }

    static boolean isStaged(File dir, String build, Provider provider) {
        if (!usableBuild(build) || dir == null) {
            return false;
        }
        try {
            File ksud = ksudFor(dir, provider);
            if (!ksud.isFile()) {
                return false;
            }
            if (!digest(new File(dir, "wr_timerfd")).equalsIgnoreCase(
                    remoteDigest(remotePath("wr_timerfd")))) {
                return false;
            }
            if (!digest(new File(dir, "wr_exec")).equalsIgnoreCase(
                    remoteDigest(remotePath("wr_exec")))) {
                return false;
            }
            if (!digest(ksud).equalsIgnoreCase(remoteDigest(REMOTE_KSUD))) {
                return false;
            }
            return provider.id.equals(remoteText(PROVIDER_REMOTE));
        } catch (Exception e) {
            return false;
        }
    }

    static void stageAll(File dir, String build, Provider provider, Log log) throws Exception {
        if (!usableBuild(build) || dir == null) {
            throw new IOException("bad payload build id: " + build);
        }
        List<String> missing = missing(dir, provider);
        if (!missing.isEmpty()) {
            throw new IOException("payload " + build + " is incomplete: missing "
                    + String.join(", ", missing));
        }
        ensureRemoteDir();
        File staged = stageDir();

        for (String name : FILES) {
            File local = name.equals("ksud") ? ksudFor(dir, provider) : new File(dir, name);
            String remote = remotePath(name);
            String localDigest = digest(local);
            log.line("[*] staging " + remote + " (" + local.length() + " bytes, "
                    + provider.label + ")");
            copyToDevice(copyToStage(local, staged), remote, "755");
            String remoteDigest = remoteDigest(remote);
            if (!localDigest.equalsIgnoreCase(remoteDigest)) {
                throw new IOException("hash mismatch for " + remote
                        + " (local " + localDigest + ", remote " + remoteDigest + ")");
            }
            log.line("[+] " + remote + " sha256=" + localDigest);
        }

        writeProvider(provider, log);
    }

    /**
     * Run options the helper reads before it acts. Rewritten for every run, so
     * a leftover file can never disable modules or reboot the phone on its own.
     */
    static void writeOpts(boolean disableModules, boolean softReboot, Log log)
            throws Exception {
        String body = "# Time My Galaxy run options\n"
                + "disable_modules=" + (disableModules ? 1 : 0) + "\n"
                + "soft_reboot=" + (softReboot ? 1 : 0) + "\n";
        putText(OPTS_REMOTE, "644", body);
        log.line("[i] options: modules " + (disableModules ? "disabled" : "untouched")
                + ", soft reboot " + (softReboot ? "after root" : "off"));
    }

    /** The helper reads this to pick the late-load arguments and manager package. */
    static void writeProvider(Provider provider, Log log) throws Exception {
        putText(PROVIDER_REMOTE, "644", provider.id);
        String after = remoteText(PROVIDER_REMOTE);
        if (!provider.id.equals(after)) {
            throw new IOException("provider marker reads '" + after + "', want '"
                    + provider.id + "'");
        }
        log.line("[+] " + PROVIDER_REMOTE + " = " + provider.id);
    }

    static boolean usableBuild(String build) {
        return build != null && !build.isEmpty()
                && !".".equals(build) && !"..".equals(build)
                && build.matches("[A-Za-z0-9._-]+");
    }

    private static List<String> missing(File dir, Provider provider) {
        List<String> missing = new ArrayList<>();
        for (String name : FILES) {
            File local = name.equals("ksud") ? ksudFor(dir, provider) : new File(dir, name);
            if (!local.isFile()) {
                missing.add(local.getName());
            }
        }
        return missing;
    }

    /**
     * Files go out through the shell rather than a byte pipe: the app copies
     * each one to its external files directory, which uid 2000 can read, and
     * the shell copies it the rest of the way into /data/local/tmp. That works
     * over the adb port with no Shizuku, and over Shizuku unchanged.
     */
    private static File copyToStage(File source, File staged) throws IOException {
        File target = new File(staged, source.getName());
        try (InputStream in = new FileInputStream(source);
             OutputStream output = new FileOutputStream(target)) {
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = in.read(buffer)) > 0) {
                output.write(buffer, 0, read);
            }
        }
        return target;
    }

    /**
     * Copies one app-private file into the external stage directory, the only
     * place uid 2000 can read. App updates sit in the app's cache directory,
     * which the shell cannot open, so they are copied here before the shell
     * moves them to their final path.
     */
    static File stageCopy(File source) throws IOException {
        return copyToStage(source, stageDir());
    }

    private static void putText(String remote, String mode, String text) throws Exception {
        File staged = stageDir();
        File target = new File(staged, "text");
        try (OutputStream output = new FileOutputStream(target)) {
            output.write(text.getBytes(StandardCharsets.UTF_8));
        }
        copyToDevice(target, remote, mode);
    }

    /**
     * Puts one app-private file where uid 2000 can reach it and lets the shell
     * move it to its final path. Used for every staged file, including the
     * manager apk and app updates, so none of them need Shizuku.
     */
    static void copyToDevice(File source, String remote, String mode) throws Exception {
        String command = "mkdir -p " + ShizukuBridge.shellQuote(REMOTE_DIR)
                + " && rm -f " + ShizukuBridge.shellQuote(remote)
                + " && cp " + ShizukuBridge.shellQuote(source.getAbsolutePath())
                + " " + ShizukuBridge.shellQuote(remote)
                + " && chmod " + mode + " " + ShizukuBridge.shellQuote(remote)
                + " && echo copied";
        Shell.Result result = Shell.capture(command, 60_000L, null, null);
        if (!result.out.contains("copied")) {
            throw new IOException("cannot copy " + remote + ": "
                    + (result.out.trim().isEmpty() ? "no output" : result.out.trim()));
        }
    }

    /** A directory the shell can read without any transport of its own. */
    private static File stageDir() throws IOException {
        Context context = app;
        if (context == null) {
            throw new IOException("payload store is not initialised");
        }
        File base = context.getExternalFilesDir(null);
        if (base == null) {
            throw new IOException("external files directory is not available");
        }
        File staged = new File(base, "stage");
        if (!staged.isDirectory() && !staged.mkdirs() && !staged.isDirectory()) {
            throw new IOException("cannot create " + staged);
        }
        return staged;
    }

    private static void ensureRemoteDir() throws Exception {
        String out = Shell.capture("mkdir -p " + ShizukuBridge.shellQuote(REMOTE_DIR)
                + " && echo ok", 10_000L, null, null).out.trim();
        if (!out.contains("ok")) {
            throw new IOException("cannot create " + REMOTE_DIR
                    + (out.isEmpty() ? "" : ": " + out));
        }
    }

    private static String remoteText(String remote) throws Exception {
        String out = Shell.capture("cat " + ShizukuBridge.shellQuote(remote),
                10_000L, REMOTE_DIR, null).out.trim();
        return out.startsWith("error:") ? null : out;
    }

    private static String remoteDigest(String remote) throws Exception {
        String out = Shell.capture("sha256sum " + ShizukuBridge.shellQuote(remote),
                15_000L, REMOTE_DIR, null).out.trim();
        String[] parts = out.split("\\s+");
        if (parts.length == 0 || !parts[0].matches("[0-9a-fA-F]{64}")) {
            throw new IOException("sha256sum produced no usable output for " + remote
                    + (out.isEmpty() ? " (empty)" : " (" + out + ")"));
        }
        return parts[0];
    }

    static String digest(File file) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = in.read(buffer)) > 0) {
                md.update(buffer, 0, read);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : md.digest()) {
            hex.append(String.format(Locale.US, "%02x", b));
        }
        return hex.toString();
    }
}
