package dev.lukag.timemygalaxy;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Re-roots the device after a real reboot, without anyone opening the app.
 *
 * Two rules keep it from bootlooping:
 *  - a run that does not finish leaves "pending" behind, and finding that on
 *    the next boot means the phone went down mid-run, so the feature turns
 *    itself off instead of trying again;
 *  - a run that finishes badly turns it off on the spot.
 * Both are one-shot: the user turns it back on after reading the reason.
 */
final class AutoRoot {

    private static final String PREFS = "auto-root";
    private static final String PREF_ENABLED = "enabled";
    private static final String PREF_PENDING = "pending";
    private static final String PREF_FAILURES = "failures";
    private static final String PREF_NOTE = "note";
    private static final long SHELL_WAIT_MS = 3 * 60 * 1000L;
    private static final long DONE_WAIT_MS = 6 * 60 * 1000L;
    private static final long POLL_MS = 1000L;

    private AutoRoot() {
    }

    static boolean enabled(Context context) {
        return prefs(context).getBoolean(PREF_ENABLED, false);
    }

    static void setEnabled(Context context, boolean value) {
        SharedPreferences.Editor edit = prefs(context).edit().putBoolean(PREF_ENABLED, value);
        if (value) {
            edit.remove(PREF_NOTE).putInt(PREF_FAILURES, 0);
        }
        edit.apply();
    }

    static String note(Context context) {
        return prefs(context).getString(PREF_NOTE, "");
    }

    /**
     * Called from the boot receiver. A pending marker means the previous
     * attempt never reported back, which is exactly the shape of a panic
     * reboot, so this stops instead of trying again.
     */
    static void onBoot(Context context) {
        if (!enabled(context)) {
            return;
        }
        SharedPreferences prefs = prefs(context);
        // The ledger is keyed on the kernel boot id, so a non-null reason means
        // this is still the same kernel boot: a soft reboot, where root is still
        // loaded and the pending marker was simply cut off mid-run. That is not
        // the panic shape, so it must not disable the feature.
        if (RunStore.blockReason(context) != null) {
            prefs.edit().putBoolean(PREF_PENDING, false).apply();
            return;
        }
        if (prefs.getBoolean(PREF_PENDING, false)) {
            int failures = prefs.getInt(PREF_FAILURES, 0) + 1;
            prefs.edit()
                    .putBoolean(PREF_PENDING, false)
                    .putBoolean(PREF_ENABLED, false)
                    .putInt(PREF_FAILURES, failures)
                    .putString(PREF_NOTE, "The last automatic run never finished; a run "
                            + "that does not report back usually means the phone rebooted "
                            + "during it. Turned off so it cannot loop.")
                    .apply();
            RunService.stop(context);
            return;
        }
        start(context);
    }

    /** Runs the exploit in the background; the caller has already checked the toggle. */
    static void start(Context context) {
        if (!enabled(context)) {
            return;
        }
        prefs(context).edit().putBoolean(PREF_PENDING, true).apply();
        RunService.start(context, "auto root");
        final Context app = context.getApplicationContext();
        Thread thread = new Thread(() -> execute(app), "auto-root");
        thread.setDaemon(true);
        thread.start();
    }

    private static void execute(Context context) {
        Shell.Log log = text -> RunService.update(text.trim());
        boolean planted = false;
        RunStore.Begin record = null;
        try {
            if (!waitForShell(log)) {
                fail(context, "no shell appeared after boot (adb port and Shizuku both off)");
                return;
            }
            PayloadChannel.Resolution resolution =
                    PayloadChannel.resolve(context, text -> log.line(text));
            if (!resolution.ok()) {
                fail(context, "no payload for this build: "
                        + (resolution.error == null ? "unsupported firmware" : resolution.error));
                return;
            }
            Targets.Target target = resolution.target;
            Provider provider = Provider.selected(context);
            if (!target.providers.contains(provider.id)) {
                provider = Provider.LEGACY;
            }
            if (RunStore.blockReason(context) != null) {
                fail(context, "this boot already planted a payload");
                return;
            }
            PayloadStore.stageAll(target.dir, target.build, provider,
                    text -> log.line(text));
            PayloadStore.writeOpts(Options.disableModules(context),
                    Options.softReboot(context), text -> log.line(text));

            record = RunStore.begin(context, target.build, target.verified, target.rev, false);
            RunStore.markPlanted(context, target.build);
            planted = true;
            RunService.update("Planting " + target.build);
            Shell.capture(Runner.exportedLaunchCommand(), 20_000L,
                    PayloadStore.REMOTE_DIR, log);

            String pid = "";
            long until = System.currentTimeMillis() + 20_000L;
            while (System.currentTimeMillis() < until) {
                String now = Runner.pid(log);
                if (now != null && !now.isEmpty()) {
                    pid = now;
                    break;
                }
                if (now == null) {
                    break;
                }
                sleep();
            }
            if (pid.isEmpty()) {
                RunStore.finish(context, record, "did not start",
                        "no wr_timerfd process after launch", false, false);
                fail(context, "the payload did not start");
                return;
            }

            String tail = "";
            long done = System.currentTimeMillis() + DONE_WAIT_MS;
            boolean finished = false;
            while (System.currentTimeMillis() < done) {
                tail = Runner.loadTail(log);
                if (!tail.startsWith("error:") && tail.contains("done")) {
                    finished = true;
                    break;
                }
                if (Runner.pid(log) != null && Runner.pid(log).isEmpty()) {
                    break;
                }
                sleep();
            }
            if (finished) {
                // "done" is the helper's word, not proof of root: su has to
                // answer before this counts as a restored session.
                boolean rooted = false;
                for (int i = 0; i < 3 && !rooted; i++) {
                    rooted = Shell.capture("su -c id", 20_000L, PayloadStore.REMOTE_DIR, log)
                            .out.contains("uid=0");
                    if (!rooted) {
                        sleep();
                    }
                }
                if (!rooted) {
                    RunStore.finish(context, record, "done, no root",
                            "helper reported done but su did not return uid=0", false, false);
                    fail(context, "the run finished but su did not return root");
                    return;
                }
                harden(context, log, pid);
                RunStore.finish(context, record, "done", "automatic run", true, false);
                prefs(context).edit().putBoolean(PREF_PENDING, false)
                        .putInt(PREF_FAILURES, 0).apply();
                RunService.update("Root restored");
            } else {
                RunStore.finish(context, record, "timeout", "no done marker",
                        false, false);
                fail(context, "the run did not report done");
            }
        } catch (Throwable t) {
            if (planted && record != null) {
                RunStore.finish(context, record, "error", message(t), false, false);
            }
            fail(context, message(t));
        } finally {
            RunService.stop(context);
        }
    }

    /**
     * The parked process has to survive until the next reboot, so keep LMKD off
     * it and stop a killed run from panicking the kernel. Best effort.
     */
    private static void harden(Context context, Shell.Log log, String pid) {
        if (pid != null && pid.matches("\\d+")) {
            Shell.capture("su -c " + quote("echo -1000 > /proc/" + pid
                    + "/oom_score_adj"), 15_000L, PayloadStore.REMOTE_DIR, log);
        }
        Shell.capture("su -c " + quote("echo 0 > /proc/sys/kernel/panic_on_oops"),
                15_000L, PayloadStore.REMOTE_DIR, log);
    }

    private static String quote(String value) {
        return ShizukuBridge.shellQuote(value);
    }

    private static boolean waitForShell(Shell.Log log) {
        long until = System.currentTimeMillis() + SHELL_WAIT_MS;
        while (System.currentTimeMillis() < until) {
            String out = Shell.capture("id", 5000L, PayloadStore.REMOTE_DIR, log).out;
            if (out.contains("uid=2000") || out.contains("uid=0")) {
                return true;
            }
            sleep();
        }
        return false;
    }

    private static void fail(Context context, String reason) {
        prefs(context).edit()
                .putBoolean(PREF_PENDING, false)
                .putBoolean(PREF_ENABLED, false)
                .putString(PREF_NOTE, "Automatic root turned itself off: " + reason + ".")
                .apply();
        RunService.update("Auto root off: " + reason);
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static void sleep() {
        try {
            Thread.sleep(POLL_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String message(Throwable t) {
        String text = t.getMessage();
        return text == null || text.isEmpty() ? t.getClass().getSimpleName() : text;
    }
}
