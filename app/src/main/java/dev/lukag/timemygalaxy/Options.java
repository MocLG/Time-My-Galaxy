package dev.lukag.timemygalaxy;

import android.content.Context;
import android.content.SharedPreferences;

/** The run options both the manual run and the boot run have to agree on. */
final class Options {

    private static final String PREFS = "wroot-ui";
    private static final String PREF_DISABLE_MODULES = "disable-modules";
    private static final String PREF_SOFT_REBOOT = "auto-soft-reboot";
    private static final String PREF_FORCE_DIRTYFRAG = "force-dirtyfrag";

    private Options() {
    }

    static boolean disableModules(Context context) {
        return prefs(context).getBoolean(PREF_DISABLE_MODULES, false);
    }

    static void setDisableModules(Context context, boolean value) {
        prefs(context).edit().putBoolean(PREF_DISABLE_MODULES, value).apply();
    }

    static boolean softReboot(Context context) {
        return prefs(context).getBoolean(PREF_SOFT_REBOOT, false);
    }

    static void setSoftReboot(Context context, boolean value) {
        prefs(context).edit().putBoolean(PREF_SOFT_REBOOT, value).apply();
    }

    /** Offers the DirtyFrag path even where it would not be offered by default. */
    static boolean forceDirtyFrag(Context context) {
        return prefs(context).getBoolean(PREF_FORCE_DIRTYFRAG, false);
    }

    static void setForceDirtyFrag(Context context, boolean value) {
        prefs(context).edit().putBoolean(PREF_FORCE_DIRTYFRAG, value).apply();
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
