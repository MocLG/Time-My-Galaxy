package dev.lukag.timemygalaxy;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.os.LocaleListCompat;

import java.util.Locale;

/**
 * Applies and reads the per-app language via {@link AppCompatDelegate}.
 * Persistence is handled by AndroidX {@code AppLocalesMetadataHolderService}
 * on Android 12 and by the platform {@code LocaleManager} on Android 13+.
 */
final class LocaleHelper {

    static final String TAG_SYSTEM = "";
    static final String TAG_ENGLISH = "en";
    static final String TAG_PORTUGUESE = "pt";
    static final String TAG_SPANISH = "es";
    static final String TAG_FRENCH = "fr";
    static final String TAG_GERMAN = "de";

    private LocaleHelper() {
    }

    /** Returns {@link #TAG_SYSTEM}, {@link #TAG_ENGLISH}, or {@link #TAG_PORTUGUESE}. */
    @NonNull
    static String getSelectedTag() {
        LocaleListCompat locales = AppCompatDelegate.getApplicationLocales();
        if (locales.isEmpty()) {
            return TAG_SYSTEM;
        }
        Locale first = locales.get(0);
        if (first == null) {
            return TAG_SYSTEM;
        }
        String language = first.getLanguage();
        if ("pt".equalsIgnoreCase(language)) {
            return TAG_PORTUGUESE;
        }
        if ("en".equalsIgnoreCase(language)) {
            return TAG_ENGLISH;
        }
        if ("es".equalsIgnoreCase(language)) {
            return TAG_SPANISH;
        }
        if ("fr".equalsIgnoreCase(language)) {
            return TAG_FRENCH;
        }
        if ("de".equalsIgnoreCase(language)) {
            return TAG_GERMAN;
        }
        return TAG_SYSTEM;
    }

    /** Applies the locale via AppCompatDelegate (recreates the activity if changed). */
    static void setLocale(@NonNull String localeTag) {
        if (localeTag.equals(getSelectedTag())) {
            return;
        }
        LocaleListCompat locales = localeTag.isEmpty()
                ? LocaleListCompat.getEmptyLocaleList()
                : LocaleListCompat.forLanguageTags(localeTag);
        AppCompatDelegate.setApplicationLocales(locales);
    }

    /** Returns the display label for the currently selected app language. */
    @NonNull
    static String getDisplayName(@NonNull Context context) {
        String tag = getSelectedTag();
        if (TAG_ENGLISH.equals(tag)) {
            return context.getString(R.string.language_en);
        }
        if (TAG_PORTUGUESE.equals(tag)) {
            return context.getString(R.string.language_pt);
        }
        if (TAG_SPANISH.equals(tag)) {
            return context.getString(R.string.language_es);
        }
        if (TAG_FRENCH.equals(tag)) {
            return context.getString(R.string.language_fr);
        }
        if (TAG_GERMAN.equals(tag)) {
            return context.getString(R.string.language_de);
        }
        return context.getString(R.string.language_system);
    }
}
