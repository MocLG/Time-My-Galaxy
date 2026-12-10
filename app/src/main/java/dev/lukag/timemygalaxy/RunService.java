package dev.lukag.timemygalaxy;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

import androidx.core.app.NotificationCompat;
import androidx.core.app.ServiceCompat;
import androidx.core.content.ContextCompat;

/**
 * Foreground anchor for a run so supervision continues with the screen off.
 * The run itself never depends on this service.
 */
public class RunService extends Service {

    private static final String CHANNEL = "run";
    private static final int ID = 0x5752;
    private static final int RESULT_ID = ID + 1;
    private static volatile RunService instance;
    private static volatile boolean stopWhenReady;
    private static volatile String latest = "";

    private PowerManager.WakeLock wakeLock;
    private String build = "?";
    private boolean specialUse;

    static void start(Context context, String build) {
        latest = "";
        Intent intent = new Intent(context, RunService.class).putExtra("build", build);
        try {
            ContextCompat.startForegroundService(context, intent);
        } catch (Throwable ignored) {
        }
    }

    static void update(String text) {
        // Remembered as well as posted: at boot the service can be created a
        // second or two after the run starts, and every stage written in that
        // window used to be dropped, so the shade showed nothing and then
        // jumped straight to the last line.
        latest = text;
        RunService service = instance;
        if (service != null) {
            service.notify(text);
        }
    }

    /**
     * Leaves the outcome in the shade after the anchor is gone. The foreground
     * notification disappears with the service, so the final line used to be
     * unreadable: the run looked like it simply stopped after the last stage.
     */
    static void result(Context context, String text) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        channel(context);
        Intent open = new Intent(context, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent content = PendingIntent.getActivity(context, 0, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification notification = new NotificationCompat.Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_stat_run)
                .setContentTitle("Time My Galaxy")
                .setContentText(text)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setContentIntent(content)
                .build();
        try {
            manager.notify(RESULT_ID, notification);
        } catch (Throwable ignored) {
        }
    }

    /** True when a notification posted now would actually be seen. */
    static boolean notificationsAllowed(Context context) {
        if (Build.VERSION.SDK_INT < 33) {
            return true;
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        return manager != null && manager.areNotificationsEnabled();
    }

    /**
     * The shell user can grant the notification permission for this package,
     * which is the same switch the prompt sets and needs no UI. Auto root runs
     * at boot with nobody to ask, so it uses this first and the caller falls
     * back to the prompt only when no shell answers.
     */
    static boolean grantNotifications(Context context) {
        if (notificationsAllowed(context)) {
            return true;
        }
        Shell.capture("pm grant " + context.getPackageName()
                + " android.permission.POST_NOTIFICATIONS", 10_000L, null, null);
        // The notification manager caches the answer, so give the grant a moment
        // to land before deciding the shell could not do it.
        for (int i = 0; i < 5; i++) {
            if (notificationsAllowed(context)) {
                return true;
            }
            try {
                Thread.sleep(200L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return notificationsAllowed(context);
    }

    static void stop(Context context) {
        if (instance == null) {
            // A run that bails out in its first milliseconds stops the anchor
            // before the system ever created it. Stopping a startForegroundService()
            // that has not reached startForeground() makes the system throw
            // ForegroundServiceDidNotStartInTimeException at the app, so the stop
            // waits for onCreate instead, which is where the notification is set.
            stopWhenReady = true;
            return;
        }
        try {
            context.stopService(new Intent(context, RunService.class));
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        PowerManager power = getSystemService(PowerManager.class);
        if (power != null) {
            wakeLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "TimeMyGalaxy:run");
            wakeLock.acquire(10 * 60 * 1000L);
        }
        channel(this);
        // Foreground here, not in onStartCommand: the run can end while the
        // intent is still queued, and a service that never called
        // startForeground() is a crash the moment it is stopped.
        notify(latest.isEmpty() ? "Starting" : latest);
        if (stopWhenReady) {
            stopWhenReady = false;
            stopSelf();
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null) {
            String value = intent.getStringExtra("build");
            if (value != null) {
                build = value;
            }
        }
        if (latest.isEmpty()) {
            notify("Supervising " + build);
        }
        return START_NOT_STICKY;
    }

    private void notify(String text) {
        Intent open = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent content = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification notification = new NotificationCompat.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_stat_run)
                .setContentTitle("Time My Galaxy")
                .setContentText(text)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setContentIntent(content)
                .build();
        int type = Build.VERSION.SDK_INT >= 34
                ? ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC : 0;
        if (specialUse) {
            type = ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE;
        }
        try {
            ServiceCompat.startForeground(this, ID, notification, type);
        } catch (Throwable t) {
            // Android 15 turns away a dataSync foreground service started from
            // BOOT_COMPLETED, which is exactly how auto root begins: without a
            // second type there is no anchor and no progress notification at
            // all. specialUse is the one type that is still allowed there, so
            // the run is retried with it and the choice is remembered.
            if (!specialUse) {
                try {
                    ServiceCompat.startForeground(this, ID, notification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
                    specialUse = true;
                } catch (Throwable ignored) {
                    // The run continues even when the system refuses the anchor.
                }
            }
        }
    }

    private static void channel(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(CHANNEL, "Exploit runs",
                NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Keeps a running exploit supervised");
        manager.createNotificationChannel(channel);
    }

    @Override
    public void onDestroy() {
        instance = null;
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
