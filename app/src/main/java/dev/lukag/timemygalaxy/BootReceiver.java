package dev.lukag.timemygalaxy;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Boot entry point for auto root. It only decides; the work runs in a thread
 * anchored by RunService, because a receiver must return in seconds and a
 * plant takes a minute.
 */
public class BootReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent == null ? null : intent.getAction();
        if (action == null) {
            return;
        }
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            return;
        }
        // Both are needed before anything runs: the store stages the payload and
        // the bridge is the transport an automatic run has without Shizuku.
        AdbBridge.init(context);
        PayloadStore.init(context);
        AutoRoot.onBoot(context.getApplicationContext());
    }
}
