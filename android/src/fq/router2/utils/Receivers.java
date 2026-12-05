package fq.router2.utils;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.IntentFilter;
import android.os.Build;

/**
 * targetSdk 34 requires an explicit RECEIVER_EXPORTED / RECEIVER_NOT_EXPORTED flag when a
 * receiver is registered for a non-system broadcast, otherwise the platform throws
 * SecurityException. Every broadcast this app registers for is sent by the app itself.
 */
public class Receivers {

    public static void register(Context context, BroadcastReceiver receiver, IntentFilter filter) {
        if (Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            context.registerReceiver(receiver, filter);
        }
    }
}
