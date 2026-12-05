package fq.router2.life_cycle;

import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import fq.router2.utils.LoggedBroadcastReceiver;
import fq.router2.utils.Receivers;

public class ExitingIntent extends Intent {
    private final static String ACTION_EXITING = "Exiting";

    public ExitingIntent() {
        setAction(ACTION_EXITING);
    }

    public static void register(final Handler handler) {
        Receivers.register(handler.getBaseContext(), new LoggedBroadcastReceiver() {
            @Override
            public void handle(Context context, Intent intent) {
                handler.onExiting();
            }
        }, new IntentFilter(ACTION_EXITING));
    }

    public static interface Handler {
        void onExiting();

        Context getBaseContext();
    }
}