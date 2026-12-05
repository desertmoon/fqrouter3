package fq.router2.life_cycle;

import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import fq.router2.utils.LoggedBroadcastReceiver;
import fq.router2.utils.Receivers;

public class LaunchedIntent extends Intent {
    public final static String ACTION_LAUNCHED = "Launched";

    public LaunchedIntent(boolean isVpnMode) {
        setAction(ACTION_LAUNCHED);
        putExtra("isVpnMode", isVpnMode);
    }

    public static void register(final Handler handler) {
        Receivers.register(handler.getBaseContext(), new LoggedBroadcastReceiver() {
            @Override
            public void handle(Context context, Intent intent) {
                handler.onLaunched(intent.getBooleanExtra("isVpnMode", false));
            }
        }, new IntentFilter(ACTION_LAUNCHED));
    }

    public static interface Handler {
        void onLaunched(boolean isVpnMode);

        Context getBaseContext();
    }
}
