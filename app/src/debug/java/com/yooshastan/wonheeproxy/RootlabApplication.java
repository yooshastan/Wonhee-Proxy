package com.yooshastan.wonheeproxy;

import android.app.Application;

/**
 * Debug package uses the native VpnService for explicitly configured Android
 * Always-on lockdown; no legacy callback, background root job or traffic monitor. Only
 * explicit, user-initiated actions in RootlabTwoPeerActivity may operate
 * the kernel WireGuard links. The official application is unchanged.
 */
public final class RootlabApplication extends Application {
    @Override public void onCreate() {
        super.onCreate();
    }
}
