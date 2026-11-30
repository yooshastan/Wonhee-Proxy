package com.yooshastan.wonheeproxy;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.UserManager;

/** One best-effort post-unlock fallback; service enforces real OS lockdown. */
public final class NativeLockdownBootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context,Intent intent){
        if(intent==null||!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction()))return;
        UserManager user=context.getSystemService(UserManager.class);
        if(user==null||!user.isUserUnlocked())return;
        try{
            if(NativeRecoveryMonitor.pausedForDisconnect(context)){
                NativeBootAudit.record(context,"boot","BOOT_COMPLETED · intentional disconnect; app recovery suspended");
                return;
            }
            if(!NativeLockdownSnapshot.present(context)){
                NativeBootAudit.record(context,"boot","BOOT_COMPLETED · no saved opt-in");
                return;
            }
            if(NativeAppRoutingService.running()){
                NativeBootAudit.record(context,"boot","BOOT_COMPLETED · service already running");
                return;
            }
            NativeBootAudit.record(context,"boot","BOOT_COMPLETED · requesting guarded restoration");
            context.startForegroundService(new Intent(context,NativeAppRoutingService.class).setAction(NativeAppRoutingService.BOOT_RECOVERY));
        }catch(RuntimeException failure){
            NativeBootAudit.record(context,"boot","BOOT_COMPLETED · request failed ("+failure.getClass().getSimpleName()+")");
        }
    }
}
