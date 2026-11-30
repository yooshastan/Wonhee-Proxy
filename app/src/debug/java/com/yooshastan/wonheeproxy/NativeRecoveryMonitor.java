package com.yooshastan.wonheeproxy;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.PowerManager;
import android.os.SystemClock;
import android.os.UserManager;
import android.provider.Settings;
import android.util.Log;

/** Best-effort system alarm, not a second VPN or a root watchdog. */
public final class NativeRecoveryMonitor extends BroadcastReceiver {
    private static final String ACTION="com.yooshastan.wonheeproxy.RECOVERY_MONITOR_TICK";
    private static final String PREFS="native_recovery_monitor_v1";
    private static final long INTERVAL=60000L;
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);}
    private static int boot(Context c){
        try{return Settings.Global.getInt(c.getContentResolver(),Settings.Global.BOOT_COUNT,-1);}
        catch(RuntimeException e){return -1;}
    }
    private static boolean hint(Context c){
        // For a live service, use actual owned capture and public VPN APIs.
        // For an absent service, retain the old strict owner+lockdown hint;
        // if Android hides the owner, let system Always-on recover instead.
        if(NativeAppRoutingService.running())return NativeAppRoutingService.liveLockdownProof();
        try{return c.getPackageName().equals(Settings.Secure.getString(c.getContentResolver(),"always_on_vpn_app"))
                &&Settings.Secure.getInt(c.getContentResolver(),"always_on_vpn_lockdown",0)==1;}
        catch(RuntimeException e){return false;}
    }
    private static PendingIntent ticket(Context c,int flags){
        return PendingIntent.getBroadcast(c,8403,new Intent(c,NativeRecoveryMonitor.class).setAction(ACTION),flags|PendingIntent.FLAG_IMMUTABLE);
    }
    private static void receipt(Context c,String s){
        prefs(c).edit().putString("receipt",new java.util.Date()+" · "+s).commit();
        Log.i("WonheeAppRouting","RECOVERY MONITOR — "+s);
    }
    private static void schedule(Context c){
        AlarmManager alarm=c.getSystemService(AlarmManager.class);
        if(alarm==null)throw new IllegalStateException();
        long due=SystemClock.elapsedRealtime()+INTERVAL;
        alarm.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,due,ticket(c,PendingIntent.FLAG_UPDATE_CURRENT));
        prefs(c).edit().putLong("nextTickElapsed",due).commit();
    }
    static boolean pausedForDisconnect(Context c){return prefs(c).getBoolean("intentionalDisconnect",false);}
    static synchronized boolean pauseForDisconnect(Context c){
        // Durable suspension before opening Android settings. Retain the
        // user's monitor opt-in, snapshot and recovery budgets.
        if(!prefs(c).edit().putBoolean("intentionalDisconnect",true).commit())return false;
        disarm(c,"Paused for intentional disconnect");return true;
    }
    static synchronized boolean resumeAfterExplicitConnect(Context c){
        return prefs(c).edit().remove("intentionalDisconnect").commit();
    }
    static synchronized void enable(Context c){
        disarm(c,"Monitor reset by user");
        prefs(c).edit().remove("intentionalDisconnect").putBoolean("enabled",true).putInt("attempts",0).putInt("blockedRestarts",0).remove("lastServiceOutcome").remove("lastServiceStart").remove("lastTick").commit();
        receipt(c,"Enabled · awaiting verified Android lockdown session");
    }
    static synchronized void disable(Context c){
        prefs(c).edit().putBoolean("enabled",false).commit();
        disarm(c,"Disabled by user");
    }
    static synchronized void disarm(Context c,String why){
        try{
            prefs(c).edit().putBoolean("armed",false).remove("nextTickElapsed").commit();
            PendingIntent p=ticket(c,PendingIntent.FLAG_NO_CREATE);
            AlarmManager a=c.getSystemService(AlarmManager.class);
            if(p!=null){if(a!=null)a.cancel(p);p.cancel();}
            receipt(c,why);
        }catch(RuntimeException e){Log.w("WonheeAppRouting","RECOVERY MONITOR — disarm unconfirmed");}
    }
    static synchronized void verifiedActive(Context c){
        try{
            SharedPreferences p=prefs(c);
            if(pausedForDisconnect(c)||!p.getBoolean("enabled",false)||!NativeLockdownSnapshot.present(c)||!hint(c))return;
            int b=boot(c);if(b<0)return;
            if(p.getBoolean("armed",false)&&p.getInt("boot",-1)==b)return;
            int attempts=p.getInt("boot",-1)==b?p.getInt("attempts",0):0;
            if(attempts>=3)return;
            if(!p.edit().putInt("boot",b).putInt("attempts",attempts).putInt("blockedRestarts",p.getInt("boot",-1)==b?p.getInt("blockedRestarts",0):0).putBoolean("armed",true).commit())return;
            schedule(c);receipt(c,"Armed after verified active lockdown · inexact 60 s check");
        }catch(RuntimeException e){disarm(c,"Alarm unavailable: "+e.getClass().getSimpleName());}
    }
    @Override public void onReceive(Context context,Intent intent){
        if(intent==null||!ACTION.equals(intent.getAction()))return;
        synchronized(NativeRecoveryMonitor.class){
            try{
                SharedPreferences p=prefs(context);
                int b=boot(context),attempts=p.getInt("attempts",0);
                boolean opted=p.getBoolean("enabled",false),armed=p.getBoolean("armed",false);
                boolean same=b>=0&&p.getInt("boot",-1)==b,saved=NativeLockdownSnapshot.present(context),lock=hint(context);
                UserManager user=context.getSystemService(UserManager.class);
                if(pausedForDisconnect(context)||!opted||!armed||!same||!saved||!lock||user==null||!user.isUserUnlocked()){
                    disarm(context,"Monitor suspended · opt-in, boot, unlock, snapshot or lockdown proof unavailable; Android Always-on remains responsible for system recovery");return;
                }
                p.edit().putString("lastTick",new java.util.Date()+" · "+(NativeAppRoutingService.running()?"service present":"service absent"))
                    .putLong("lastTickElapsed",SystemClock.elapsedRealtime()).commit();
                if(NativeAppRoutingService.running()){schedule(context);return;}
                if(!NativeGuardLifecycle.monitorMayRequest(opted,armed,same,saved,lock,false,attempts)){
                    disarm(context,"Recovery budget exhausted · use manual retry or reset monitor");return;
                }
                if(VpnService.prepare(context)!=null){disarm(context,"VPN consent unavailable · open Android VPN settings");return;}
                if(!p.edit().putInt("attempts",attempts+1).commit()){disarm(context,"Recovery budget persistence failed");return;}
                schedule(context);
                receipt(context,"Missing service · requesting guarded recovery "+(attempts+1)+"/3");
                try{context.startForegroundService(new Intent(context,NativeAppRoutingService.class).setAction(NativeAppRoutingService.MONITOR_RECOVERY));}
                catch(RuntimeException denied){receipt(context,"Recovery launch denied: "+denied.getClass().getSimpleName());}
            }catch(RuntimeException failure){disarm(context,"Monitor check failed: "+failure.getClass().getSimpleName());}
        }
    }
    static synchronized void serviceEvent(Context c,String key,String value){
        // Receipts only, no profile/packet contents. Separate from alarm receipt.
        if(!"lastServiceStart".equals(key)&&!"lastServiceOutcome".equals(key))return;
        try{prefs(c).edit().putString(key,new java.util.Date()+" · "+value).commit();}
        catch(RuntimeException ignored){}
    }
    static synchronized boolean reserveBlockedRestart(Context c){
        try{
            SharedPreferences p=prefs(c);
            int b=boot(c),n=p.getInt("blockedRestarts",0);
            if(pausedForDisconnect(c)||!p.getBoolean("enabled",false)||!p.getBoolean("armed",false)||b<0||p.getInt("boot",-1)!=b
                ||!NativeLockdownSnapshot.present(c)||!hint(c)||n<0||n>=2||p.getInt("attempts",0)>=3)return false;
            if(!p.edit().putInt("blockedRestarts",n+1).commit())return false;
            schedule(c);
            receipt(c,"Guarded transient hold: reserved restart "+(n+1)+"/2; retained guard stays installed");
            return true;
        }catch(RuntimeException e){return false;}
    }
    static synchronized String summary(Context c){
        try{
            SharedPreferences p=prefs(c);
            PowerManager power=c.getSystemService(PowerManager.class);
            boolean exempt=power!=null&&power.isIgnoringBatteryOptimizations(c.getPackageName());
            return "Monitor: "+(pausedForDisconnect(c)?"Paused for disconnect":!p.getBoolean("enabled",false)?"Off":p.getBoolean("armed",false)?"Armed (inexact)":"Enabled · not armed")
                +" · attempts "+p.getInt("attempts",0)+"/3\nBattery optimization exemption: "+(exempt?"Yes":"No")
                +" · blocked restarts "+p.getInt("blockedRestarts",0)+"/2"
                +"\nLast alarm delivery: "+p.getString("lastTick","None")
                +"\nLast recovery request: "+p.getString("receipt","None")
                +"\nLast service start: "+p.getString("lastServiceStart","None")
                +"\nLast service outcome: "+p.getString("lastServiceOutcome","None");
        }catch(RuntimeException e){return "Monitor status unavailable";}
    }
}
