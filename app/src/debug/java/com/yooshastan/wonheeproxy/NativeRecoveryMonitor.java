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
        try{return Settings.Secure.getInt(c.getContentResolver(),"always_on_vpn_lockdown",0)==1;}
        catch(RuntimeException e){return false;}
    }
    private static PendingIntent ticket(Context c,int flags){
        return PendingIntent.getBroadcast(c,8403,new Intent(c,NativeRecoveryMonitor.class).setAction(ACTION),flags|PendingIntent.FLAG_IMMUTABLE);
    }
    private static void receipt(Context c,String s){
        prefs(c).edit().putString("receipt",new java.util.Date()+" · "+s).apply();
        Log.i("WonheeAppRouting","RECOVERY MONITOR — "+s);
    }
    private static void schedule(Context c){
        AlarmManager alarm=c.getSystemService(AlarmManager.class);
        if(alarm==null)throw new IllegalStateException();
        alarm.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,SystemClock.elapsedRealtime()+INTERVAL,ticket(c,PendingIntent.FLAG_UPDATE_CURRENT));
    }
    static synchronized void enable(Context c){
        disarm(c,"Monitor reset by user");
        prefs(c).edit().putBoolean("enabled",true).putInt("attempts",0).commit();
        receipt(c,"Enabled · awaiting verified strict lockdown session");
    }
    static synchronized void disable(Context c){
        prefs(c).edit().putBoolean("enabled",false).commit();
        disarm(c,"Disabled by user");
    }
    static synchronized void disarm(Context c,String why){
        try{
            prefs(c).edit().putBoolean("armed",false).commit();
            PendingIntent p=ticket(c,PendingIntent.FLAG_NO_CREATE);
            AlarmManager a=c.getSystemService(AlarmManager.class);
            if(p!=null){if(a!=null)a.cancel(p);p.cancel();}
            receipt(c,why);
        }catch(RuntimeException e){Log.w("WonheeAppRouting","RECOVERY MONITOR — disarm unconfirmed");}
    }
    static synchronized void verifiedActive(Context c){
        try{
            SharedPreferences p=prefs(c);
            if(!p.getBoolean("enabled",false)||!NativeLockdownSnapshot.present(c)||!hint(c))return;
            int b=boot(c);if(b<0)return;
            if(p.getBoolean("armed",false)&&p.getInt("boot",-1)==b)return;
            int attempts=p.getInt("boot",-1)==b?p.getInt("attempts",0):0;
            if(attempts>=3)return;
            if(!p.edit().putInt("boot",b).putInt("attempts",attempts).putBoolean("armed",true).commit())return;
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
                if(!opted||!armed||!same||!saved||!lock||user==null||!user.isUserUnlocked()){
                    disarm(context,"Monitor suspended · opt-in, boot, unlock, snapshot or lockdown hint missing");return;
                }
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
    static synchronized String summary(Context c){
        try{
            SharedPreferences p=prefs(c);
            PowerManager power=c.getSystemService(PowerManager.class);
            boolean exempt=power!=null&&power.isIgnoringBatteryOptimizations(c.getPackageName());
            return "Monitor: "+(!p.getBoolean("enabled",false)?"Off":p.getBoolean("armed",false)?"Armed (inexact)":"Enabled · not armed")
                +" · attempts "+p.getInt("attempts",0)+"/3\nBattery optimization exemption: "+(exempt?"Yes":"No")
                +"\nLast monitor receipt: "+p.getString("receipt","None");
        }catch(RuntimeException e){return "Monitor status unavailable";}
    }
}
