package com.yooshastan.wonheeproxy;

import android.content.Context;
import android.content.SharedPreferences;
import android.provider.Settings;
import android.util.Log;

/** Only bounded redacted lifecycle receipts; no configuration or packet data. */
final class NativeBootAudit {
    private static final String PREFS="native_boot_audit_v1";
    private static int boot(Context c){
        try{return Settings.Global.getInt(c.getContentResolver(),Settings.Global.BOOT_COUNT,-1);}
        catch(RuntimeException failure){return -1;}
    }
    static synchronized void record(Context c,String key,String value){
        try{
            if(!key.equals("boot")&&!key.equals("automatic")&&!key.equals("outcome")&&!key.equals("manual")&&!key.equals("manualOutcome"))return;
            SharedPreferences prefs=c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
            String text=value.length()>280?value.substring(0,280):value;
            SharedPreferences.Editor edit=prefs.edit();
            if(key.equals("automatic"))edit.remove("outcome");
            if(key.equals("manual"))edit.remove("manualOutcome");
            edit.putString(key,"boot "+boot(c)+" · "+new java.util.Date()+" · "+text);
            if(!edit.commit())Log.w("WonheeAppRouting","BOOT AUDIT — receipt not persisted");
            Log.i("WonheeAppRouting","BOOT AUDIT — "+key+": "+text);
        }catch(RuntimeException failure){Log.w("WonheeAppRouting","BOOT AUDIT — receipt unavailable");}
    }
    static String summary(Context c){
        try{
            SharedPreferences p=c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
            return "Automatic startup receipts (may be from an earlier boot)\n"
                +"Receiver: "+p.getString("boot","None")+"\n"
                +"Service: "+p.getString("automatic","None")+"\n"
                +"Result: "+p.getString("outcome","None")+"\n"
                +"Manual retry: "+p.getString("manual","None")+"\n"
                +"Manual result: "+p.getString("manualOutcome","None");
        }catch(RuntimeException failure){return "Automatic startup receipts unavailable";}
    }
}
