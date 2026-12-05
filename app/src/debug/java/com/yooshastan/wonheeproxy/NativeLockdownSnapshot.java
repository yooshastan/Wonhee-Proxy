package com.yooshastan.wonheeproxy;

import android.content.Context;
import android.content.Intent;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import org.json.*;

/** Explicitly saved configuration only, not credentials or live peer state. */
final class NativeLockdownSnapshot {
    private static final String PREFS="native_lockdown_snapshot_v1",KEY="snapshot";
    private static final int LIMIT=131072;
    private static final String[] BOOLS={"home","autoRecovery","rootEgressGuard","rootLocalDiscovery","validationCompat","strictIpGuard","hostsEnabled","blockExternal853","allApps"};
    private static final String[] INTS={"default","networkPreference","dnsStrategy","dnsMode","dnsProvider","dnsRole","dnsAlternate","bootstrapOption"};
    private static final String[] ARRAYS={"categories","protocols","appCategories","appRoles"};
    private static final String[] STRINGS={"apps","overrides"};
    static boolean strict(Intent intent){
        return intent!=null&&NativeGuardLifecycle.legacyPersistentAllowed(
            intent.getBooleanExtra("allApps",false),intent.getBooleanExtra("rootEgressGuard",false),
            intent.getBooleanExtra("strictIpGuard",false),intent.getBooleanExtra("autoRecovery",false),
            intent.getBooleanExtra("validationCompat",true),intent.getBooleanExtra("rootLocalDiscovery",true));
    }
    private static NativeGuardLifecycle.PersistentMode mode(Intent intent){
        if(intent==null)return NativeGuardLifecycle.PersistentMode.INVALID;
        return NativeGuardLifecycle.persistentMode(intent.getBooleanExtra("allApps",false),
            intent.getBooleanExtra("rootEgressGuard",false),intent.getBooleanExtra("strictIpGuard",false),
            intent.getBooleanExtra("autoRecovery",false),intent.getBooleanExtra("validationCompat",true),
            intent.getBooleanExtra("rootLocalDiscovery",true));
    }
    static boolean standard(Intent intent){return mode(intent)==NativeGuardLifecycle.PersistentMode.STANDARD_CANDIDATE;}
    static boolean eligible(Intent intent){return intent!=null&&!intent.hasExtra("localLanRanges")&&!intent.hasExtra("localLanAutoRestore")&&standard(intent);}
    static boolean present(Context c){return c.getSharedPreferences(PREFS,Context.MODE_PRIVATE).contains(KEY);}
    static void forget(Context c){c.getSharedPreferences(PREFS,Context.MODE_PRIVATE).edit().remove(KEY).commit();}
    private static String profileFingerprint(Context c,boolean home,boolean single)throws Exception{
        SecureTunnelProfileStore.Profile[] slots=NativePeerProfiles.load(c);
        MessageDigest digest=MessageDigest.getInstance("SHA-256");
        for(int i=0;i<NativeRoutingSafety.peerCount(single,home,false);i++){
            if(slots[i]==null)throw new IllegalStateException();
            byte[] data=slots[i].configuration.getBytes(StandardCharsets.UTF_8);
            try{digest.update((byte)i);digest.update(data);digest.update((byte)0);}finally{Arrays.fill(data,(byte)0);}
        }
        return android.util.Base64.encodeToString(digest.digest(),android.util.Base64.NO_WRAP);
    }
    static void save(Context c,Intent intent)throws Exception{
        if(!eligible(intent)||NativeEgressGuard.pending(c))throw new IllegalArgumentException();
        boolean single=intent.getBooleanExtra("singleExit",false);
        if(single&&(!standard(intent)||intent.getBooleanExtra("home",false)||intent.getIntExtra("default",-1)!=0||intent.getIntExtra("dnsRole",-1)!=0))throw new IllegalArgumentException();
        JSONObject j=new JSONObject().put("schema",single?3:NativeGuardLifecycle.persistentSchema(mode(intent))).put("profileFingerprint",profileFingerprint(c,intent.getBooleanExtra("home",false),single));
        for(String k:BOOLS)j.put(k,intent.getBooleanExtra(k,false));
        for(String k:INTS)j.put(k,intent.getIntExtra(k,-999));
        j.put("homeCidr",intent.getStringExtra("homeCidr"));
        String homeDns=intent.getStringExtra("homeDnsHosts");
        if(homeDns!=null&&!homeDns.isEmpty())j.put("homeDnsHosts",homeDns);
        for(String k:ARRAYS){JSONArray a=new JSONArray();for(int x:intent.getIntArrayExtra(k))a.put(x);j.put(k,a);}
        for(String k:STRINGS){JSONArray a=new JSONArray();for(String x:intent.getStringArrayExtra(k))a.put(x);j.put(k,a);}
        String raw=j.toString();
        if(raw.length()>LIMIT)throw new IllegalArgumentException();
        // Decode through the same strict reader before writing.
        decode(c,raw);
        if(!c.getSharedPreferences(PREFS,Context.MODE_PRIVATE).edit().putString(KEY,raw).commit())throw new IllegalStateException();
    }
    static Intent restore(Context c)throws Exception{
        return decode(c,c.getSharedPreferences(PREFS,Context.MODE_PRIVATE).getString(KEY,null));
    }
    private static Intent decode(Context c,String raw)throws Exception{
        if(raw==null||raw.length()>LIMIT)throw new IllegalArgumentException();
        JSONObject j=new JSONObject(raw);
        if(j.length()!=3+BOOLS.length+INTS.length+ARRAYS.length+STRINGS.length+(j.has("homeDnsHosts")?1:0)||!(j.get("schema") instanceof Integer))throw new IllegalArgumentException();
        int schema=j.getInt("schema");
        if(schema!=1&&schema!=2&&schema!=3)throw new IllegalArgumentException();
        Intent intent=new Intent(c,NativeAppRoutingService.class).setAction(NativeAppRoutingService.START);
        for(String k:BOOLS){Object v=j.get(k);if(!(v instanceof Boolean))throw new IllegalArgumentException();intent.putExtra(k,(Boolean)v);}
        for(String k:INTS){Object v=j.get(k);if(!(v instanceof Integer))throw new IllegalArgumentException();intent.putExtra(k,(Integer)v);}
        Object cidr=j.get("homeCidr");if(!(cidr instanceof String)||((String)cidr).length()>NativeAppRoutingPolicy.MAX_HOME_SCOPE_LENGTH)throw new IllegalArgumentException();intent.putExtra("homeCidr",(String)cidr);
        for(String k:ARRAYS){
            JSONArray a=j.getJSONArray(k);if(a.length()>512)throw new IllegalArgumentException();
            int[] v=new int[a.length()];for(int i=0;i<v.length;i++){Object x=a.get(i);if(!(x instanceof Integer))throw new IllegalArgumentException();v[i]=(Integer)x;}intent.putExtra(k,v);
        }
        for(String k:STRINGS){
            JSONArray a=j.getJSONArray(k);if(a.length()>512||(k.equals("overrides")&&a.length()!=3))throw new IllegalArgumentException();
            String[] v=new String[a.length()];for(int i=0;i<v.length;i++){Object x=a.get(i);if(!(x instanceof String)||((String)x).length()>256)throw new IllegalArgumentException();v[i]=(String)x;}intent.putExtra(k,v);
        }
        boolean single=schema==3;
        if(single){
            if(!standard(intent)||intent.getBooleanExtra("home",false)||intent.getIntExtra("default",-1)!=0||intent.getIntExtra("dnsRole",-1)!=0)throw new IllegalArgumentException();
        }else if(!NativeGuardLifecycle.schemaMatches(schema,mode(intent)))throw new IllegalArgumentException();
        if(!eligible(intent))throw new NativePeerProfiles.Rejected("EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD");
        intent.putExtra("singleExit",single);
        if(!MessageDigest.isEqual(j.getString("profileFingerprint").getBytes(StandardCharsets.UTF_8),
            profileFingerprint(c,intent.getBooleanExtra("home",false),single).getBytes(StandardCharsets.UTF_8)))throw new IllegalArgumentException();
        if(intent.getBooleanExtra("home",false))NativePeerProfiles.requireSavedHomeRoute(c,(String)cidr);
        if(j.has("homeDnsHosts")){
            Object hosts=j.get("homeDnsHosts");
            if(!(hosts instanceof String)||((String)hosts).isEmpty()||!intent.getBooleanExtra("home",false))throw new IllegalArgumentException();
            NativePeerProfiles.requireSavedHomeDns(c,(String)cidr,(String)hosts);
            intent.putExtra("homeDnsHosts",(String)hosts);
        }
        return intent;
    }
}
