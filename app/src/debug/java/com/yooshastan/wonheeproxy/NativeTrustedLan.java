package com.yooshastan.wonheeproxy;

import android.Manifest;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.location.LocationManager;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Optional, private, device-local remembered manual-Connect authorization.
 * A saved subnet alone never authorizes access. Android's secured Wi-Fi
 * association and exact AP/configuration fingerprint are recognition signals,
 * not cryptographic proof of the router or devices. No scans or background
 * location permission. Every restored grant still needs live link proof. */
final class NativeTrustedLan {
    private static final String PREFS="native_trusted_lan_v1", SALT="salt", ID="fingerprint", RANGE="range";
    private NativeTrustedLan(){}
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);}
    static boolean permission(Context c){return Build.VERSION.SDK_INT>=31&&c.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)==PackageManager.PERMISSION_GRANTED;}
    static boolean saved(Context c){return prefs(c).contains(ID)&&prefs(c).contains(SALT)&&prefs(c).contains(RANGE);}
    // Internal-only binding of a running manual session to the exact saved
    // authorization. Never log, export or transmit this token.
    static String authorizationToken(Context c){
        SharedPreferences p=prefs(c);
        if(!saved(c))return "";
        return p.getString(SALT,"")+":"+p.getString(ID,"")+":"+p.getString(RANGE,"");
    }
    static boolean forget(Context c){return prefs(c).edit().clear().commit();}
    private static String hex(byte[] b){
        StringBuilder result=new StringBuilder(b.length*2);
        for(byte x:b){int n=x&255;result.append(Character.forDigit(n>>>4,16)).append(Character.forDigit(n&15,16));}
        return result.toString();
    }
    private static final class IdentityFailure extends Exception {
        IdentityFailure(String reason){super(reason);}
    }
    // One bounded, network-specific observation. Default callback dispatch is
    // on Android's connectivity thread, not the calling Activity's main thread.
    // Never scan, persist WifiInfo, or request another physical network.
    @android.annotation.TargetApi(31)
    private static WifiInfo observe(ConnectivityManager cm,NativeLocalLanLink link)throws Exception{
        if(Build.VERSION.SDK_INT<31)throw new IdentityFailure("Remembered Wi-Fi requires Android 12 or newer");
        CountDownLatch ready=new CountDownLatch(1);
        AtomicReference<WifiInfo> observed=new AtomicReference<>();
        ConnectivityManager.NetworkCallback callback=new ConnectivityManager.NetworkCallback(
            ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO){
            @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities caps){
                if(!link.network.equals(n))return;
                observed.set(NativeLocalLanLink.validCapabilities(caps)&&caps.getTransportInfo() instanceof WifiInfo
                    ?(WifiInfo)caps.getTransportInfo():null);
                ready.countDown();
            }
            @Override public void onLost(Network n){
                if(link.network.equals(n)){observed.set(null);ready.countDown();}
            }
        };
        boolean registered=false;
        try{
            cm.registerNetworkCallback(new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(),callback);
            registered=true;
            if(!ready.await(750,TimeUnit.MILLISECONDS))throw new IdentityFailure("Wi-Fi identity response timed out");
            WifiInfo info=observed.get();
            if(info==null)throw new IdentityFailure("Android did not expose the selected Wi-Fi");
            return info;
        }finally{
            if(registered)try{cm.unregisterNetworkCallback(callback);}catch(RuntimeException ignored){}
        }
    }
    private static String fingerprint(Context c,NativeLocalLanLink link,String salt)throws Exception{
        if(Build.VERSION.SDK_INT<31)throw new IdentityFailure("Remembered Wi-Fi requires Android 12 or newer");
        if(!permission(c))throw new IdentityFailure("Precise location permission unavailable");
        LocationManager lm=c.getSystemService(LocationManager.class);
        if(lm==null||!lm.isLocationEnabled())throw new IdentityFailure("Android Location is off");
        if(link==null||salt==null||!salt.matches("[0-9a-f]{64}"))throw new IdentityFailure("Wi-Fi link unavailable");
        ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
        if(!link.same(NativeLocalLanLink.unique(cm)))throw new IdentityFailure("Wi-Fi link changed");
        WifiInfo info=observe(cm,link);
        if(info.getNetworkId()<0)throw new IdentityFailure("Android hid the Wi-Fi configuration ID");
        String ssid=info.getSSID(),bssid=info.getBSSID();
        if(ssid==null||ssid.isEmpty()||WifiManager.UNKNOWN_SSID.equals(ssid)||bssid==null)
            throw new IdentityFailure("Android hid the Wi-Fi name or access point");
        bssid=bssid.toLowerCase(Locale.ROOT);
        if(!bssid.matches("[0-9a-f]{2}(:[0-9a-f]{2}){5}")||"02:00:00:00:00:00".equals(bssid)
            ||"00:00:00:00:00:00".equals(bssid)||(Integer.parseInt(bssid.substring(0,2),16)&1)!=0)
            throw new IdentityFailure("Android hid the Wi-Fi access point");
        int security=info.getCurrentSecurityType();
        if(security!=WifiInfo.SECURITY_TYPE_PSK&&security!=WifiInfo.SECURITY_TYPE_SAE)
            throw new IdentityFailure("Remembered access requires WPA2/WPA3 personal Wi-Fi");
        // Network-specific callback already identifies the exact Network.
        // LinkProperties supplies the live IPv4 evidence, not deprecated WifiInfo IP.
        if(!link.same(NativeLocalLanLink.unique(cm)))throw new IdentityFailure("Wi-Fi link changed");
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        try(DataOutputStream out=new DataOutputStream(bytes)){
            out.writeUTF(salt);out.writeUTF(ssid);out.writeUTF(bssid);out.writeInt(info.getNetworkId());
            out.writeInt(security);out.writeUTF(link.ranges);
        }
        return hex(MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray()));
    }
    // Return a redacted reason on failure. No raw identifiers in UI or logs.
    static String enroll(Context c,NativeLocalLanLink link,String range){
        byte[] saltBytes=new byte[32];new SecureRandom().nextBytes(saltBytes);String salt=hex(saltBytes);
        try{
            String id=fingerprint(c,link,salt);
            return prefs(c).edit().putString(SALT,salt).putString(ID,id).putString(RANGE,range).commit()?null:"Could not save authorization";
        }catch(IdentityFailure e){return e.getMessage();}
        catch(InterruptedException e){Thread.currentThread().interrupt();return "Wi-Fi check interrupted";}
        catch(Exception|LinkageError e){return "Android Wi-Fi identity unavailable";}
    }
    static final class Match {
        final String range,reason;
        Match(String range,String reason){this.range=range;this.reason=reason;}
    }
    static Match check(Context c,NativeLocalLanLink link){
        SharedPreferences p=prefs(c);
        String range=p.getString(RANGE,""),expected=p.getString(ID,"");
        if(range.isEmpty()||expected.isEmpty())return new Match(null,"No remembered authorization");
        try{
            return expected.equals(fingerprint(c,link,p.getString(SALT,null)))
                ?new Match(range,"Matched")
                :new Match(null,"Saved Wi-Fi identity differs");
        }catch(IdentityFailure e){return new Match(null,e.getMessage());}
        catch(InterruptedException e){Thread.currentThread().interrupt();return new Match(null,"Wi-Fi check interrupted");}
        catch(Exception|LinkageError e){return new Match(null,"Android Wi-Fi identity unavailable");}
    }
    static String match(Context c,NativeLocalLanLink link){return check(c,link).range;}
    static boolean matches(Context c,NativeLocalLanLink link,String range){return range!=null&&range.equals(match(c,link));}
    static String refusal(Context c,NativeLocalLanLink link,String range){
        Match m=check(c,link);
        return m.range==null?m.reason:!m.range.equals(range)?"Saved range differs":null;
    }
}
