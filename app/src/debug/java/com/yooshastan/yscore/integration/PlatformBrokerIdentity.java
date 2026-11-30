package com.yooshastan.yscore.integration;
import android.content.Context;
import android.content.ComponentName;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Process;
import android.os.UserHandle;
import java.security.MessageDigest;

/** No binding until owner pin and explicit future opt-in exist. */
public final class PlatformBrokerIdentity {
    private PlatformBrokerIdentity(){}
    public static ComponentName trustedComponent(Context context){
        if(Build.VERSION.SDK_INT<28||!BrokerTrust.provisioned())return null;
        try{
            PackageManager pm=context.getPackageManager();
            PackageInfo info=pm.getPackageInfo(BrokerTrust.PACKAGE,PackageManager.GET_SIGNING_CERTIFICATES);
            if(info.applicationInfo==null||info.signingInfo==null||!BrokerTrust.PACKAGE.equals(info.packageName))return null;
            int uid=info.applicationInfo.uid;
            if(uid==Process.myUid()||!UserHandle.getUserHandleForUid(uid).equals(Process.myUserHandle()))return null;
            String[] packages=pm.getPackagesForUid(uid);
            if(packages==null||packages.length!=1||!BrokerTrust.PACKAGE.equals(packages[0]))return null;
            Signature[] s=info.signingInfo.getApkContentsSigners();
            if(s==null||s.length!=1)return null;
            byte[] d=MessageDigest.getInstance("SHA-256").digest(s[0].toByteArray());
            StringBuilder hex=new StringBuilder(64);
            for(byte b:d)hex.append(Character.forDigit((b>>>4)&15,16)).append(Character.forDigit(b&15,16));
            if(!BrokerTrust.matches(info.packageName,uid,info.sharedUserId!=null,info.signingInfo.hasMultipleSigners(),new String[]{hex.toString()}))return null;
            ComponentName component=new ComponentName(BrokerTrust.PACKAGE,BrokerTrust.SERVICE);
            android.content.pm.ServiceInfo service=pm.getServiceInfo(component,0);
            if(!service.enabled||!service.exported||!BrokerTrust.PACKAGE.equals(service.packageName)||service.applicationInfo==null||service.applicationInfo.uid!=uid)return null;
            return component;
        }catch(Exception e){return null;}
    }
}
