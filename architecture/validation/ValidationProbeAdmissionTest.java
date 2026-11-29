package com.yooshastan.wonheeproxy;

import java.io.IOException;
import java.util.Arrays;

public final class ValidationProbeAdmissionTest {
    static final int IP=0x08080808;
    static void check(boolean b){if(!b)throw new AssertionError();}
    static ValidationProbeAdmission.Session session(long gen,long link,boolean cap,boolean guard,boolean ready,boolean held,boolean stopping){
        return new ValidationProbeAdmission.Session(gen,link,cap,guard,ready,held,stopping);
    }
    static byte[] answer(byte[] q,int ip,int ttl){
        byte[] a=Arrays.copyOf(q,q.length+16);int p=q.length;
        NativeProtectedDnsMessage.put(a,2,0x8180);NativeProtectedDnsMessage.put(a,6,1);
        NativeProtectedDnsMessage.put(a,p,0xc00c);NativeProtectedDnsMessage.put(a,p+2,1);
        NativeProtectedDnsMessage.put(a,p+4,1);NativeProtectedDnsMessage.put(a,p+8,ttl);
        NativeProtectedDnsMessage.put(a,p+10,4);NativeProtectedDnsMessage.put(a,p+12,ip>>>16);
        NativeProtectedDnsMessage.put(a,p+14,ip);return a;
    }
    static void reject(ValidationProbeAdmission.Session s,byte[] q,byte[] a,long now)throws Exception{
        try{ValidationProbeAdmission.fromAuthenticatedAnswer(s,q,a,now);throw new AssertionError("accepted");}
        catch(IOException expected){}
    }
    public static void main(String[] args)throws Exception{
        String host="connectivitycheck.gstatic.com";
        byte[] q=NativeProtectedDnsMessage.testQuery(host,25);
        byte[] a=answer(q,IP,30);
        ValidationProbeAdmission.Session s=session(1,136,true,true,true,false,false);
        ValidationProbeAdmission.Lease l=ValidationProbeAdmission.fromAuthenticatedAnswer(s,q,a,1000);
        check(l.allows(s,1000,1073,IP,443,host));
        check(l.allows(s,30999,1073,IP,80,host));
        check(!l.allows(s,31000,1073,IP,443,host));
        check(!l.allows(s,999,1073,IP,443,host));
        for(int owner:new int[]{0,1000,1051,10473})check(!l.allows(s,1000,owner,IP,443,host));
        check(!l.allows(s,1000,1073,IP+1,443,host));
        check(!l.allows(s,1000,1073,IP,853,host));
        check(!l.allows(s,1000,1073,IP,443,"www.google.com"));
        check(!l.allows(s,1000,1073,IP,443,host+".evil.test"));
        for(ValidationProbeAdmission.Session bad:new ValidationProbeAdmission.Session[]{
            session(2,136,true,true,true,false,false),session(1,137,true,true,true,false,false),
            session(1,136,false,true,true,false,false),session(1,136,true,false,true,false,false),
            session(1,136,true,true,false,false,false),session(1,136,true,true,true,true,false),
            session(1,136,true,true,true,false,true)})
            check(!l.allows(bad,1000,1073,IP,443,host));
        reject(s,q,answer(q,0x0a000001,30),1000);
        reject(s,q,answer(q,0x7f000001,30),1000);
        reject(s,q,answer(q,0xc0a80101,30),1000);
        reject(s,q,answer(q,IP,0),1000);
        byte[] wrong=a.clone();NativeProtectedDnsMessage.put(wrong,0,26);reject(s,q,wrong,1000);
        byte[] alias=a.clone();NativeProtectedDnsMessage.put(alias,q.length+2,5);reject(s,q,alias,1000);
        byte[] truncated=a.clone();NativeProtectedDnsMessage.put(truncated,2,0x8380);reject(s,q,truncated,1000);
        reject(s,q,Arrays.copyOf(a,a.length+1),1000);
        byte[] unknown=NativeProtectedDnsMessage.testQuery("example.com",25);reject(s,unknown,answer(unknown,IP,30),1000);
        byte[] dnsOnly=NativeProtectedDnsMessage.testQuery("play.googleapis.com",25);reject(s,dnsOnly,answer(dnsOnly,IP,30),1000);
        byte[] aaaa=q.clone();NativeProtectedDnsMessage.put(aaaa,aaaa.length-4,28);reject(s,aaaa,answer(aaaa,IP,30),1000);
        ValidationProbeAdmission.Lease max=ValidationProbeAdmission.fromAuthenticatedAnswer(s,q,answer(q,IP,3600),1000);
        check(!max.allows(s,61000,1073,IP,443,host));
        reject(s,q,a,Long.MAX_VALUE);
        reject(s,new byte[0],a,1000);
        reject(s,new byte[1],a,1000);
        reject(s,q,new byte[0],1000);
        reject(s,null,a,1000);
        System.out.println("Offline validation destination lease and fail-closed lifecycle PASS");
    }
}
