package com.yooshastan.wonheeproxy;

import java.io.IOException;
import java.util.*;

/**
 * OFFLINE policy experiment: no sockets, firewall rules, Android settings or
 * runtime consumers. A lease is necessary but never sufficient to admit a
 * real NetworkMonitor connection. Only protected transport may consume it.
 */
final class ValidationProbeAdmission {
    static final int PROBE_UID=NativeValidationDnsPolicy.NETWORK_STACK_UID;
    static final long MAX_LEASE_MS=60_000L;
    static final int MAX_ANSWERS=8;
    static boolean webHost(String name){
        return "connectivitycheck.gstatic.com".equals(name)||"www.google.com".equals(name);
    }
    static boolean publicAddress(int ip){
        int a=ip>>>24,b=(ip>>>16)&255;
        return NativeProtectedWebProbe.publicV4(ip)&&a!=0&&a!=255
            &&!(a==192&&b==88);
    }
    static final class Session {
        final long generation,underlay;
        final boolean ownedCapture,strictGuard,exitAReady,held,stopping;
        Session(long g,long u,boolean capture,boolean guard,boolean ready,boolean held,boolean stopping){
            generation=g;underlay=u;ownedCapture=capture;strictGuard=guard;exitAReady=ready;this.held=held;this.stopping=stopping;
        }
        boolean eligible(){
            return generation>0&&underlay!=0&&ownedCapture&&strictGuard&&exitAReady&&!held&&!stopping;
        }
    }
    static final class Lease {
        private final String host;
        private final Set<Integer> addresses;
        private final long generation,underlay,created,expires;
        private Lease(String h,Set<Integer> a,Session s,long now,long ttl){
            host=h;addresses=Collections.unmodifiableSet(new HashSet<>(a));generation=s.generation;underlay=s.underlay;
            created=now;expires=now+ttl;
        }
        // Candidate only: caller must additionally prove the kernel-originating
        // UID, original destination, actual protocol/host, and protected relay.
        boolean allows(Session s,long now,int owner,int destination,int port,String exactHost){
            return s!=null&&s.eligible()&&s.generation==generation&&s.underlay==underlay
                &&now>=created&&now<expires&&owner==PROBE_UID
                &&(port==80||port==443)&&host.equals(exactHost)&&addresses.contains(destination);
        }
    }
    private static int u16(byte[] a,int p){return NativeProtectedDnsMessage.u16(a,p);}
    private static long u32(byte[] a,int p){return ((long)u16(a,p)<<16)|u16(a,p+2);}
    /**
     * Deliberately narrow first stage: exact owner A records only, no aliases,
     * additional records, private addresses, mixed owners or partial results.
     * Caller must supply an authenticated Exit A resolver response, not
     * physical DNS or data from the requesting socket.
     */
    static Lease fromAuthenticatedAnswer(Session s,byte[] query,byte[] answer,long now)throws IOException{
        if(s==null||!s.eligible()||now<0||now>Long.MAX_VALUE-MAX_LEASE_MS||query==null||query.length<17||answer==null||answer.length<17)
            throw new IOException("session not eligible");
        byte[] canonical=NativeValidationDnsPolicy.canonical(query,u16(query,0));
        if(!Arrays.equals(canonical,query))throw new IOException("not canonical");
        NativeProtectedDnsMessage.Question q=NativeProtectedDnsMessage.question(query);
        if(!webHost(q.name)||q.type!=1)throw new IOException("web host or family unsupported");
        NativeProtectedDnsMessage.validateFull(query,answer);
        int count=u16(answer,6);
        if((u16(answer,2)&0x020f)!=0||count<1||count>MAX_ANSWERS||u16(answer,8)!=0||u16(answer,10)!=0)
            throw new IOException("answer shape");
        int pos=NativeProtectedDnsMessage.question(answer).end;
        if(pos!=q.end||!Arrays.equals(Arrays.copyOfRange(query,12,q.end),Arrays.copyOfRange(answer,12,pos)))
            throw new IOException("question changed");
        Set<Integer> addresses=new HashSet<>();
        long ttl=MAX_LEASE_MS;
        for(int i=0;i<count;i++){
            if(pos+16>answer.length||u16(answer,pos)!=0xc00c||u16(answer,pos+2)!=1
                ||u16(answer,pos+4)!=1||u16(answer,pos+10)!=4)throw new IOException("answer record");
            long seconds=u32(answer,pos+6);
            int ip=(int)u32(answer,pos+12);
            if(seconds==0||!publicAddress(ip)||!addresses.add(ip))throw new IOException("answer address or TTL");
            ttl=Math.min(ttl,seconds*1000L);
            pos+=16;
        }
        if(pos!=answer.length)throw new IOException("trailing bytes");
        return new Lease(q.name,addresses,s,now,ttl);
    }
    private ValidationProbeAdmission(){}
}
