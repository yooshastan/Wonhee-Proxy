package com.yooshastan.wonheeproxy;

import java.util.*;

/** Pure admission contract for captured local unicast traffic. No route
 * exclusions, sockets or live consumer. Link evidence must be supplied by a
 * future Android runtime, not inferred from SSID or saved CIDRs. */
final class NativeLocalLanPolicy {
    static final int MAX_RANGES=4;
    static final class Scope{
        final long network,generation;
        final List<NativeAppRoutingPolicy.Prefix> approved,connected;
        Scope(long network,long generation,String approved,String connected,String home){
            if(network==0||generation<=0)throw new IllegalArgumentException("missing current link");
            this.network=network;this.generation=generation;
            this.approved=NativeAppRoutingPolicy.homeRanges(approved);
            this.connected=NativeAppRoutingPolicy.homeRanges(connected);
            if(this.approved.size()>MAX_RANGES||this.connected.size()>MAX_RANGES)throw new IllegalArgumentException("range limit");
            List<NativeAppRoutingPolicy.Prefix> remote=home==null||home.isEmpty()?Collections.emptyList():NativeAppRoutingPolicy.homeRanges(home);
            for(NativeAppRoutingPolicy.Prefix p:this.approved){
                if(this.connected.stream().noneMatch(c->c.bits<=p.bits&&c.contains(p.network)))throw new IllegalArgumentException("not connected");
                if(remote.stream().anyMatch(h->h.contains(p.network)||p.contains(h.network)))throw new IllegalArgumentException("Home overlap");
            }
        }
        boolean destination(int ip){
            if(!NativeAppRoutingPolicy.privateIp(ip)||ip==NativeAppRoutingPolicy.TUN)return false;
            boolean included=approved.stream().anyMatch(p->p.contains(ip));
            if(!included)return false;
            // Deny network/broadcast addresses of the actual connected subnet,
            // including when a user enters the broadcast as a /32.
            return connected.stream().anyMatch(p->p.contains(ip)&&(p.bits>=31||(ip!=p.network&&ip!=(p.network|~p.mask))));
        }
    }
    // Standard manual-only first gate. A selected private CIDR never grants
    // authority when the current link identity, exact link scope or generation
    // changes. No implicit local DNS, discovery, or public forwarding.
    static boolean admits(Scope scope,long network,long generation,String currentConnected,boolean wifi,boolean capture,
                          boolean persistent,boolean enhanced,boolean stopping,boolean held,
                          NativeAppRoutingPolicy policy,NativeAppRoutingPolicy.Key key,NativeAppRoutingPolicy.App app){
        if(scope==null||scope.network!=network||scope.generation!=generation||!wifi||!capture||persistent||enhanced||stopping||held)return false;
        if(!permits(scope,policy,key,app))return false;
        try{
            List<NativeAppRoutingPolicy.Prefix> fresh=NativeAppRoutingPolicy.homeRanges(currentConnected);
            if(fresh.size()!=scope.connected.size())return false;
            for(NativeAppRoutingPolicy.Prefix p:scope.connected)
                if(fresh.stream().noneMatch(c->p.network==c.network&&p.bits==c.bits))return false;
            return true;
        }catch(IllegalArgumentException e){return false;}
    }
    // Caller must separately verify the exact current link and lifecycle.
    static boolean permits(Scope scope,NativeAppRoutingPolicy policy,NativeAppRoutingPolicy.Key key,NativeAppRoutingPolicy.App app){
        if(scope==null||policy==null||key==null||app==null||key.localPort<=0||key.localPort>65535||key.remotePort<=0||key.remotePort>65535
            ||(key.proto!=6&&key.proto!=17)||key.remotePort==53||key.remotePort==853||key.remotePort==5353||key.remotePort==1900
            ||app.role==NativeAppRoutingPolicy.DROP||policy.categories[app.category]==NativeAppRoutingPolicy.DROP)return false;
        int selector=NativeAppRoutingPolicy.selector(key);
        if(selector>=0&&policy.protocols[selector]==NativeAppRoutingPolicy.DROP)return false;
        if(policy.home.stream().anyMatch(h->h.contains(key.remote)))return false;
        return scope.destination(key.remote);
    }
    private NativeLocalLanPolicy(){}
}
