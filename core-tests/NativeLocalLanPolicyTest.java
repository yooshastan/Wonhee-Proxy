package com.yooshastan.wonheeproxy;
import java.util.Arrays;
public final class NativeLocalLanPolicyTest {
    static void check(boolean v){if(!v)throw new AssertionError();}
    static void reject(String a,String c,String h){try{new NativeLocalLanPolicy.Scope(136,1,a,c,h);throw new AssertionError("accepted");}catch(IllegalArgumentException expected){}}
    static int ip(String s){return MultiTunnelIpv4Rewriter.parseIpv4(s);}
    static boolean allow(NativeLocalLanPolicy.Scope s,NativeAppRoutingPolicy p,NativeAppRoutingPolicy.App a,String dst,int port,int proto,long link,long gen,String routes,boolean wifi,boolean capture,boolean persistent,boolean enhanced,boolean stopping,boolean held){
        return NativeLocalLanPolicy.admits(s,link,gen,routes,wifi,capture,persistent,enhanced,stopping,held,p,new NativeAppRoutingPolicy.Key(ip(dst),12345,port,proto),a);
    }
    public static void main(String[] args){
        String connected="192.168.50.0/24";
        NativeLocalLanPolicy.Scope s=new NativeLocalLanPolicy.Scope(136,1,connected,connected,"10.77.0.1/32");
        int[] cat=new int[AppUseCategories.LABELS.length],protocol=new int[NativeAppRoutingPolicy.SELECTORS.length];
        Arrays.fill(cat,NativeAppRoutingPolicy.INHERIT);Arrays.fill(protocol,NativeAppRoutingPolicy.INHERIT);
        NativeAppRoutingPolicy p=NativeAppRoutingPolicy.forHomeRanges("10.77.0.1/32",0,cat,protocol,3);
        NativeAppRoutingPolicy.App a=new NativeAppRoutingPolicy.App(0,NativeAppRoutingPolicy.INHERIT);
        check(allow(s,p,a,"192.168.50.10",443,6,136,1,connected,true,true,false,false,false,false));
        check(allow(s,p,a,"192.168.50.10",1716,17,136,1,connected,true,true,false,false,false,false));
        for(String dst:new String[]{"192.168.50.0","192.168.50.255","192.168.51.10","10.77.0.1","8.8.8.8","224.0.0.251","127.0.0.1"})
            check(!allow(s,p,a,dst,443,6,136,1,connected,true,true,false,false,false,false));
        for(int port:new int[]{0,53,853,5353,1900,65536})check(!allow(s,p,a,"192.168.50.10",port,17,136,1,connected,true,true,false,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,1,136,1,connected,true,true,false,false,false,false));
        check(!allow(s,p,null,"192.168.50.10",443,6,136,1,connected,true,true,false,false,false,false));
        check(!allow(s,p,new NativeAppRoutingPolicy.App(0,-1),"192.168.50.10",443,6,136,1,connected,true,true,false,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,137,1,connected,true,true,false,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,2,connected,true,true,false,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,1,"192.168.0.0/16",true,true,false,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,1,connected,false,true,false,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,1,connected,true,false,false,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,1,connected,true,true,true,false,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,1,connected,true,true,false,true,false,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,1,connected,true,true,false,false,true,false));
        check(!allow(s,p,a,"192.168.50.10",443,6,136,1,connected,true,true,false,false,false,true));
        protocol[1]=-1;
        NativeAppRoutingPolicy blocked=NativeAppRoutingPolicy.forHomeRanges("10.77.0.1/32",0,cat,protocol,3);
        check(!allow(s,blocked,a,"192.168.50.10",443,6,136,1,connected,true,true,false,false,false,false));
        cat[0]=-1;
        blocked=NativeAppRoutingPolicy.forHomeRanges("10.77.0.1/32",0,cat,protocol,3);
        check(!allow(s,blocked,a,"192.168.50.10",1716,17,136,1,connected,true,true,false,false,false,false));
        reject("0.0.0.0/0",connected,"");reject("192.168.0.0/16",connected,"");
        reject("192.168.50.0/24",connected,"192.168.50.10/32");
        NativeLocalLanPolicy.Scope broadcast=new NativeLocalLanPolicy.Scope(136,1,"192.168.50.255/32",connected,"");
        check(!broadcast.destination(ip("192.168.50.255")));
        System.out.println("Local LAN offline admission: connected scope, ownership, blocks, Home overlap and lifecycle PASS");
    }
}
