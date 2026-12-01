package com.yooshastan.wonheeproxy;

import android.net.*;
import java.net.*;
import java.util.*;

/** Session-specific connected link evidence. Never trust a saved SSID or
 * expand a private subnet from a VPN profile. No persistent permission. */
final class NativeLocalLanLink {
    final Network network;
    final String iface,local,ranges;
    private NativeLocalLanLink(Network n,String i,String a,String r){network=n;iface=i;local=a;ranges=r;}
    static NativeLocalLanLink read(ConnectivityManager cm,Network n){
        if(cm==null||n==null)return null;
        try{
            NetworkCapabilities caps=cm.getNetworkCapabilities(n);LinkProperties lp=cm.getLinkProperties(n);
            return validCapabilities(caps)?fromProperties(n,lp):null;
        }catch(Exception e){return null;}
    }
    static boolean validCapabilities(NetworkCapabilities caps){
        return caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                &&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                &&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
                &&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED);
    }
    static NativeLocalLanLink fromProperties(Network n,LinkProperties lp){
        if(n==null||lp==null||lp.getInterfaceName()==null)return null;
        try{
            String local=null;TreeSet<String> ranges=new TreeSet<>();
            for(LinkAddress a:lp.getLinkAddresses())if(a.getAddress() instanceof Inet4Address){
                String host=a.getAddress().getHostAddress();int ip=MultiTunnelIpv4Rewriter.parseIpv4(host),bits=a.getPrefixLength();
                if(local!=null||!NativeAppRoutingPolicy.privateIp(ip)||bits<8||bits>32)return null;
                local=host;int mask=bits==32?-1:-1<<(32-bits);
                String range=addr(ip&mask).getHostAddress()+"/"+bits;
                NativeAppRoutingPolicy.Prefix prefix=new NativeAppRoutingPolicy.Prefix(range);
                if(!prefix.contains(ip))return null;
                boolean onLink=false;
                for(RouteInfo route:lp.getRoutes())if(!route.hasGateway()&&lp.getInterfaceName().equals(route.getInterface())
                    &&route.getDestination().toString().equals(range)){onLink=true;break;}
                if(!onLink)return null;
                ranges.add(range);
            }
            if(local==null||ranges.isEmpty())return null;
            return new NativeLocalLanLink(n,lp.getInterfaceName(),local,String.join(",",ranges));
        }catch(Exception e){return null;}
    }
    static NativeLocalLanLink unique(ConnectivityManager cm){
        NativeLocalLanLink found=null;
        if(cm==null)return null;
        for(Network n:cm.getAllNetworks()){
            NativeLocalLanLink x=read(cm,n);if(x==null)continue;
            if(found!=null)return null;found=x;
        }
        return found;
    }
    boolean same(NativeLocalLanLink other){
        return other!=null&&network.equals(other.network)&&iface.equals(other.iface)&&local.equals(other.local)&&ranges.equals(other.ranges);
    }
    static InetAddress addr(int ip)throws UnknownHostException{return InetAddress.getByAddress(new byte[]{(byte)(ip>>>24),(byte)(ip>>>16),(byte)(ip>>>8),(byte)ip});}
}
