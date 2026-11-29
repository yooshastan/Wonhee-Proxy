package com.yooshastan.wonheeproxy;
import java.util.*;
/** Suggest only explicit, canonical private IPv4 AllowedIPs. Never broaden routes. */
final class NativeHomeRoutes {
    // Match native RouteScope coverage: a single IPv4 AllowedIPs prefix must
    // contain the entire requested canonical private CIDR. Never expand it.
    static boolean covers(String config,String requested){
        if(config==null||config.length()>65536)return false;
        NativeAppRoutingPolicy.Prefix target;
        try{target=new NativeAppRoutingPolicy.Prefix(requested);}catch(IllegalArgumentException e){return false;}
        boolean peer=false;
        for(String raw:config.split("\\r?\\n")){
            String line=raw.split("#",2)[0].trim();
            if(line.startsWith("[")){peer=line.equalsIgnoreCase("[Peer]");continue;}
            int eq=line.indexOf('=');
            if(!peer||eq<0||!line.substring(0,eq).trim().equalsIgnoreCase("AllowedIPs"))continue;
            for(String item:line.substring(eq+1).split(",")){
                String[] parts=item.trim().split("/",-1);
                if(parts.length!=2||!parts[1].matches("0|[1-9][0-9]?"))continue;
                try{
                    int bits=Integer.parseInt(parts[1]);if(bits>32||bits>target.bits)continue;
                    int ip=MultiTunnelIpv4Rewriter.parseIpv4(parts[0]);
                    int mask=bits==0?0:-1<<(32-bits);
                    if((target.network&mask)==(ip&mask))return true;
                }catch(IllegalArgumentException ignored){}
            }
        }
        return false;
    }
    // Prefer a still-authorized confirmed route, then a valid legacy draft.
    // Only a unique explicit host route may be recovered automatically.
    static String restoreSelection(String config,String confirmed,String draft){
        if(confirmed!=null&&covers(config,confirmed))return confirmed;
        if(draft!=null&&covers(config,draft))return draft;
        List<String> candidates=fromConfig(config);
        if(candidates.size()==1&&candidates.get(0).endsWith("/32"))return candidates.get(0);
        return "";
    }
    static List<String> fromConfig(String config){
        Set<String> found=new LinkedHashSet<>();
        if(config==null||config.length()>65536)return Collections.emptyList();
        boolean peer=false;
        for(String raw:config.split("\\r?\\n")){
            String line=raw.split("#",2)[0].trim();
            if(line.startsWith("[")){peer=line.equalsIgnoreCase("[Peer]");continue;}
            int eq=line.indexOf('=');if(!peer||eq<0||!line.substring(0,eq).trim().equalsIgnoreCase("AllowedIPs"))continue;
            for(String item:line.substring(eq+1).split(",")){
                String value=item.trim();
                try{new NativeAppRoutingPolicy.Prefix(value);found.add(value);}catch(IllegalArgumentException ignored){}
            }
        }
        return new ArrayList<>(found);
    }
}
