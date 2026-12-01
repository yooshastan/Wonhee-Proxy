package com.yooshastan.wonheeproxy;
import java.util.*;
/** Confirm bounded private IPv4 networks independently of imported peer permissions. */
final class NativeHomeRoutes {
    // Match native RouteScope coverage: a single IPv4 AllowedIPs prefix must
    // contain the entire requested canonical private CIDR. Never expand it.
    static boolean covers(String config,String requested){
        if(config==null||config.length()>65536)return false;
        try{
            for(NativeAppRoutingPolicy.Prefix target:NativeAppRoutingPolicy.homeRanges(requested))
                if(!coversOne(config,target))return false;
            return true;
        }catch(IllegalArgumentException e){return false;}
    }
    private static boolean coversOne(String config,NativeAppRoutingPolicy.Prefix target){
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
    static String normalize(String requested){
        NativeAppRoutingPolicy.homeRanges(requested);
        List<String> result=new ArrayList<>();
        for(String value:requested.split(",",-1))result.add(value.trim());
        return String.join(",",result);
    }
    // UI only: a bare private IPv4 address means one host, never a subnet.
    static String normalizeUserInput(String requested){
        if(requested==null||requested.length()>NativeAppRoutingPolicy.MAX_HOME_SCOPE_LENGTH)
            throw new IllegalArgumentException("Invalid Home destinations");
        List<String> entries=new ArrayList<>();
        for(String raw:requested.split(",",-1)){
            String value=raw.trim();
            if(value.matches("[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+"))value+="/32";
            entries.add(value);
        }
        return normalize(String.join(",",entries));
    }
    static boolean broadInternet(String config){
        if(config==null||config.length()>65536)return false;
        boolean peer=false;
        for(String raw:config.split("\\r?\\n")){
            String line=raw.split("#",2)[0].trim();
            if(line.startsWith("[")){peer=line.equalsIgnoreCase("[Peer]");continue;}
            int eq=line.indexOf('=');
            if(!peer||eq<0||!line.substring(0,eq).trim().equalsIgnoreCase("AllowedIPs"))continue;
            for(String item:line.substring(eq+1).split(","))
                if(item.trim().equals("0.0.0.0/0")||item.trim().equals("::/0"))return true;
        }
        return false;
    }
    // DNS addresses are evidence of possible private destinations, not evidence
    // of the LAN subnet. Suggest only exact covered private IPv4 hosts.
    static List<String> dnsHostSuggestions(String config){
        Set<String> found=new LinkedHashSet<>();
        if(config==null||config.length()>65536)return new ArrayList<>();
        boolean iface=false;
        for(String raw:config.split("\\r?\\n")){
            String line=raw.split("#",2)[0].trim();
            if(line.startsWith("[")){iface=line.equalsIgnoreCase("[Interface]");continue;}
            int eq=line.indexOf('=');
            if(!iface||eq<0||!line.substring(0,eq).trim().equalsIgnoreCase("DNS"))continue;
            for(String item:line.substring(eq+1).split(",")){
                String route=item.trim()+"/32";
                if(covers(config,route))found.add(route);
            }
        }
        return new ArrayList<>(found);
    }
    static Set<Integer> authorizedDns(String config,String scope,String selected){
        if(selected==null||selected.isEmpty())return Collections.emptySet();
        if(selected.length()>80)throw new IllegalArgumentException("Invalid Home DNS selection");
        List<NativeAppRoutingPolicy.Prefix> networks=NativeAppRoutingPolicy.homeRanges(scope);
        List<String> imported=dnsHostSuggestions(config);
        Set<Integer> result=new LinkedHashSet<>();
        for(String item:selected.split(",",-1)){
            if(result.size()>=4||!imported.contains(item))throw new IllegalArgumentException("Home DNS not imported");
            NativeAppRoutingPolicy.Prefix host=new NativeAppRoutingPolicy.Prefix(item);
            if(host.bits!=32||networks.stream().noneMatch(n->n.contains(host.network))||!result.add(host.network))
                throw new IllegalArgumentException("Home DNS not in confirmed networks");
        }
        return Collections.unmodifiableSet(result);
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
