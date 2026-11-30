package com.yooshastan.wonheeproxy;
import java.util.*;
public class NativeRoutingUiModelsTest {
 public static void main(String[] args){
  List<String> r=NativeHomeRoutes.fromConfig("[Interface]\nAddress = 10.0.0.1/24\n[Peer]\nAllowedIPs = 0.0.0.0/0, 10.0.0.169/32, 192.168.1.0/24, ::/0, 10.0.0.169/32, 10.0.0.1/24\n");
  if(!r.equals(Arrays.asList("10.0.0.169/32","192.168.1.0/24")))throw new AssertionError(r);
  String home="[Interface]\nAddress = 10.77.0.4/32\n[Peer]\nAllowedIPs = 10.77.0.1/32\n";
  if(!NativeHomeRoutes.covers(home,"10.77.0.1/32")||NativeHomeRoutes.covers(home,"10.0.0.169/32")||NativeHomeRoutes.covers(home,"10.77.0.0/24")||NativeHomeRoutes.covers(home,"")||NativeHomeRoutes.covers(home,"10.77.0.4/32"))throw new AssertionError("Home CIDR mismatch not refused");
  String wider="[Peer]\nAllowedIPs = 10.77.0.0/24, ::/0\n";
  if(!NativeHomeRoutes.covers(wider,"10.77.0.1/32")||NativeHomeRoutes.covers(wider,"10.77.0.0/16")||NativeHomeRoutes.covers(wider,"10.77.0.1/24"))throw new AssertionError("Home coverage broadened");
  if(!NativeHomeRoutes.covers("[Peer]\nAllowedIPs = 0.0.0.0/0\n","10.77.0.1/32")||NativeHomeRoutes.covers("[Interface]\nAllowedIPs = 10.77.0.1/32\n","10.77.0.1/32"))throw new AssertionError("Home peer coverage");
  String both="[Peer]\nAllowedIPs = 10.0.0.169/32, 10.77.0.1/32\n";
  if(!NativeHomeRoutes.restoreSelection(both,"10.77.0.1/32","10.0.0.169/32").equals("10.77.0.1/32"))throw new AssertionError("Confirmed route lost");
  if(!NativeHomeRoutes.restoreSelection(home,"","10.0.0.169/32").equals("10.77.0.1/32"))throw new AssertionError("Stale legacy route not recovered");
  if(!NativeHomeRoutes.restoreSelection(home,"","10.77.0.1/32").equals("10.77.0.1/32"))throw new AssertionError("Legacy valid selection lost");
  if(!NativeHomeRoutes.restoreSelection(wider,"10.77.0.1/32","10.77.0.0/24").equals("10.77.0.1/32"))throw new AssertionError("Narrow route broadened");
  if(!NativeHomeRoutes.restoreSelection(wider,"","10.0.0.169/32").isEmpty())throw new AssertionError("Subnet auto-selected");
  if(!NativeHomeRoutes.restoreSelection(both,"","").isEmpty())throw new AssertionError("Ambiguous route auto-selected");
  if(!NativeHomeRoutes.restoreSelection("[Peer]\nAllowedIPs = 0.0.0.0/0\n","","").isEmpty())throw new AssertionError("Default route auto-selected");
  String asus="[Interface]\nAddress = 10.6.0.4/32\nDNS = 10.6.0.1\n[Peer]\nAllowedIPs = 0.0.0.0/0,::/0\n";
  String scope="10.0.0.0/24,10.6.0.0/24";
  if(!NativeHomeRoutes.broadInternet(asus)||!NativeHomeRoutes.covers(asus,scope)||!NativeHomeRoutes.fromConfig(asus).isEmpty())throw new AssertionError("router defaults");
  if(!NativeHomeRoutes.dnsHostSuggestions(asus).equals(Arrays.asList("10.6.0.1/32")))throw new AssertionError("DNS host evidence");
  if(!NativeHomeRoutes.authorizedDns(asus,scope,"").isEmpty()||!NativeHomeRoutes.authorizedDns(asus,scope,"10.6.0.1/32").contains(MultiTunnelIpv4Rewriter.parseIpv4("10.6.0.1")))throw new AssertionError("Home DNS opt-in");
  for(String bad:new String[]{"10.6.0.2/32","8.8.8.8/32","10.6.0.1/32,10.6.0.1/32","10.6.0.0/24"})try{NativeHomeRoutes.authorizedDns(asus,scope,bad);throw new AssertionError("unauthorized DNS");}catch(IllegalArgumentException expected){}
  try{NativeHomeRoutes.authorizedDns(asus,"10.0.0.0/24","10.6.0.1/32");throw new AssertionError("DNS outside scope");}catch(IllegalArgumentException expected){}
  if(!NativeHomeRoutes.normalize("10.0.0.0/24, 10.6.0.0/24").equals(scope))throw new AssertionError("normalization");
  if(!NativeHomeRoutes.normalizeUserInput("10.77.0.1, 192.168.50.0/24").equals("10.77.0.1/32,192.168.50.0/24"))throw new AssertionError("bare host normalization");
  if(!NativeHomeRoutes.covers(asus,NativeHomeRoutes.normalizeUserInput("10.77.0.1")))throw new AssertionError("ASUS host coverage");
  for(String bad:new String[]{"8.8.8.8","0.0.0.0/0","::/0","10.77.0.1,10.77.0.0/24","10.77.0.1,"})
      try{NativeHomeRoutes.normalizeUserInput(bad);throw new AssertionError("unsafe host input accepted");}catch(IllegalArgumentException expected){}
  if(!NativeHomeRoutes.restoreSelection(asus,scope,"").equals(scope))throw new AssertionError("multi-range restore");
  for(String bad:new String[]{"0.0.0.0/0","::/0","10.0.0.0/24,fd00::/64","10.0.0.0/24,10.0.0.1/32","10.253.0.0/24","10.0.0.0/24,","10.0.0.0/24,8.8.8.8/32"})
      if(NativeHomeRoutes.covers(asus,bad))throw new AssertionError("invalid scope accepted");
  if(NativeHomeRoutes.covers("[Peer]\nAllowedIPs = 10.0.0.0/24\n",scope))throw new AssertionError("partial coverage");
  if(NativeRoutingMetrics.perSecond(1000,3048,2000)!=1024||NativeRoutingMetrics.perSecond(200,100,1000)!=0||NativeRoutingMetrics.perSecond(0,1,0)!=0)throw new AssertionError();
  if(!NativeRoutingMetrics.rate(1024).equals("1.0 KiB/s"))throw new AssertionError();
  System.out.println("Home route suggestions and live rate metrics PASS");
 }
}
