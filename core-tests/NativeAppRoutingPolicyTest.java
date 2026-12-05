package com.yooshastan.wonheeproxy;
import java.util.*;
public class NativeAppRoutingPolicyTest {
 static int ip(String s){return MultiTunnelIpv4Rewriter.parseIpv4(s);}
 static NativeAppRoutingPolicy.Key key(String addr,int proto,int port){return new NativeAppRoutingPolicy.Key(ip(addr),40000,port,proto);}
 static void eq(int a,int b){if(a!=b)throw new AssertionError(a+" != "+b);}
 // Compare the length-aware parser with the original exact-array contract.
 static NativeAppRoutingPolicy.Key reference(byte[] b,boolean reply){
  if(b==null||b.length<28||b.length>1280||b[0]!=0x45||NativeAppRoutingPolicy.u16(b,2)!=b.length||(NativeAppRoutingPolicy.u16(b,6)&0xbfff)!=0)return null;
  int proto=b[9]&255;
  if(proto==6){if(b.length<40||((b[32]&255)>>>4)<5||20+((b[32]&255)>>>4)*4>b.length)return null;}
  else if(proto==17){if(NativeAppRoutingPolicy.u16(b,24)!=b.length-20)return null;}else return null;
  int local=NativeAppRoutingPolicy.ip(b,reply?16:12),remote=NativeAppRoutingPolicy.ip(b,reply?12:16);
  int lp=NativeAppRoutingPolicy.u16(b,reply?22:20),rp=NativeAppRoutingPolicy.u16(b,reply?20:22);
  if(local!=NativeAppRoutingPolicy.TUN||remote==NativeAppRoutingPolicy.TUN||lp==0||rp==0)return null;
  return new NativeAppRoutingPolicy.Key(remote,lp,rp,proto);
 }
 static void compareParser(byte[] b,int n){
  for(boolean reply:new boolean[]{false,true}){
   NativeAppRoutingPolicy.Key expected=reference(Arrays.copyOf(b,n),reply);
   if(!Objects.equals(expected,NativeAppRoutingPolicy.key(b,n,reply)))throw new AssertionError("length-aware packet parser mismatch");
  }
 }
 static void parserFixtures(){
  byte[] b=new byte[2048];Arrays.fill(b,(byte)0x7f);
  Arrays.fill(b,0,40,(byte)0);
  b[0]=0x45;b[3]=28;b[9]=17;b[12]=10;b[13]=(byte)253;b[15]=1;b[16]=1;b[17]=1;b[18]=1;b[19]=1;
  b[20]=1;b[21]=1;b[23]=53;b[25]=8;
  if(NativeAppRoutingPolicy.key(b,28,false)==null)throw new AssertionError("valid UDP");
  for(int n=0;n<=1281;n++)compareParser(b,n);
  b[3]=40;b[9]=6;b[32]=0x50;b[33]=2;
  if(NativeAppRoutingPolicy.key(b,40,false)==null)throw new AssertionError("valid TCP");
  for(int n=0;n<=1281;n++)compareParser(b,n);
  for(int i=0;i<40;i++){byte old=b[i];b[i]=(byte)~old;compareParser(b,40);b[i]=old;}
  byte[] reversed=b.clone();System.arraycopy(b,16,reversed,12,4);System.arraycopy(b,12,reversed,16,4);
  if(NativeAppRoutingPolicy.key(reversed,40,true)==null)throw new AssertionError("valid reply");compareParser(reversed,40);
  b[0]=0x60;compareParser(b,40);
  if(NativeAppRoutingPolicy.key(b,-1,false)!=null||NativeAppRoutingPolicy.key(b,2049,false)!=null||NativeAppRoutingPolicy.key(new byte[20],28,false)!=null)throw new AssertionError("invalid read bounds");
 }
 public static void main(String[] args){
  parserFixtures();
  int[] cat=new int[AppUseCategories.LABELS.length],pro=new int[NativeAppRoutingPolicy.SELECTORS.length];
  Arrays.fill(cat,3);Arrays.fill(pro,3);
  cat[AppUseCategories.REGIONAL]=1;pro[1]=0;pro[4]=-1;
  NativeAppRoutingPolicy p=new NativeAppRoutingPolicy(new NativeAppRoutingPolicy.Prefix("10.0.0.0/24"),0,cat,pro);
  NativeAppRoutingPolicy.App regional=new NativeAppRoutingPolicy.App(AppUseCategories.REGIONAL,3),direct=new NativeAppRoutingPolicy.App(AppUseCategories.REGIONAL,0),blocked=new NativeAppRoutingPolicy.App(AppUseCategories.PRIVATE,-1);
  eq(p.choose(key("1.1.1.1",6,443),regional,false),0);
  eq(p.choose(key("8.8.8.8",6,80),regional,false),1);
  eq(p.choose(key("8.8.8.8",6,80),direct,false),0);
  eq(p.choose(key("8.8.8.8",6,80),blocked,false),-1);
  eq(p.choose(key("10.0.0.169",6,443),regional,false),2);
  eq(p.choose(key("10.0.1.1",6,443),regional,false),-1);
  eq(p.choose(key("100.64.0.1",6,443),regional,false),-1);
  eq(p.choose(key("1.1.1.1",17,53),null,true),-1);
  NativeAppRoutingPolicy.Key dns=key("1.1.1.1",6,53);
  eq(p.dnsExit(dns,regional,false,0,0),0);
  eq(p.dnsExit(dns,regional,false,1,0),1);
  eq(p.dnsExit(dns,regional,false,2,0),1);
  eq(p.dnsExit(dns,direct,false,2,1),0);
  eq(p.dnsExit(dns,blocked,false,2,0),-1);
  eq(p.dnsExit(dns,null,true,1,0),0);
  eq(p.dnsExit(dns,null,true,2,0),-1);
  eq(p.dnsExit(dns,null,false,2,0),-1);
  eq(p.dnsExit(key("8.8.8.8",6,53),regional,false,2,0),-1);
  eq(p.dnsExit(key("1.1.1.1",17,53),regional,false,2,0),-1);
  eq(p.dnsExit(dns,regional,false,3,0),-1);
  NativeAppRoutingPolicy single=new NativeAppRoutingPolicy(null,0,cat,pro,1);
  eq(single.choose(key("8.8.8.8",6,80),regional,false),-1);
  eq(single.choose(key("8.8.8.8",6,443),regional,false),0);
  eq(single.dnsExit(dns,regional,false,0,0),-1);
  eq(single.dnsExit(dns,direct,false,0,1),-1);
  eq(single.dnsExit(dns,direct,false,0,0),0);
  eq(single.choose(key("10.0.0.169",6,443),direct,false),-1);
  NativeAppRoutingPolicy multi=NativeAppRoutingPolicy.forHomeRanges("10.0.0.0/24,10.6.0.0/24",0,cat,pro,3);
  for(String address:new String[]{"10.0.0.0","10.0.0.255","10.6.0.0","10.6.0.255","10.7.0.1","192.168.0.1","1.1.1.1"}){
   int a=ip(address);
   if(multi.homeContains(a)!=multi.home.stream().anyMatch(h->h.contains(a))||single.homeContains(a))throw new AssertionError("Home membership");
  }
  eq(multi.choose(key("10.0.0.169",6,443),direct,false),2);
  eq(multi.choose(key("10.6.0.7",17,443),regional,false),2);
  eq(multi.choose(key("10.7.0.7",17,443),regional,false),-1);
  eq(multi.choose(key("8.8.8.8",6,80),regional,false),1);
  eq(multi.choose(key("10.6.0.7",6,443),blocked,false),-1);
  Set<Integer> homeDns=Collections.singleton(ip("10.6.0.1"));
  eq(multi.homeDnsExit(key("10.6.0.1",6,53),direct,homeDns),2);
  eq(multi.homeDnsExit(key("10.6.0.1",17,53),direct,homeDns),-1);
  eq(multi.homeDnsExit(key("10.6.0.1",6,53),null,homeDns),-1);
  eq(multi.homeDnsExit(key("10.6.0.1",6,53),blocked,homeDns),-1);
  eq(multi.homeDnsExit(key("10.6.0.2",6,53),direct,homeDns),-1);
  eq(multi.homeDnsExit(key("10.6.0.1",6,53),direct,Collections.emptySet()),-1);
  eq(multi.homeDnsExit(key("1.1.1.1",6,53),direct,homeDns),-1);
  eq(single.homeDnsExit(key("10.6.0.1",6,53),direct,homeDns),-1);
  pro[4]=3;
  NativeAppRoutingPolicy localDns=NativeAppRoutingPolicy.forHomeRanges("10.6.0.0/24",0,cat,pro,3);
  eq(localDns.homeDnsExit(key("10.6.0.1",17,53),regional,homeDns),2);
  pro[4]=-1;
  pro[3]=0;
  NativeAppRoutingPolicy dnsOverride=new NativeAppRoutingPolicy(null,0,cat,pro);
  eq(dnsOverride.dnsExit(dns,regional,false,2,1),0);
  eq(p.choose(key("8.8.8.8",6,443),null,false),-1);
  eq(p.choose(key("8.8.8.8",6,443),null,true),-1);
  eq(p.choose(key("8.8.8.8",6,443),blocked,false),-1);
  eq(p.choose(key("10.0.0.169",6,443),blocked,false),-1);
   cat[AppUseCategories.REGIONAL]=-1;
   NativeAppRoutingPolicy p2=new NativeAppRoutingPolicy(new NativeAppRoutingPolicy.Prefix("10.0.0.0/24"),0,cat,pro);
   eq(p2.choose(key("8.8.8.8",6,443),direct,false),-1);
   eq(p2.choose(key("10.0.0.169",6,443),direct,false),-1);
   eq(NativeAppRoutingPolicy.selector(key("8.8.8.8",17,123)),15);
   eq(NativeAppRoutingPolicy.selector(key("8.8.8.8",6,25)),14);
   NativeAppRoutingPolicy.Ledger l=new NativeAppRoutingPolicy.Ledger();
  NativeAppRoutingPolicy.Key tcp=key("8.8.8.8",6,443),udp=key("1.1.1.1",17,53);
  if(l.admit(tcp,false,10001,0,1)!=null||l.reply(tcp,0,1))throw new AssertionError("unowned flow");
  if(l.admit(tcp,true,10001,0,1)==null||!l.reply(tcp,0,2)||l.reply(tcp,1,2))throw new AssertionError("ownership");
  if(l.admit(tcp,true,10002,1,2)!=null||l.admit(tcp,true,10001,1,2)!=null)throw new AssertionError("flow migration");
  if(l.admit(udp,false,10001,1,1)==null||!l.reply(udp,1,2)||l.reply(udp,0,2)||l.reply(udp,1,60001))throw new AssertionError("UDP expiry");
  if(l.reply(tcp,0,300001)||l.admit(tcp,false,10001,0,300001)!=null)throw new AssertionError("TCP expiry");
  try{new NativeAppRoutingPolicy.Prefix("0.0.0.0/0");throw new AssertionError();}catch(IllegalArgumentException expected){}
  try{new NativeAppRoutingPolicy.Prefix("192.168.0.0/8");throw new AssertionError();}catch(IllegalArgumentException expected){}
  System.out.println("Native app routing policy/ownership PASS");
 }
}
