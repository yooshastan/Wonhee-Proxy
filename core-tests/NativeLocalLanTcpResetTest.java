package com.yooshastan.wonheeproxy;

public final class NativeLocalLanTcpResetTest {
    static void check(boolean value,String msg){if(!value)throw new AssertionError(msg);}
    static void p16(byte[] b,int i,int v){b[i]=(byte)(v>>>8);b[i+1]=(byte)v;}
    static void p32(byte[] b,int i,int v){p16(b,i,v>>>16);p16(b,i+2,v);}
    static long sum(byte[] b,int i,int end,long s){
        for(;i<end;i+=2)s+=((b[i]&255)<<8)|(b[i+1]&255);
        while(s>65535)s=(s&65535)+(s>>>16);
        return s;
    }
    public static void main(String[] args){
        byte[] syn=new byte[48];syn[0]=0x45;p16(syn,2,syn.length);syn[9]=6;
        p32(syn,12,NativeAppRoutingPolicy.TUN);p32(syn,16,0xc0a83201);
        p16(syn,20,54321);p16(syn,22,443);p32(syn,24,0xffffffff);
        syn[32]=0x60;syn[33]=2; // 24-byte TCP header, four payload bytes
        NativeAppRoutingPolicy.Key k=NativeAppRoutingPolicy.key(syn,false);
        byte[] rst=NativeLocalLanTcpReset.forSyn(syn,k);
        check(rst!=null&&k.equals(NativeAppRoutingPolicy.key(rst,true)),"reverse exact tuple");
        check(rst[33]==0x14&&NativeAppRoutingPolicy.ip(rst,28)==4,"RST+ACK and sequence wrap");
        check(sum(rst,0,20,0)==65535,"IPv4 checksum");
        check(sum(rst,20,40,sum(rst,12,20,26))==65535,"TCP pseudoheader checksum");
        syn[33]=0x10;check(NativeLocalLanTcpReset.forSyn(syn,k)==null,"not a SYN");
        syn[33]=2;syn[19]++;check(NativeLocalLanTcpReset.forSyn(syn,k)==null,"different tuple");
        check(NativeLocalLanTcpReset.forSyn(null,k)==null,"malformed");
        System.out.println("NativeLocalLanTcpResetTest PASS");
    }
}
