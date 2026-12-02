package com.yooshastan.wonheeproxy;

/** Synthesize an IPv4 TCP RST+ACK only for an admitted initial SYN whose
 * physical connection could not be established. No routing or socket access. */
final class NativeLocalLanTcpReset {
    private NativeLocalLanTcpReset(){}
    static byte[] forSyn(byte[] syn,NativeAppRoutingPolicy.Key expected){
        if(expected==null||expected.proto!=6||!expected.equals(NativeAppRoutingPolicy.key(syn,false))
            ||!NativeAppRoutingPolicy.syn(syn)||!NativeAppRoutingPolicy.privateIp(expected.remote))return null;
        int tcpHeader=((syn[32]&255)>>>4)*4;
        int ack=NativeAppRoutingPolicy.ip(syn,24)+1+syn.length-20-tcpHeader;
        byte[] b=new byte[40];
        b[0]=0x45;put16(b,2,b.length);b[8]=64;b[9]=6;
        System.arraycopy(syn,16,b,12,4);System.arraycopy(syn,12,b,16,4);
        put16(b,20,expected.remotePort);put16(b,22,expected.localPort);
        put32(b,28,ack);b[32]=0x50;b[33]=0x14;
        put16(b,10,checksum(b,0,20,0));
        long pseudo=0;
        for(int i=12;i<20;i+=2)pseudo+=NativeAppRoutingPolicy.u16(b,i);
        put16(b,36,checksum(b,20,20,pseudo+6+20));
        return b;
    }
    private static int checksum(byte[] b,int off,int len,long sum){
        for(int i=off;i<off+len;i+=2)sum+=NativeAppRoutingPolicy.u16(b,i);
        while((sum>>>16)!=0)sum=(sum&65535)+(sum>>>16);
        return (int)(~sum)&65535;
    }
    private static void put16(byte[] b,int off,int n){b[off]=(byte)(n>>>8);b[off+1]=(byte)n;}
    private static void put32(byte[] b,int off,int n){put16(b,off,n>>>16);put16(b,off+2,n);}
}
