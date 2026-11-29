package com.yooshastan.wonheeproxy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/** Offline, deliberately narrow first-flight parser. No sockets or forwarding.
 * TLS SNI is not an authenticated identity or proof of the encrypted URL.
 * A trusted kernel-origin proof and an independently protected transport
 * remain mandatory before a production consumer can use this parser. */
final class ValidationProbePrefix {
    static final int MAX_PREFIX=16384, MAX_HTTP=4096;
    private static IOException bad(){return new IOException("unsupported validation prefix");}
    static String httpHost(byte[] request)throws IOException{
        if(request==null||request.length<16||request.length>MAX_HTTP)throw bad();
        for(byte b:request){int n=b&255;if(n!=13&&n!=10&&(n<32||n>126))throw bad();}
        String raw=new String(request,StandardCharsets.US_ASCII);
        if(!raw.endsWith("\r\n\r\n")||raw.indexOf("\r\n\r\n")!=raw.length()-4)throw bad();
        String[] lines=raw.substring(0,raw.length()-4).split("\r\n",-1);
        if(lines.length<2||lines.length>24||!lines[0].matches("GET /generate_204 HTTP/1\\.[01]"))throw bad();
        Set<String> seen=new HashSet<>();
        String host=null;
        for(int i=1;i<lines.length;i++){
            String line=lines[i];int p=line.indexOf(':');
            if(p<1||!line.substring(0,p).matches("[A-Za-z0-9-]+")||line.indexOf('\r')>=0||line.indexOf('\n')>=0)throw bad();
            String name=line.substring(0,p).toLowerCase(java.util.Locale.ROOT),value=line.substring(p+1).trim();
            if(!seen.add(name)||value.isEmpty())throw bad();
            switch(name){
                case "host":host=value;break;
                case "connection":if(!value.equalsIgnoreCase("close")&&!value.equalsIgnoreCase("keep-alive"))throw bad();break;
                case "user-agent":case "accept":case "accept-encoding":case "cache-control":case "pragma":break;
                default:throw bad();
            }
        }
        if(!ValidationProbeAdmission.webHost(host))throw bad();
        return host;
    }
    // Accept precisely one complete TLS handshake record containing precisely
    // one ClientHello. Fragmented/combined records and ECH are unsupported.
    static String tlsHost(byte[] record)throws IOException{
        if(record==null||record.length<9||record.length>MAX_PREFIX)throw bad();
        Cursor c=new Cursor(record,0,record.length);
        if(c.u8()!=22||c.u8()!=3)throw bad();
        int minor=c.u8();if(minor<1||minor>3||c.u16()!=c.remaining())throw bad();
        if(c.u8()!=1||c.u24()!=c.remaining())throw bad();
        if(c.u8()!=3||c.u8()!=3)throw bad();
        c.skip(32);
        int sid=c.u8();if(sid>32)throw bad();c.skip(sid);
        int suites=c.u16();if(suites<2||suites%2!=0)throw bad();c.skip(suites);
        int comp=c.u8();if(comp!=1||c.u8()!=0)throw bad();
        int extensions=c.u16();if(extensions!=c.remaining())throw bad();
        Set<Integer> seen=new HashSet<>();String host=null;
        while(c.remaining()>0){
            int type=c.u16(),length=c.u16();
            if(!seen.add(type)||type==0xfe0d||type==0xffce||type==42)throw bad();
            Cursor e=c.take(length);
            if(type!=0)continue;
            if(e.u16()!=e.remaining()||e.u8()!=0)throw bad();
            int n=e.u16();if(n<1||n>253||n!=e.remaining())throw bad();
            byte[] name=e.bytes(n);
            for(byte b:name){int v=b&255;if(!(v>='a'&&v<='z'||v>='0'&&v<='9'||v=='.'||v=='-'))throw bad();}
            host=new String(name,StandardCharsets.US_ASCII);
        }
        if(!ValidationProbeAdmission.webHost(host))throw bad();
        return host;
    }
    static boolean admits(ValidationProbeAdmission.Lease lease,ValidationProbeAdmission.Session state,long now,
                          int kernelOwner,int originalIp,int originalPort,byte[] prefix){
        if(lease==null)return false;
        try{
            String host=originalPort==80?httpHost(prefix):originalPort==443?tlsHost(prefix):null;
            return host!=null&&lease.allows(state,now,kernelOwner,originalIp,originalPort,host);
        }catch(IOException|RuntimeException e){return false;}
    }
    private static final class Cursor{
        final byte[] a;int p;final int end;
        Cursor(byte[] a,int p,int end){this.a=a;this.p=p;this.end=end;}
        int remaining(){return end-p;}
        int u8()throws IOException{if(p>=end)throw bad();return a[p++]&255;}
        int u16()throws IOException{return (u8()<<8)|u8();}
        int u24()throws IOException{return (u8()<<16)|(u8()<<8)|u8();}
        void skip(int n)throws IOException{if(n<0||n>remaining())throw bad();p+=n;}
        Cursor take(int n)throws IOException{int start=p;skip(n);return new Cursor(a,start,p);}
        byte[] bytes(int n)throws IOException{int start=p;skip(n);return Arrays.copyOfRange(a,start,p);}
    }
    private ValidationProbePrefix(){}
}
