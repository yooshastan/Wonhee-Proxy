package com.yooshastan.wonheeproxy;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class ValidationProbePrefixTest {
    static final String HOST="connectivitycheck.gstatic.com";
    static final int IP=0x08080808;
    static void check(boolean b){if(!b)throw new AssertionError();}
    static byte[] ascii(String s){return s.getBytes(StandardCharsets.US_ASCII);}
    static byte[] http(String host){return ascii("GET /generate_204 HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n");}
    static void u16(ByteArrayOutputStream b,int n){b.write(n>>>8);b.write(n);}
    static byte[] hello(String host,int extra)throws Exception{
        byte[] name=ascii(host);
        ByteArrayOutputStream ex=new ByteArrayOutputStream();
        u16(ex,0);u16(ex,name.length+5);u16(ex,name.length+3);ex.write(0);u16(ex,name.length);ex.write(name);
        if(extra>=0){u16(ex,extra);u16(ex,0);}
        ByteArrayOutputStream body=new ByteArrayOutputStream();
        u16(body,0x0303);body.write(new byte[32]);body.write(0);u16(body,2);u16(body,0x1301);body.write(1);body.write(0);
        u16(body,ex.size());body.write(ex.toByteArray());
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        out.write(22);u16(out,0x0301);u16(out,body.size()+4);out.write(1);out.write(0);u16(out,body.size());out.write(body.toByteArray());
        return out.toByteArray();
    }
    static void rejectHttp(byte[] a)throws Exception{try{ValidationProbePrefix.httpHost(a);throw new AssertionError("accepted HTTP");}catch(IOException expected){}}
    static void rejectTls(byte[] a)throws Exception{try{ValidationProbePrefix.tlsHost(a);throw new AssertionError("accepted TLS");}catch(IOException expected){}}
    public static void main(String[] args)throws Exception{
        check(ValidationProbePrefix.httpHost(http(HOST)).equals(HOST));
        check(ValidationProbePrefix.tlsHost(hello(HOST,-1)).equals(HOST));
        rejectHttp(http("example.com"));rejectHttp(http(HOST+".evil.test"));
        rejectHttp(ascii("GET / HTTP/1.1\r\nHost: "+HOST+"\r\n\r\n"));
        rejectHttp(ascii("CONNECT "+HOST+":443 HTTP/1.1\r\nHost: "+HOST+"\r\n\r\n"));
        rejectHttp(ascii("GET /generate_204 HTTP/1.1\r\nHost: "+HOST+"\r\nHost: evil.test\r\n\r\n"));
        rejectHttp(ascii("GET /generate_204 HTTP/1.1\r\nHost: "+HOST+"\r\nCookie: secret\r\n\r\n"));
        rejectHttp(ascii("GET /generate_204 HTTP/1.1\r\nHost: "+HOST+"\r\nContent-Length: 1\r\n\r\nx"));
        rejectHttp(ascii(new String(http(HOST),StandardCharsets.US_ASCII)+"GET / HTTP/1.1\r\n\r\n"));
        rejectTls(hello("example.com",-1));rejectTls(hello(HOST+".evil.test",-1));
        rejectTls(hello(HOST,0));rejectTls(hello(HOST,0xfe0d));rejectTls(hello(HOST,42));
        byte[] tls=hello(HOST,-1);
        for(int n=0;n<tls.length;n++)rejectTls(Arrays.copyOf(tls,n));
        rejectTls(Arrays.copyOf(tls,tls.length+1));
        byte[] q=NativeProtectedDnsMessage.testQuery(HOST,25);
        byte[] a=ValidationProbeAdmissionTest.answer(q,IP,30);
        ValidationProbeAdmission.Session s=ValidationProbeAdmissionTest.session(1,136,true,true,true,false,false);
        ValidationProbeAdmission.Lease lease=ValidationProbeAdmission.fromAuthenticatedAnswer(s,q,a,1000);
        check(ValidationProbePrefix.admits(lease,s,1000,1073,IP,80,http(HOST)));
        check(ValidationProbePrefix.admits(lease,s,1000,1073,IP,443,tls));
        check(!ValidationProbePrefix.admits(lease,s,1000,0,IP,443,tls));
        check(!ValidationProbePrefix.admits(lease,s,1000,1073,IP+1,443,tls));
        check(!ValidationProbePrefix.admits(lease,s,31000,1073,IP,443,tls));
        check(!ValidationProbePrefix.admits(lease,s,1000,1073,IP,80,tls));
        check(!ValidationProbePrefix.admits(lease,s,1000,1073,IP,443,http(HOST)));
        check(!ValidationProbePrefix.admits(lease,ValidationProbeAdmissionTest.session(2,136,true,true,true,false,false),1000,1073,IP,443,tls));
        System.out.println("Offline validation HTTP and TLS first-flight admission PASS");
    }
}
