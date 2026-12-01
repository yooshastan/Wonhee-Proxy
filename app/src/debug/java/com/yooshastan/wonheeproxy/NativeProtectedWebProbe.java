package com.yooshastan.wonheeproxy;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Bounded fixed-host HTTPS check, not an Android NetworkMonitor response. */
final class NativeProtectedWebProbe {
    static final String HOST="connectivitycheck.gstatic.com";
    static final long VALID_MS=60000, MIN_INTERVAL_MS=15000;
    static boolean publicV4(int ip){
        int a=ip>>>24,b=(ip>>>16)&255,c=(ip>>>8)&255;
        return a>0&&a<224&&a!=10&&a!=127&&!(a==100&&b>=64&&b<=127)
            &&!(a==169&&b==254)&&!(a==172&&b>=16&&b<=31)&&!(a==192&&(b==168||b==0||b==2))
            &&!(a==198&&(b==18||b==19||(b==51&&c==100)))&&!(a==203&&b==0&&c==113);
    }
    static boolean tuple(int remote,int localPort,int remotePort,int proto,int expectedIp,int expectedPort){
        return publicV4(expectedIp)&&expectedPort>0&&remote==expectedIp&&localPort==expectedPort&&remotePort==443&&proto==6;
    }
    static boolean fresh(long now,long completed){return completed>0&&now>=completed&&now-completed<=VALID_MS;}
    static void request(OutputStream out)throws IOException{
        out.write(("GET /generate_204 HTTP/1.1\r\nHost: "+HOST+"\r\nConnection: close\r\nAccept: */*\r\n\r\n").getBytes(StandardCharsets.US_ASCII));out.flush();
    }
    private static String line(InputStream in,int[] budget)throws IOException{
        StringBuilder s=new StringBuilder();
        while(budget[0]-->0){
            int b=in.read();if(b<0)throw new EOFException();
            if(b==13){if(budget[0]--<=0||in.read()!=10)throw new IOException();return s.toString();}
            if(b<32||b>126||s.length()>=2048)throw new IOException();s.append((char)b);
        }
        throw new IOException();
    }
    static void require204(InputStream in)throws IOException{
        int[] budget={8192};
        if(!line(in,budget).matches("HTTP/1\\.[01] 204(?: .*)?"))throw new IOException("No genuine 204");
        boolean length=false;
        for(String h;!(h=line(in,budget)).isEmpty();){
            int i=h.indexOf(':');if(i<1||!h.substring(0,i).matches("[A-Za-z0-9!#$%&'*+.^_~|-]+"))throw new IOException();
            String name=h.substring(0,i).toLowerCase(Locale.ROOT),v=h.substring(i+1).trim();
            if(name.equals("transfer-encoding")||name.equals("location"))throw new IOException();
            if(name.equals("content-length")){if(length||!v.equals("0"))throw new IOException();length=true;}
        }
    }
    private NativeProtectedWebProbe(){}
}
