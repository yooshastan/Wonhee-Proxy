package com.yooshastan.wonheeproxy;
import java.io.*;
import java.nio.charset.StandardCharsets;
public final class NativeProtectedWebProbeTest {
    static void check(boolean ok){if(!ok)throw new AssertionError();}
    static ByteArrayInputStream in(String s){return new ByteArrayInputStream(s.getBytes(StandardCharsets.US_ASCII));}
    public static void main(String[] args)throws Exception{
        NativeProtectedWebProbe.require204(in("HTTP/1.1 204 No Content\r\nDate: today\r\n\r\n"));
        NativeProtectedWebProbe.require204(in("HTTP/1.0 204\r\nContent-Length: 0\r\n\r\n"));
        for(String s:new String[]{"HTTP/1.1 200 OK\r\n\r\n","HTTP/1.1 302 Found\r\n\r\n","HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n","HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n","HTTP/1.1 204 No Content\r\nLocation: https://example.com\r\n\r\n","HTTP/1.1 204 No Content\r\n","HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"}){
            try{NativeProtectedWebProbe.require204(in(s));throw new AssertionError("Unexpected success");}catch(IOException expected){}
        }
        int ip=0x8efa0101;
        check(NativeProtectedWebProbe.tuple(ip,12345,443,6,ip,12345));
        check(!NativeProtectedWebProbe.tuple(ip+1,12345,443,6,ip,12345));
        check(!NativeProtectedWebProbe.tuple(ip,12346,443,6,ip,12345));
        check(!NativeProtectedWebProbe.tuple(ip,12345,80,6,ip,12345));
        check(!NativeProtectedWebProbe.tuple(ip,12345,443,17,ip,12345));
        for(int denied:new int[]{0,0x7f000001,0x0a000001,0xc0a80101,0xac100101,0xa9fe0101,0x64400101,0xe0000001,0xc6336401})
            check(!NativeProtectedWebProbe.publicV4(denied));
        check(NativeProtectedWebProbe.fresh(1001,1000));check(!NativeProtectedWebProbe.fresh(999,1000));check(!NativeProtectedWebProbe.fresh(61001,1000));
        ByteArrayOutputStream req=new ByteArrayOutputStream();NativeProtectedWebProbe.request(req);check(req.toString("US-ASCII").startsWith("GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n"));
        System.out.println("Protected web probe framing, tuple and freshness PASS");
    }
}
