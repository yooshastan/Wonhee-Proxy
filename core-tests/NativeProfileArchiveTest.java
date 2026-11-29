package com.yooshastan.wonheeproxy;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;
public final class NativeProfileArchiveTest {
    interface Attempt {void run()throws Exception;}
    private static void check(boolean ok){if(!ok)throw new AssertionError();}
    private static void refused(Attempt a)throws Exception{try{a.run();throw new AssertionError("Expected refusal");}catch(IllegalArgumentException|javax.crypto.AEADBadTagException expected){}}
    public static void main(String[] args)throws Exception{
        char[] password="test archive passphrase".toCharArray();
        byte[] clear="synthetic profile, not a real credential".getBytes(StandardCharsets.UTF_8);
        byte[] a=NativeProfileArchive.seal(clear,password),b=NativeProfileArchive.seal(clear,password);
        check(!Arrays.equals(a,b));check(Arrays.equals(clear,NativeProfileArchive.open(a,password)));
        check(Arrays.equals(clear,NativeProfileArchive.open(b,password)));
        refused(()->NativeProfileArchive.open(a,"different password".toCharArray()));
        for(int i:new int[]{0,7,8,24,a.length-1}){byte[] changed=a.clone();changed[i]^=1;refused(()->NativeProfileArchive.open(changed,password));}
        refused(()->NativeProfileArchive.open(Arrays.copyOf(a,a.length-1),password));
        refused(()->NativeProfileArchive.open(new byte[NativeProfileArchive.MAX_PACKET+1],password));
        refused(()->NativeProfileArchive.seal(new byte[NativeProfileArchive.MAX_CLEAR+1],password));
        refused(()->NativeProfileArchive.seal(clear,"too short".toCharArray()));
        for(int mask=0;mask<8;mask++){
            boolean hasA=(mask&1)!=0,hasB=(mask&2)!=0,hasHome=(mask&4)!=0;
            for(int schema=0;schema<=3;schema++)
                check(NativeProfileArchive.validPayloadSchema(schema,hasA,hasB,hasHome)==
                    (hasA&&(schema==1&&hasB||schema==2&&!hasB)));
            if(hasA)check(NativeProfileArchive.payloadSchema(hasA,hasB,hasHome)==(hasB?1:2));
            else refused(()->NativeProfileArchive.payloadSchema(hasA,hasB,hasHome));
        }
        Arrays.fill(password,'\0');System.out.println("Portable archive authentication and bounds passed");
    }
}
