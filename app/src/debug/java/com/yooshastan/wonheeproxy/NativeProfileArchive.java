package com.yooshastan.wonheeproxy;

import java.util.Arrays;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Fixed-version authenticated portable profile archive. No Android or network dependency. */
final class NativeProfileArchive {
    static final int MAX_CLEAR=256*1024, ITERATIONS=600000, MIN_PASSWORD=12, MAX_PASSWORD=256;
    private static final byte[] MAGIC={'W','N','V','P','R','O','F',1};
    private static final int SALT=16, NONCE=12, TAG=16, HEADER=MAGIC.length+SALT+NONCE;
    static final int MAX_PACKET=HEADER+MAX_CLEAR+TAG;
    private NativeProfileArchive(){}
    // Payload schema 1 retains the legacy required A+B shape. Schema 2
    // explicitly permits missing B, preserving optional saved Home.
    static int payloadSchema(boolean a,boolean b,boolean home){
        if(!a)throw new IllegalArgumentException("Exit A required");
        return b?1:2;
    }
    static boolean validPayloadSchema(int schema,boolean a,boolean b,boolean home){
        return a&&(schema==1&&b||schema==2&&!b);
    }
    static boolean validPassword(char[] password){return password!=null&&password.length>=MIN_PASSWORD&&password.length<=MAX_PASSWORD;}
    private static Cipher cipher(int mode,char[] password,byte[] header)throws Exception{
        if(!validPassword(password))throw new IllegalArgumentException("Invalid passphrase length");
        byte[] salt=Arrays.copyOfRange(header,MAGIC.length,MAGIC.length+SALT);
        byte[] nonce=Arrays.copyOfRange(header,MAGIC.length+SALT,HEADER);
        PBEKeySpec spec=new PBEKeySpec(password,salt,ITERATIONS,256);
        byte[] key=null;
        try{
            key=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode,new SecretKeySpec(key,"AES"),new GCMParameterSpec(TAG*8,nonce));
            c.updateAAD(header);return c;
        }finally{spec.clearPassword();if(key!=null)Arrays.fill(key,(byte)0);Arrays.fill(salt,(byte)0);Arrays.fill(nonce,(byte)0);}
    }
    static byte[] seal(byte[] clear,char[] password)throws Exception{
        if(clear==null||clear.length==0||clear.length>MAX_CLEAR||!validPassword(password))throw new IllegalArgumentException("Invalid archive input");
        byte[] header=new byte[HEADER];new SecureRandom().nextBytes(header);
        System.arraycopy(MAGIC,0,header,0,MAGIC.length);
        byte[] sealed=cipher(Cipher.ENCRYPT_MODE,password,header).doFinal(clear);
        try{
            byte[] out=Arrays.copyOf(header,header.length+sealed.length);
            System.arraycopy(sealed,0,out,header.length,sealed.length);return out;
        }finally{Arrays.fill(sealed,(byte)0);}
    }
    static byte[] open(byte[] packet,char[] password)throws Exception{
        if(packet==null||packet.length<=HEADER+TAG||packet.length>MAX_PACKET||!validPassword(password))throw new IllegalArgumentException("Invalid archive input");
        for(int i=0;i<MAGIC.length;i++)if(packet[i]!=MAGIC[i])throw new IllegalArgumentException("Unsupported archive format");
        byte[] header=Arrays.copyOf(packet,HEADER);
        // Authentication must succeed before any profile parsing or mutation.
        return cipher(Cipher.DECRYPT_MODE,password,header).doFinal(packet,HEADER,packet.length-HEADER);
    }
}
