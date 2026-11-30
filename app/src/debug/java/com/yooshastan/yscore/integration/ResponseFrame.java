package com.yooshastan.yscore.integration;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Candidate response header, no live endpoint. No evidence/capability grant in error frames. */
public final class ResponseFrame {
    public static final int SIZE=48, OK=0, DENIED=1, INVALID=2, UNAVAILABLE=3, INCOMPATIBLE=4;
    private static final byte[] MAGIC={'Y','S','R','E','S','P','7','0'};
    public final int opcode,status;
    public final long generation;
    private final byte[] session;
    private final byte[] epoch;
    public ResponseFrame(int opcode,int status,byte[] epoch,byte[] session,long generation) {
        if(opcode<1||opcode>7||status<0||status>4||epoch==null||epoch.length!=16||session==null||session.length!=16)
            throw new IllegalArgumentException("header");
        boolean zeroEpoch=Arrays.equals(epoch,new byte[16]),zeroSession=Arrays.equals(session,new byte[16]);
        // OK is reserved until capability/response body schemas are reviewed.
        if(status==OK || !zeroEpoch || !zeroSession || generation!=0) throw new IllegalArgumentException("unapproved response");
        this.opcode=opcode;this.status=status;this.epoch=epoch.clone();this.session=session.clone();this.generation=generation;
    }
    public static ResponseFrame unavailable(int opcode){return new ResponseFrame(opcode,UNAVAILABLE,new byte[16],new byte[16],0);}
    public byte[] encode(){
        return ByteBuffer.allocate(SIZE).order(ByteOrder.BIG_ENDIAN).put(MAGIC).put((byte)1).put((byte)0)
            .put((byte)opcode).put((byte)status).put(epoch).put(session).putInt(0).array();
    }
    public static ResponseFrame decode(byte[] b){
        if(b==null||b.length!=SIZE)throw new IllegalArgumentException("size");
        ByteBuffer x=ByteBuffer.wrap(b).order(ByteOrder.BIG_ENDIAN);
        byte[] magic=new byte[8];x.get(magic);
        if(!Arrays.equals(magic,MAGIC)||x.get()!=1||x.get()!=0)throw new IllegalArgumentException("version");
        int op=x.get()&255,st=x.get()&255;byte[] e=new byte[16],s=new byte[16];x.get(e);x.get(s);
        if(x.getInt()!=0)throw new IllegalArgumentException("reserved");
        return new ResponseFrame(op,st,e,s,0);
    }
}
