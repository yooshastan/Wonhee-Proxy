package com.yooshastan.yscore.integration;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Common request codec, same 44-byte header as native envelope. No authority. */
public final class RequestFrame {
    public static final int HEADER=44, MAX=4096;
    private static final byte[] MAGIC={'Y','S','C','O','R','E','7','0'};
    public final int opcode,capability,schema;
    public final long generation;
    private final byte[] session,payload;
    public RequestFrame(int opcode,int cap,int schema,byte[] session,long generation,byte[] payload){
        if(opcode<1||opcode>7||cap<0||cap>65535||schema<0||schema>65535||session==null||session.length!=16||payload==null||payload.length>MAX-HEADER)throw new IllegalArgumentException("header");
        boolean empty=Arrays.equals(session,new byte[16]);
        if(opcode==1){if(cap!=0||schema!=0||!empty||generation!=0||payload.length!=0)throw new IllegalArgumentException("negotiate");}
        else{
            if(cap==0||schema==0)throw new IllegalArgumentException("capability");
            if(opcode==2){if(!empty||generation!=0||payload.length!=0)throw new IllegalArgumentException("begin");}
            else{
                if(empty)throw new IllegalArgumentException("session");
                if(opcode==3||opcode==4){if(generation==0||(opcode==3&&payload.length!=0)||(opcode==4&&payload.length<16))throw new IllegalArgumentException("submission");}
                else if(generation!=0||payload.length!=0)throw new IllegalArgumentException("control");
            }
        }
        this.opcode=opcode;this.capability=cap;this.schema=schema;this.generation=generation;this.session=session.clone();this.payload=payload.clone();
    }
    public static RequestFrame negotiate(){return new RequestFrame(1,0,0,new byte[16],0,new byte[0]);}
    public byte[] session(){return session.clone();}
    public byte[] payload(){return payload.clone();}
    public byte[] encode(){
        return ByteBuffer.allocate(HEADER+payload.length).order(ByteOrder.BIG_ENDIAN).put(MAGIC).put((byte)1).put((byte)0)
            .put((byte)opcode).put((byte)0).putShort((short)capability).putShort((short)schema).putInt(payload.length)
            .put(session).putLong(generation).put(payload).array();
    }
    public static RequestFrame decode(byte[] b){
        if(b==null||b.length<HEADER||b.length>MAX)throw new IllegalArgumentException("size");
        ByteBuffer x=ByteBuffer.wrap(b).order(ByteOrder.BIG_ENDIAN);
        byte[] m=new byte[8];x.get(m);
        if(!Arrays.equals(m,MAGIC)||x.get()!=1||x.get()!=0)throw new IllegalArgumentException("version");
        int op=x.get()&255;if(x.get()!=0)throw new IllegalArgumentException("flags");
        int cap=x.getShort()&65535,schema=x.getShort()&65535,len=x.getInt();
        if(len!=b.length-HEADER)throw new IllegalArgumentException("length");
        byte[] s=new byte[16];x.get(s);long g=x.getLong();byte[] p=new byte[len];x.get(p);
        return new RequestFrame(op,cap,schema,s,g,p);
    }
}
