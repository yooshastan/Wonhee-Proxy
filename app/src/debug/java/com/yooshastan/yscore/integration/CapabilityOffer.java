package com.yooshastan.yscore.integration;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Protocol 1.0 capability list; version negotiation never grants authority.
 * Only a reviewed backend with active consent may advertise a capability.
 * The disabled broker always emits the empty list. */
public final class CapabilityOffer {
    public static final int SIZE=16, SOCKET_OWNERSHIP=1, WONHEE_ROLE_ACTIVITY=2;
    private static final byte[] MAGIC={'Y','S','C','A','P','S','7','0'};
    private CapabilityOffer(){}
    public static byte[] encodeDisabled(){return encode(0);}
    public static byte[] encode(int mask){
        if((mask&~3)!=0)throw new IllegalArgumentException("capabilities");
        int count=Integer.bitCount(mask);
        ByteBuffer b=ByteBuffer.allocate(SIZE+4*count).order(ByteOrder.BIG_ENDIAN).put(MAGIC)
            .put((byte)1).put((byte)0).putShort((short)count).putInt(0);
        for(int i=0;i<2;i++)if((mask&(1<<i))!=0)b.putShort((short)(i+1)).putShort((short)1);
        return b.array();
    }
    public static int decode(byte[] raw){
        if(raw==null||raw.length<SIZE||raw.length>SIZE+8)throw new IllegalArgumentException("size");
        ByteBuffer b=ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        byte[] m=new byte[8];b.get(m);
        if(!Arrays.equals(m,MAGIC)||b.get()!=1||b.get()!=0)throw new IllegalArgumentException("version");
        int count=b.getShort()&65535;
        if(count>2||raw.length!=SIZE+4*count||b.getInt()!=0)throw new IllegalArgumentException("count");
        int mask=0,prior=0;
        for(int i=0;i<count;i++){
            int cap=b.getShort()&65535,schema=b.getShort()&65535;
            if(cap<=prior||cap>2||schema!=1)throw new IllegalArgumentException("schema");
            mask|=1<<(cap-1);prior=cap;
        }
        return mask;
    }
    public static boolean isDisabledOffer(byte[] bytes){
        try{return decode(bytes)==0;}catch(IllegalArgumentException e){return false;}
    }
}
