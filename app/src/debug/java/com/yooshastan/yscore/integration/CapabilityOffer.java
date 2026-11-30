package com.yooshastan.yscore.integration;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Positive version negotiation is not a capability grant.
 * Current broker may describe protocol 1.0, but only advertise zero capabilities.
 * Fixed 16 bytes, independent of role adapter. No identifiers or device data. */
public final class CapabilityOffer {
    public static final int SIZE=16;
    private static final byte[] MAGIC={'Y','S','C','A','P','S','7','0'};
    private CapabilityOffer(){}
    public static byte[] encodeDisabled(){
        return ByteBuffer.allocate(SIZE).order(ByteOrder.BIG_ENDIAN).put(MAGIC)
            .put((byte)1).put((byte)0).putShort((short)0).putInt(0).array();
    }
    public static boolean isDisabledOffer(byte[] bytes){
        return bytes!=null&&Arrays.equals(bytes,encodeDisabled());
    }
}
