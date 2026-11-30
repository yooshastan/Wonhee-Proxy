package com.yooshastan.yscore.integration;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;

/** Wonhee capability 2/schema 1 evidence body, offline candidate.
 * Decoder validates format/freshness only, never authenticity or actual egress.
 * Caller must first verify service identity, consent and current routing lifecycle.
 * All timestamps use elapsed realtime / CLOCK_BOOTTIME milliseconds. */
public final class RoleEvidence {
    public static final int SIZE=176, INVENTORY=1, PRE_XMIT=2;
    private static final byte[] MAGIC={'Y','S','E','V','I','D','7','0'};
    public final int requested,owned,covered,source;
    public final long generation,startMs,endMs,expiresMs;
    private final byte[] epoch,session;
    private final long[] events,bytes;
    public RoleEvidence(int requested,int owned,int covered,int source,byte[] epoch,byte[] session,long generation,
            long startMs,long endMs,long expiresMs,long[] events,long[] bytes){
        if(requested<1||requested>63||owned<1||(owned&~requested)!=0||(covered&~owned)!=0||
           (source!=INVENTORY&&source!=PRE_XMIT)||(source==INVENTORY&&covered!=0)||(source==PRE_XMIT&&covered==0)||
           epoch==null||epoch.length!=16||Arrays.equals(epoch,new byte[16])||
           session==null||session.length!=16||Arrays.equals(session,new byte[16])||generation==0||
           startMs<0||endMs<startMs||endMs-startMs>7000||expiresMs<=endMs||expiresMs-endMs>30000||
           (source==PRE_XMIT&&endMs-startMs<5000)||
           events==null||events.length!=6||bytes==null||bytes.length!=6)throw new IllegalArgumentException("evidence");
        this.epoch=epoch.clone();this.session=session.clone();this.events=events.clone();this.bytes=bytes.clone();
        for(int i=0;i<6;i++){
            long e=this.events[i],b=this.bytes[i];
            if(e<0||e>100000000L||b<0||b>100000000000000L||
               (e==0&&b!=0)||(e>0&&b<e)||((covered&(1<<i))==0&&(e!=0||b!=0)))
                throw new IllegalArgumentException("counts");
        }
        this.requested=requested;this.owned=owned;this.covered=covered;this.source=source;this.generation=generation;
        this.startMs=startMs;this.endMs=endMs;this.expiresMs=expiresMs;
    }
    public long events(int slot){return events[slot];}
    public long skbBytes(int slot){return bytes[slot];}
    public byte[] encode(){
        ByteBuffer b=ByteBuffer.allocate(SIZE).order(ByteOrder.BIG_ENDIAN).put(MAGIC).put((byte)1).put((byte)0)
            .put((byte)requested).put((byte)owned).put((byte)covered).put((byte)source).putShort((short)0)
            .put(epoch).put(session).putLong(generation).putLong(startMs).putLong(endMs).putLong(expiresMs);
        for(int i=0;i<6;i++)b.putLong(events[i]).putLong(bytes[i]);
        return b.array();
    }
    public static RoleEvidence decode(byte[] raw){
        if(raw==null||raw.length!=SIZE)throw new IllegalArgumentException("size");
        ByteBuffer b=ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);byte[] magic=new byte[8];b.get(magic);
        if(!Arrays.equals(magic,MAGIC)||b.get()!=1||b.get()!=0)throw new IllegalArgumentException("version");
        int r=b.get()&255,o=b.get()&255,c=b.get()&255,s=b.get()&255;
        if(b.getShort()!=0)throw new IllegalArgumentException("reserved");
        byte[] ep=new byte[16],sid=new byte[16];b.get(ep);b.get(sid);
        long g=b.getLong(),start=b.getLong(),end=b.getLong(),expiry=b.getLong();
        long[] e=new long[6],v=new long[6];for(int i=0;i<6;i++){e[i]=b.getLong();v[i]=b.getLong();}
        return new RoleEvidence(r,o,c,s,ep,sid,g,start,end,expiry,e,v);
    }
    /** Reject wrong lifecycle, missing clock equivalence, future and expired evidence. */
    public boolean isCurrent(byte[] expectedEpoch,byte[] expectedSession,long expectedGeneration,int expectedMask,
                             long elapsedMs,boolean sameClockDomain){
        return sameClockDomain&&expectedEpoch!=null&&expectedSession!=null&&
            MessageDigest.isEqual(epoch,expectedEpoch)&&MessageDigest.isEqual(session,expectedSession)&&
            generation==expectedGeneration&&requested==expectedMask&&elapsedMs>=endMs&&elapsedMs<expiresMs;
    }
    public String externalEgress(){return "not_tested";}
}
