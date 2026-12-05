package com.yooshastan.wonheeproxy;

/** Initial held-capture settling only; not a proof of Android egress enforcement. */
final class NativeInitialCaptureGate {
    static final long SETTLE_MS=2000L;
    private long handle, since=-1L, last=-1L;
    void reset(){handle=0L;since=-1L;last=-1L;}
    boolean observe(long now,long candidate,boolean authorized){
        if(!authorized||candidate==0L||now<0L){reset();return false;}
        // A scheduling gap is uncertainty, not continuous observation.
        if(candidate!=handle||last<0L||now<last||now-last>500L){
            handle=candidate;since=now;last=now;return false;
        }
        last=now;
        return now-since>=SETTLE_MS;
    }
}
