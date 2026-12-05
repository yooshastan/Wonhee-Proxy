package com.yooshastan.wonheeproxy;

/** No Android/Binder calls. Small monitor protects generation and timestamp.
 * All times are monotonic elapsed milliseconds, not wall clock. */
final class NativeLocalLanProof {
    static final long MAX_AGE_MS=100;
    private long generation,verifiedGeneration=-1,verifiedAt=-1;
    synchronized long generation(){return generation;}
    synchronized void invalidate(){generation++;verifiedGeneration=-1;}
    // An uncertain observation retires the previous proof even before expiry.
    // A result already in flight cannot authorize the replacement generation.
    synchronized void hold(){invalidate();verifiedAt=-1;}
    synchronized boolean sameGeneration(long expected){return generation==expected;}
    synchronized boolean publish(long expected,long began,long now){
        if(expected!=generation||began<0||now<began||now-began>=MAX_AGE_MS||began<verifiedAt)return false;
        verifiedGeneration=expected;verifiedAt=began;return true;
    }
    synchronized boolean valid(long now){return verifiedGeneration==generation&&verifiedAt>=0&&now>=verifiedAt&&now-verifiedAt<MAX_AGE_MS;}
    // Reset the timestamp only when retiring the old generation; stale
    // in-flight results cannot publish into the replacement generation.
    synchronized boolean expireAndInvalidate(long now){
        if(!expired(now))return false;
        invalidate();verifiedAt=-1;return true;
    }
    synchronized boolean expired(long now){return verifiedAt>=0&&(now<verifiedAt||now-verifiedAt>=MAX_AGE_MS);}
}
