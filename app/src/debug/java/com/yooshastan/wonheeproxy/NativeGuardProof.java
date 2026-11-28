package com.yooshastan.wonheeproxy;

/** Bounded audit evidence; time inputs are monotonic milliseconds. */
final class NativeGuardProof {
    static final long MAX_AGE_MS=30000, MAX_AWAKE_WAIT_MS=20000;
    private volatile long began=-1;
    void publish(long start){began=start;}
    void clear(){began=-1;}
    boolean hasEvidence(){return began>=0;}
    boolean fresh(long now){long at=began;return at>=0&&now>=at&&now-at<MAX_AGE_MS;}
    static boolean waitExpired(long start,long now){return start>=0&&(now<start||now-start>=MAX_AWAKE_WAIT_MS);}
}
