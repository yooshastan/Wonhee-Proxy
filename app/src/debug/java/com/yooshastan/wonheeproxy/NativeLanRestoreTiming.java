package com.yooshastan.wonheeproxy;

/** Timing only; never establishes identity, scope or authorization. */
final class NativeLanRestoreTiming {
    static final long MAX_AGE_MS=2000L, MIN_RECHECK_MS=1000L, NORMAL_RECHECK_MS=15000L;
    static boolean fresh(long began,long now){
        return began>=0&&now>=began&&now-began<MAX_AGE_MS;
    }
    static boolean due(long now,long scheduled,long last){
        return now>=scheduled&&now>=last&&now-last>=MIN_RECHECK_MS;
    }
}
