package com.yooshastan.wonheeproxy;
final class NativeGuardLifecycle {
    static boolean laterBoot(int installed,int current){return installed>=0&&current>installed;}
    static boolean keepSticky(boolean started,boolean persistent,boolean stopping,boolean explicitStop,boolean revoked){
        return started&&persistent&&!stopping&&!explicitStop&&!revoked;
    }
    static boolean liveState(String state){return "ACTIVE".equals(state)||"BLOCKED".equals(state)||"RECOVERING".equals(state)||"CAPTURE_LOST".equals(state)||"STARTING".equals(state);}
}
