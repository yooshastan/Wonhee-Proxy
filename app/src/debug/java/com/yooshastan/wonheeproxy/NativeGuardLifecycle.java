package com.yooshastan.wonheeproxy;
final class NativeGuardLifecycle {
    static boolean laterBoot(int installed,int current){return installed>=0&&current>installed;}
    static boolean keepSticky(boolean started,boolean persistent,boolean stopping,boolean explicitStop,boolean revoked){
        return started&&persistent&&!stopping&&!explicitStop&&!revoked;
    }
    static boolean monitorMayRequest(boolean optedIn,boolean armed,boolean sameBoot,boolean saved,boolean lockdownHint,boolean serviceRunning,int attempts){
        return optedIn&&armed&&sameBoot&&saved&&lockdownHint&&!serviceRunning&&attempts>=0&&attempts<3;
    }
    static boolean liveState(String state){return "ACTIVE".equals(state)||"BLOCKED".equals(state)||"RECOVERING".equals(state)||"CAPTURE_LOST".equals(state)||"STARTING".equals(state);}
}
