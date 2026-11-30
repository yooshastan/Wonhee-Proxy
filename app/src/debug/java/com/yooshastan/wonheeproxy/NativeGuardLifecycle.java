package com.yooshastan.wonheeproxy;
final class NativeGuardLifecycle {
    // Configuration shape only: neither classification nor eligibility proves live protection.
    // Schema 1 remains Enhanced-only. Schema 2 explicitly records Standard configuration.
    enum PersistentMode { STANDARD_CANDIDATE, ENHANCED_STRICT, INVALID }
    static PersistentMode persistentMode(boolean allApps,boolean rootGuard,boolean strictIp,
            boolean recovery,boolean validationBridge,boolean localDiscovery){
        if(!allApps||!recovery||validationBridge||localDiscovery)return PersistentMode.INVALID;
        if(rootGuard&&strictIp)return PersistentMode.ENHANCED_STRICT;
        if(!rootGuard&&!strictIp)return PersistentMode.STANDARD_CANDIDATE;
        return PersistentMode.INVALID;
    }
    static boolean legacyPersistentAllowed(boolean allApps,boolean rootGuard,boolean strictIp,
            boolean recovery,boolean validationBridge,boolean localDiscovery){
        return persistentMode(allApps,rootGuard,strictIp,recovery,validationBridge,localDiscovery)
            ==PersistentMode.ENHANCED_STRICT;
    }
    static int persistentSchema(PersistentMode mode){
        return mode==PersistentMode.ENHANCED_STRICT?1:mode==PersistentMode.STANDARD_CANDIDATE?2:0;
    }
    static boolean schemaMatches(int schema,PersistentMode mode){
        return schema!=0&&schema==persistentSchema(mode);
    }
    static boolean standardLockdownProof(boolean standard,boolean persistent,boolean allApps,
            boolean capture,boolean lockdown,boolean pendingJournal,boolean stopping){
        return standard&&persistent&&allApps&&capture&&lockdown&&!pendingJournal&&!stopping;
    }
    static boolean standardMonitorAllowed(boolean standardProof,boolean protectedSockets,boolean internetReady){
        return standardProof&&protectedSockets&&internetReady;
    }
    // Settings.Secure can represent cleared owner as null or empty.
    // Do not interpret an unknown lockdown value or another owner as off.
    static boolean switchesOff(String owner,String lock){
        return (owner==null||owner.isEmpty())&&(lock==null||"0".equals(lock));
    }
    // Only successful privileged CLI reads, with an explicit current user.
    static boolean rootSwitchesOff(String user,String owner,String lock){
        return "0".equals(user)&&("null".equals(owner)||"".equals(owner))&&("0".equals(lock)||"null".equals(lock));
    }
    static String switchState(String owner,String lock,String ownPackage){
        String who=owner==null||owner.isEmpty()?"off":owner.equals(ownPackage)?"Wonhee":"another VPN";
        String blocked=lock==null||"0".equals(lock)?"off":"1".equals(lock)?"on":"unknown";
        return "Always-on: "+who+" · Block connections without VPN: "+blocked;
    }
    static boolean intentionalRelease(boolean explicitStop,boolean revoked,boolean lockdown){
        return explicitStop&&!revoked&&!lockdown;
    }
    static boolean retryOwnedCleanup(String reason,int attempt){
        // One fresh inventory retry only for command/list availability or interruption,
        // never for ownership, foreign references, mismatch or journal failures.
        return attempt==0&&("EGRESS_COMMAND_FAILED".equals(reason)||"EGRESS_LIST_UNAVAILABLE".equals(reason)
            ||"EGRESS_OUTPUT_UNAVAILABLE".equals(reason)||"InterruptedException".equals(reason));
    }
    static boolean laterBoot(int installed,int current){return installed>=0&&current>installed;}
    static boolean keepSticky(boolean started,boolean persistent,boolean stopping,boolean explicitStop,boolean revoked){
        return started&&persistent&&!stopping&&!explicitStop&&!revoked;
    }
    static boolean monitorMayRequest(boolean optedIn,boolean armed,boolean sameBoot,boolean saved,boolean lockdownHint,boolean serviceRunning,int attempts){
        return optedIn&&armed&&sameBoot&&saved&&lockdownHint&&!serviceRunning&&attempts>=0&&attempts<3;
    }
    static boolean transientBlockedStage(String stage,String why){
        // Never recycle on guard/ownership/configuration/consent failures,
        // capture loss, or a deliberate diagnostic test.
        return ("handshakes".equals(stage)&&"PEER_HANDSHAKE_TIMEOUT".equals(why))
            ||(("physical-underlay-lost".equals(stage)||"peer-health".equals(stage)||"preferred-network-migration".equals(stage))&&"IllegalStateException".equals(why));
    }
    static boolean blockedRestartAllowed(boolean persistent,boolean recovery,boolean capture,boolean lockdown,boolean freshGuard,boolean journal,boolean cleanPeers,boolean stopping,long heldMs,String stage,String why){
        return persistent&&recovery&&capture&&lockdown&&freshGuard&&journal&&cleanPeers&&!stopping
            &&heldMs>=60000&&transientBlockedStage(stage,why);
    }
    static boolean liveState(String state){return "ACTIVE".equals(state)||"BLOCKED".equals(state)||"RECOVERING".equals(state)||"CAPTURE_LOST".equals(state)||"STARTING".equals(state)||"STOPPING".equals(state);}
}
