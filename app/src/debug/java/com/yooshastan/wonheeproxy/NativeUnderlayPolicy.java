package com.yooshastan.wonheeproxy;

import java.util.Map;

/** Pure candidate policy; Android validation and authenticated peer evidence are distinct. */
final class NativeUnderlayPolicy {
    static final int WIFI_FIRST=0,SYSTEM=1,CELL_FIRST=2,STICKY=3;
    static final int WIFI=1,CELL=2;
    static final long SETTLE_MS=2000, VALIDATION_GRACE_MS=12000, FAILED_TRIAL_COOLDOWN_MS=120000;
    static final String[] LABELS={"Prefer Wi-Fi","Android best available","Prefer cellular","Maintain current connection"};
    static boolean valid(int mode){return mode>=0&&mode<LABELS.length;}
    // Initial startup never relaxes Android validation. During a verified
    // root guard, physical eligibility permits a handshake trial, not forwarding.
    static boolean sessionCandidate(boolean physicalEligible,boolean validated,boolean guarded){
        return physicalEligible&&(validated||guarded);
    }
    static boolean retainUnvalidated(int mode,boolean guarded,boolean physicalEligible,boolean validated,boolean peerReady){
        return guarded&&physicalEligible&&!validated&&peerReady&&(mode==SYSTEM||mode==STICKY);
    }
    // Diagnostic only: no synthetic validation and no permission grants.
    static String healthLabel(boolean eligible,boolean validated,boolean peerProof,boolean guardVerified){
        if(!eligible)return "physical link unavailable";
        if(!peerProof)return validated?"Android validated; tunnel proof missing":"Android unvalidated; tunnel proof missing";
        return (validated?"Android validated":"Android unvalidated; authenticated exit available")
            +(guardVerified?"; root guard verified":"; root guard not verified");
    }
    static boolean trialAllowed(long now,long cooldownUntil){return now>=cooldownUntil;}
    // A scheduled migration must try its selected target, not re-read the
    // Android score after closing the current peer sessions. On failure prefer
    // the previous eligible link, then the ordinary bounded candidate search.
    static long recoveryTarget(int attempt,long requested,long previous,Map<Long,Integer> candidates){
        if(attempt==0&&requested!=0&&candidates.containsKey(requested))return requested;
        if(previous!=0&&candidates.containsKey(previous))return previous;
        return 0;
    }
    static long handshakeBudget(boolean speculative){return speculative?15000L:60000L;}
    static long pick(int mode,long current,long best,Map<Long,Integer> usable){
        if(!valid(mode))throw new IllegalArgumentException();
        if(mode==STICKY&&usable.containsKey(current))return current;
        if(mode==SYSTEM&&usable.containsKey(best))return best;
        if(mode==SYSTEM&&usable.containsKey(current))return current;
        int preferred=mode==CELL_FIRST?CELL:WIFI;
        if(usable.getOrDefault(current,0)==preferred)return current;
        if(usable.getOrDefault(best,0)==preferred)return best;
        long found=0;
        for(Map.Entry<Long,Integer> e:usable.entrySet())if(e.getValue()==preferred&&(found==0||Long.compareUnsigned(e.getKey(),found)<0))found=e.getKey();
        if(found!=0)return found;
        if(usable.containsKey(current))return current;
        if(usable.containsKey(best))return best;
        for(long id:usable.keySet())if(found==0||Long.compareUnsigned(id,found)<0)found=id;
        return found;
    }
    // Give the returning Wi-Fi network a bounded chance to validate through
    // the currently verified cellular exit. Never delay recovery on actual loss.
    static long migrationSettle(boolean bridgeReady,boolean currentValidated,boolean targetWifi,boolean targetValidated){
        return bridgeReady&&currentValidated&&targetWifi&&!targetValidated?VALIDATION_GRACE_MS:SETTLE_MS;
    }
    static boolean validationRelayAllowed(boolean guardVerified,boolean stopping,boolean held,boolean relayPresent){
        return guardVerified&&!stopping&&!held&&relayPresent;
    }
    static final class Debounce {
        private long pending,since;
        void reset(){pending=0;since=0;}
        boolean due(long current,long candidate,long now){return due(current,candidate,now,SETTLE_MS);}
        boolean due(long current,long candidate,long now,long settle){
            if(candidate==0||candidate==current){reset();return false;}
            if(pending!=candidate||now<since){pending=candidate;since=now;return false;}
            return now-since>=settle;
        }
    }
}
