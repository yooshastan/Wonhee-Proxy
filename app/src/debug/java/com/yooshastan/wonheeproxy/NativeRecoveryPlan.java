package com.yooshastan.wonheeproxy;
final class NativeRecoveryPlan {
    private NativeRecoveryPlan(){}
    // Independent per-role budget, no wait/sleep on the forwarding loop.
    static final class RoleRetry {
        boolean pending;
        int attempts;
        long next;
        void reset(){pending=false;attempts=0;next=0;}
        void begin(long now){pending=true;attempts=0;next=now;}
        boolean due(long now){return pending&&now>=next;}
        boolean canAttempt(){return attempts<5;}
        void attempt(long now){next=now+delay(attempts++);}
        void waitHandshake(long now){next=now+60000L;}
    }
    // Separate from the actual handshake-attempt budget. Each absent-link
    // interval is bounded; no permission or validation gate is relaxed.
    static final class CandidateWait {
        static final long MAX_MS=120000L,POLL_MS=500L;
        private final long start;
        private long lastPoll;
        CandidateWait(long now){start=now;lastPoll=now;}
        boolean mayWait(long now){return now>=start&&now>=lastPoll&&now-start<MAX_MS;}
        boolean mayPoll(long now){
            if(!mayWait(now)||now-lastPoll<POLL_MS)return false;
            lastPoll=now;return true;
        }
    }
    static long delay(int attempt){
        if(attempt<0||attempt>=5)throw new IllegalArgumentException();
        return 1000L<<attempt;
    }
}
