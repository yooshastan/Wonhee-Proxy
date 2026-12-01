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
    static long delay(int attempt){
        if(attempt<0||attempt>=5)throw new IllegalArgumentException();
        return 1000L<<attempt;
    }
}
