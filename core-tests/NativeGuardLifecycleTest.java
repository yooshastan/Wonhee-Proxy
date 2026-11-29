package com.yooshastan.wonheeproxy;
public final class NativeGuardLifecycleTest {
    private static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        check(NativeGuardLifecycle.laterBoot(4,5));
        check(!NativeGuardLifecycle.laterBoot(4,4));
        check(!NativeGuardLifecycle.laterBoot(5,4));
        check(!NativeGuardLifecycle.laterBoot(-1,5));
        check(!NativeGuardLifecycle.laterBoot(5,-1));
        for(String s:new String[]{"ACTIVE","BLOCKED","RECOVERING","CAPTURE_LOST","STARTING"})check(NativeGuardLifecycle.liveState(s));
        for(String s:new String[]{"IDLE","STOPPED","INACTIVE","FAILED","STALE"})check(!NativeGuardLifecycle.liveState(s));
        for(int mask=0;mask<32;mask++){
            boolean started=(mask&1)!=0,persistent=(mask&2)!=0,stopping=(mask&4)!=0,explicitStop=(mask&8)!=0,revoked=(mask&16)!=0;
            check(NativeGuardLifecycle.keepSticky(started,persistent,stopping,explicitStop,revoked)==(mask==3));
        }
        System.out.println("Guard reboot, live-state and restart-policy classification PASS");
    }
}
