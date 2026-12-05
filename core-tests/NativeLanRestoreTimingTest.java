package com.yooshastan.wonheeproxy;

public final class NativeLanRestoreTimingTest {
    private static void check(boolean value){if(!value)throw new AssertionError();}
    public static void main(String[] args){
        check(!NativeLanRestoreTiming.fresh(1050,1000)); // old packet-loop time
        check(NativeLanRestoreTiming.fresh(1050,1100)); // actual observation
        check(NativeLanRestoreTiming.fresh(1050,3049));
        check(!NativeLanRestoreTiming.fresh(1050,3050)); // delayed final check
        check(!NativeLanRestoreTiming.fresh(-1,0));
        check(!NativeLanRestoreTiming.due(1999,0,1000));
        check(NativeLanRestoreTiming.due(2000,0,1000)); // retry interrupted proof
        check(!NativeLanRestoreTiming.due(15999,16000,1000));
        check(NativeLanRestoreTiming.due(16000,16000,1000)); // ordinary cooldown
        check(!NativeLanRestoreTiming.due(999,0,1000));
        System.out.println("Remembered LAN freshness and retry timing PASS");
    }
}
