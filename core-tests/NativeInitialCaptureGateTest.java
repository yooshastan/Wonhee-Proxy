package com.yooshastan.wonheeproxy;

public final class NativeInitialCaptureGateTest {
    private static void check(boolean expected,boolean actual,String message){
        if(expected!=actual)throw new AssertionError(message);
    }
    private static void settle(NativeInitialCaptureGate g,long start,long handle){
        for(int i=0;i<=20;i++)check(i==20,g.observe(start+i*100L,handle,true),"settle "+i);
    }
    public static void main(String[] args){
        NativeInitialCaptureGate g=new NativeInitialCaptureGate();
        // Pixel: initial agent while lockdown off, flags change just before
        // old agent disappears, replacement agent then connects.
        check(false,g.observe(0,278,false),"pre-lockdown");
        check(false,g.observe(400,278,true),"old agent not pinned");
        check(false,g.observe(450,0,true),"agent absent");
        settle(g,600,279);
        // Samsung: longer pre-lockdown delay, replacement after flags change.
        g.reset();
        check(false,g.observe(0,137,false),"pre-lockdown");
        check(false,g.observe(1500,137,true),"old agent not pinned");
        check(false,g.observe(1600,0,true),"agent absent");
        settle(g,1800,138);
        g.reset();
        for(int i=0;i<20;i++)check(false,g.observe(i*100L,1,true),"not settled");
        settle(g,2000,2);
        g.reset();
        check(false,g.observe(0,1,true),"start");
        check(false,g.observe(2000,1,true),"scheduling gap");
        check(false,g.observe(2100,1,false),"permission loss");
        settle(g,2200,1);
        g.reset();
        check(false,g.observe(1000,1,true),"start");
        check(false,g.observe(900,1,true),"clock regression");
        System.out.println("Initial lockdown capture gate fixtures PASS");
    }
}
