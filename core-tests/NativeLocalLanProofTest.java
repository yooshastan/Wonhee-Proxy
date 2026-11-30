package com.yooshastan.wonheeproxy;
public final class NativeLocalLanProofTest {
    private static void check(boolean ok){if(!ok)throw new AssertionError();}
    public static void main(String[] args){
        NativeLocalLanProof p=new NativeLocalLanProof();
        check(!p.valid(10)&&!p.expired(10));
        long g=p.generation();
        check(p.publish(g,10,19)&&p.valid(109)&&!p.valid(110)&&p.expired(110));
        p.invalidate();
        check(!p.valid(20)&&!p.sameGeneration(g)&&!p.publish(g,20,21));
        long h=p.generation();
        check(!p.publish(h,21,121));
        check(p.publish(h,22,30)&&p.valid(31)&&!p.expired(31));
        check(!p.publish(h,20,31));
        check(!p.valid(21)&&p.expired(21));
        p.invalidate();check(!p.valid(32));
        System.out.println("LAN proof epoch/expiry passed");
    }
}
