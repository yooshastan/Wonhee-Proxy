package com.yooshastan.wonheeproxy;
public final class NativeGuardProofTest {
    private static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        NativeGuardProof p=new NativeGuardProof();
        check(!p.hasEvidence()&&!p.fresh(0));
        p.publish(100);check(p.fresh(100));check(p.fresh(30099));check(!p.fresh(30100));
        check(!p.fresh(99));p.publish(30100);check(p.fresh(30100));
        p.clear();check(!p.hasEvidence()&&!p.fresh(30100));
        check(!NativeGuardProof.waitExpired(-1,100000));
        check(!NativeGuardProof.waitExpired(10,20009));check(NativeGuardProof.waitExpired(10,20010));
        check(NativeGuardProof.waitExpired(10,9));
        System.out.println("Guard proof age and bounded awake wait PASS");
    }
}
