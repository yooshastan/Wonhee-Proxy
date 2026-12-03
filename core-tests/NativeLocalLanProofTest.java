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
        NativeLocalLanProof q=new NativeLocalLanProof();
        long old=q.generation();
        check(q.publish(old,100,110)&&q.valid(199));
        check(!q.expireAndInvalidate(199));
        check(q.expireAndInvalidate(200)&&!q.valid(200)&&!q.expired(200));
        check(!q.expireAndInvalidate(201)&&!q.publish(old,190,201));
        long renewed=q.generation();
        check(q.publish(renewed,202,210)&&q.valid(211));
        q.invalidate();check(!q.valid(212)&&!q.publish(renewed,211,213));
        System.out.println("LAN proof epoch/expiry passed");
        // Uncertainty must immediately revoke a live proof, reject stale
        // in-flight success, and allow only a fresh same-generation result.
        NativeLocalLanProof held=new NativeLocalLanProof();
        long before=held.generation();
        if(!held.publish(before,1000,1001)||!held.valid(1002))throw new AssertionError("initial proof");
        held.hold();
        if(held.valid(1003)||held.sameGeneration(before)||held.publish(before,1002,1003))throw new AssertionError("uncertainty admitted stale proof");
        long after=held.generation();
        if(!held.publish(after,1010,1011)||!held.valid(1012))throw new AssertionError("fresh proof did not recover");
        held.hold();
        if(held.publish(after,1012,1013)||held.valid(1013))throw new AssertionError("repeated hold admitted stale proof");
    }
}
