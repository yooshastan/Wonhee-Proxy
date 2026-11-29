package com.yooshastan.wonheeproxy;
public final class NativeRoutingSafetyTest {
    static void check(boolean v){if(!v)throw new AssertionError();}
    public static void main(String[] args){
        check(NativeRoutingSafety.retryBootstrap("tls-handshake/TIMEOUT",0,10000,false));
        check(NativeRoutingSafety.retryBootstrap("connect/TIMEOUT",0,10000,false));
        check(NativeRoutingSafety.retryBootstrap("connect/CONNECT",0,10000,false));
        check(NativeRoutingSafety.retryBootstrap("doh-read/TIMEOUT",0,10000,false));
        check(!NativeRoutingSafety.retryBootstrap("tls-handshake/TLS_HANDSHAKE",0,10000,false));
        check(!NativeRoutingSafety.retryBootstrap("tls-handshake/TLS_PEER_UNVERIFIED",0,10000,false));
        check(!NativeRoutingSafety.retryBootstrap("dns-validate/IO",0,10000,false));
        check(!NativeRoutingSafety.retryBootstrap("PROTECT_REFUSED",0,10000,false));
        check(!NativeRoutingSafety.retryBootstrap("tls-handshake/TIMEOUT",1,10000,false));
        check(!NativeRoutingSafety.retryBootstrap("tls-handshake/TIMEOUT",0,999,false));
        check(!NativeRoutingSafety.retryBootstrap("tls-handshake/TIMEOUT",0,10000,true));
        check(NativeRoutingSafety.isolationAllowed(1,3,0));
        check(NativeRoutingSafety.isolationAllowed(2,3,0));
        check(!NativeRoutingSafety.isolationAllowed(0,3,0));
        check(NativeRoutingSafety.isolationAllowed(0,3,0,true));
        check(!NativeRoutingSafety.isolationAllowed(0,3,0,false));
        check(!NativeRoutingSafety.isolationAllowed(2,2,0));
        check(NativeRoutingSafety.held(1,1,1,30000));
        check(!NativeRoutingSafety.held(0,1,1,30000));
        check(!NativeRoutingSafety.held(1,1,30000,30000));
        long[] partial={0,20,-1};
        check(NativeRoutingSafety.internetReady(3,partial));
        check(NativeRoutingSafety.homeUnavailable(3,partial));
        check(NativeRoutingSafety.peerTrafficAllowed(0,3,partial));
        check(NativeRoutingSafety.peerTrafficAllowed(1,3,partial));
        check(!NativeRoutingSafety.peerTrafficAllowed(2,3,partial));
        check(!NativeRoutingSafety.peerTrafficAllowed(-1,3,partial));
        check(!NativeRoutingSafety.peerTrafficAllowed(3,3,partial));
        check(!NativeRoutingSafety.homeUnavailable(2,partial));
        check(!NativeRoutingSafety.peerTrafficAllowed(2,2,partial));
        check(!NativeRoutingSafety.internetReady(3,new long[]{-1,0,0}));
        check(!NativeRoutingSafety.peerTrafficAllowed(2,3,new long[]{0,-1,0}));
        check(NativeRoutingSafety.internetReady(1,new long[]{0,0,0}));
        check(NativeRoutingSafety.internetReady(1,new long[]{0}));
        check(!NativeRoutingSafety.internetReady(1,new long[]{-1,0,0}));
        check(!NativeRoutingSafety.verifiedRole(1,1,new long[]{0,0,0}));
        check(!NativeRoutingSafety.peerTrafficAllowed(2,1,new long[]{0,0,0}));
        check(NativeRoutingSafety.peerCount(true,false,false)==1);
        check(NativeRoutingSafety.peerCount(false,false,true)==2);
        check(NativeRoutingSafety.peerCount(false,true,true)==3);
        for(int i=1;i<=3;i++)try{
            NativeRoutingSafety.peerCount(true,(i&1)!=0,(i&2)!=0);throw new AssertionError("invalid single scope");
        }catch(IllegalArgumentException expected){}
        for(int mask=0;mask<8;mask++){
            boolean a=(mask&1)!=0,b=(mask&2)!=0,h=(mask&4)!=0;
            check(NativeRoutingSafety.setupProblem(true,false,false,a,b,h,false,0,0).equals(a?"":"exit-a/PROFILE_MISSING"));
            check(NativeRoutingSafety.setupProblem(false,false,false,a,b,h,false,0,0).equals(!a?"exit-a/PROFILE_MISSING":!b?"exit-b/PROFILE_MISSING":""));
            check(NativeRoutingSafety.setupProblem(false,true,true,a,b,h,true,0,0).equals(!a?"exit-a/PROFILE_MISSING":!b?"exit-b/PROFILE_MISSING":!h?"home/PROFILE_MISSING":""));
        }
        check(NativeRoutingSafety.setupProblem(true,true,false,true,true,true,true,0,0).equals("CHOOSE_ONE_TOPOLOGY"));
        check(NativeRoutingSafety.setupProblem(true,false,true,true,true,true,true,0,0).equals("SINGLE_REQUIRES_STANDARD"));
        check(NativeRoutingSafety.setupProblem(false,true,false,true,true,true,false,0,0).equals("HOME_CONFIRMATION_REQUIRED"));
        check(NativeRoutingSafety.setupProblem(true,false,false,true,true,true,true,1,0).equals("SINGLE_REQUIRES_STANDARD_EXIT_A"));
        check(!NativeRoutingSafety.internetReady(3,null));
        check(!NativeRoutingSafety.internetReady(3,new long[]{0,0}));
        partial[2]=0;
        check(!NativeRoutingSafety.homeUnavailable(3,partial));
        check(NativeRoutingSafety.peerTrafficAllowed(2,3,partial));
        partial[2]=-1;
        check(!NativeRoutingSafety.peerTrafficAllowed(2,3,partial));
        check(NativeRoutingSafety.verifiedRole(0,3,new long[]{0,-1,0}));
        check(NativeRoutingSafety.verifiedRole(2,3,new long[]{0,-1,0}));
        check(!NativeRoutingSafety.verifiedRole(1,3,new long[]{0,-1,0}));
        check(!NativeRoutingSafety.anyInternetReady(3,new long[]{-1,-1,0}));
        check(NativeRoutingSafety.anyInternetReady(3,new long[]{-1,0,-1}));
        System.out.println("Bounded bootstrap retry, isolation and independent verified role safety PASS");
    }
}
