package com.yooshastan.wonheeproxy;
public final class NativeGuardLifecycleTest {
    private static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        for(int mask=0;mask<8;mask++)check(NativeGuardLifecycle.intentionalRelease((mask&1)!=0,(mask&2)!=0,(mask&4)!=0)==(mask==1));
        for(String reason:new String[]{"EGRESS_COMMAND_FAILED","EGRESS_LIST_UNAVAILABLE","EGRESS_OUTPUT_UNAVAILABLE","InterruptedException"}){
            check(NativeGuardLifecycle.retryOwnedCleanup(reason,0));check(!NativeGuardLifecycle.retryOwnedCleanup(reason,1));
        }
        for(String reason:new String[]{"EGRESS_JOURNAL_MISMATCH","EGRESS_FOREIGN_REFERENCE","EGRESS_UNOWNED_RULE","EGRESS_DUPLICATE_ANCHOR","EGRESS_JOURNAL_CLEAR_FAILED","EGRESS_RELEASE_NOT_AUTHORIZED","IllegalStateException"})
            check(!NativeGuardLifecycle.retryOwnedCleanup(reason,0));
        check(NativeGuardLifecycle.rootSwitchesOff("0","null","0"));
        check(NativeGuardLifecycle.rootSwitchesOff("0","","null"));
        check(!NativeGuardLifecycle.rootSwitchesOff("10","null","0"));
        check(!NativeGuardLifecycle.rootSwitchesOff("0","wonhee","0"));
        check(!NativeGuardLifecycle.rootSwitchesOff("0","null","1"));
        check(!NativeGuardLifecycle.rootSwitchesOff("0",null,"0"));
        check(!NativeGuardLifecycle.rootSwitchesOff("0","null","Permission denied"));
        check(NativeGuardLifecycle.switchesOff(null,null));
        check(NativeGuardLifecycle.switchesOff("", "0"));
        check(!NativeGuardLifecycle.switchesOff("", "1"));
        check(!NativeGuardLifecycle.switchesOff(null,"unknown"));
        check(!NativeGuardLifecycle.switchesOff("another.vpn","0"));
        check(!NativeGuardLifecycle.switchesOff("wonhee","0"));
        check(NativeGuardLifecycle.switchState("wonhee","1","wonhee").equals("Always-on: Wonhee · Block connections without VPN: on"));
        check(NativeGuardLifecycle.liveState("STOPPING"));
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
        for(int mask=0;mask<64;mask++)for(int attempts=-1;attempts<=4;attempts++){
            check(NativeGuardLifecycle.monitorMayRequest((mask&1)!=0,(mask&2)!=0,(mask&4)!=0,(mask&8)!=0,(mask&16)!=0,(mask&32)!=0,attempts)==(mask==31&&attempts>=0&&attempts<3));
        }
        for(int mask=0;mask<256;mask++){
            check(NativeGuardLifecycle.blockedRestartAllowed((mask&1)!=0,(mask&2)!=0,(mask&4)!=0,(mask&8)!=0,(mask&16)!=0,(mask&32)!=0,(mask&64)!=0,(mask&128)!=0,60000,"peer-health","IllegalStateException")== (mask==127));
        }
        check(!NativeGuardLifecycle.blockedRestartAllowed(true,true,true,true,true,true,true,false,59999,"peer-health","IllegalStateException"));
        check(NativeGuardLifecycle.transientBlockedStage("physical-underlay-lost","IllegalStateException"));
        check(NativeGuardLifecycle.transientBlockedStage("preferred-network-migration","IllegalStateException"));
        check(NativeGuardLifecycle.transientBlockedStage("handshakes","PEER_HANDSHAKE_TIMEOUT"));
        for(String stage:new String[]{"retained-filter-preflight","lockdown-owned-guard-reconcile","root-egress-verification","root-egress-proof-timeout","controlled-guard-test","controlled-recovery-test","vpn-capture-lost","private-dns-changed","android-lockdown-changed","bootstrap","app-config"})
            check(!NativeGuardLifecycle.transientBlockedStage(stage,"IllegalStateException"));
        check(!NativeGuardLifecycle.transientBlockedStage("handshakes","LOCKDOWN_CHANGED"));
        // Exhaustively preserve the legacy persistent gate while identifying the rootless candidate shape.
        for(int mask=0;mask<64;mask++){
            boolean all=(mask&1)!=0,root=(mask&2)!=0,strict=(mask&4)!=0,
                recovery=(mask&8)!=0,bridge=(mask&16)!=0,discovery=(mask&32)!=0;
            NativeGuardLifecycle.PersistentMode mode=NativeGuardLifecycle.persistentMode(all,root,strict,recovery,bridge,discovery);
            check((mode==NativeGuardLifecycle.PersistentMode.ENHANCED_STRICT)==(mask==15));
            check((mode==NativeGuardLifecycle.PersistentMode.STANDARD_CANDIDATE)==(mask==9));
            check((mode==NativeGuardLifecycle.PersistentMode.INVALID)==(mask!=9&&mask!=15));
            check(NativeGuardLifecycle.legacyPersistentAllowed(all,root,strict,recovery,bridge,discovery)
                ==(all&&root&&strict&&recovery&&!bridge&&!discovery));
        }
        for(NativeGuardLifecycle.PersistentMode mode:NativeGuardLifecycle.PersistentMode.values()){
            for(int schema=-1;schema<=3;schema++){
                check(NativeGuardLifecycle.schemaMatches(schema,mode)==
                    (schema==1&&mode==NativeGuardLifecycle.PersistentMode.ENHANCED_STRICT||
                     schema==2&&mode==NativeGuardLifecycle.PersistentMode.STANDARD_CANDIDATE));
            }
        }
        for(int mask=0;mask<128;mask++){
            check(NativeGuardLifecycle.standardLockdownProof((mask&1)!=0,(mask&2)!=0,(mask&4)!=0,
                (mask&8)!=0,(mask&16)!=0,(mask&32)!=0,(mask&64)!=0)==(mask==31));
        }
        for(int mask=0;mask<8;mask++)
            check(NativeGuardLifecycle.standardMonitorAllowed((mask&1)!=0,(mask&2)!=0,(mask&4)!=0)==(mask==7));
        System.out.println("Guard reboot, live-state, restart-policy and monitor gates PASS");
    }
}
