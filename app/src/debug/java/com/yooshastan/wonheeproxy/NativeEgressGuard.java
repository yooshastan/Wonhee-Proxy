package com.yooshastan.wonheeproxy;

import android.content.Context;
import android.content.SharedPreferences;
import com.wireguard.android.util.RootShell;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;

/** Opt-in experiment for VpnService sessions. Journal persists across process death.
 * Guard remains on failure/recovery until explicit Stop; not a boot-persistent kill switch. */
final class NativeEgressGuard {
    private static final String PREFS="native_egress_guard_v1", KEY="owned_plan", BOOT="owned_boot_count", RECEIPT="last_cleanup", RECEIPT_AT="last_cleanup_at";
    private static final Object LOCK=new Object();
    private final Context context;
    private final NativeEgressGuardRuntime runtime;
    private final ScheduledExecutorService auditor=Executors.newSingleThreadScheduledExecutor();
    private NativeEgressGuardPlan plan;
    private volatile String status="Not installed";
    private volatile boolean failed,closing;
    private final NativeGuardProof proof=new NativeGuardProof();
    private int anchorRepairs;
    private static final int MAX_ANCHOR_REPAIRS=2;
    NativeEgressGuard(Context context){
        this.context=context.getApplicationContext();
        RootShell shell=new RootShell(this.context);
        runtime=new NativeEgressGuardRuntime(shell::run);
    }
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);}
    static boolean pending(Context c){return prefs(c).contains(KEY);}
    private static int bootCount(Context c){
        try{return android.provider.Settings.Global.getInt(c.getContentResolver(),android.provider.Settings.Global.BOOT_COUNT,-1);}
        catch(RuntimeException e){return -1;}
    }
    static boolean rebootCheckAvailable(Context c){
        return pending(c)&&NativeGuardLifecycle.laterBoot(prefs(c).getInt(BOOT,-1),bootCount(c));
    }
    private static String bootEvidence(Context c){
        int old=prefs(c).getInt(BOOT,-1),now=bootCount(c);
        return old<0||now<0?"Boot continuity unknown (legacy or unavailable)":old==now?"Same boot as installation":"Boot changed since installation";
    }
    private static String lastCleanup(Context c){
        String receipt=prefs(c).getString(RECEIPT,"No cleanup receipt recorded");
        long at=prefs(c).getLong(RECEIPT_AT,0);
        return receipt+(at>0?" · "+new java.util.Date(at):"");
    }
    private static boolean clearJournal(Context c,String receipt){
        return prefs(c).edit().remove(KEY).remove(BOOT).putString(RECEIPT,receipt)
            .putLong(RECEIPT_AT,System.currentTimeMillis()).commit();
    }
    static String staleStatus(Context c){return pending(c)?"Owned guard journal present · protection unconfirmed · inspect or recover before Start · "+bootEvidence(c):"No owned guard journal · "+lastCleanup(c);}
    String status(){return !failed&&!closing&&proof.hasEvidence()&&!proofFresh()?"Verification stale · forwarding held pending fresh audit":status;}
    boolean failed(){return failed;}
    boolean proofFresh(){return !failed&&!closing&&proof.fresh(android.os.SystemClock.elapsedRealtime());}
    // Read-only capability check before Android captures apps. A nonzero
    // IPv6 NAT listing means unavailable/unverified, not a filter exemption.
    static boolean validationDualAvailable(Context context)throws Exception{
        RootShell shell=new RootShell(context.getApplicationContext());
        List<String> out=new ArrayList<>();
        if(shell.run(out,"iptables -w 3 -t nat -S")!=0||out.stream().noneMatch(x->x.startsWith("-P OUTPUT ")))
            throw new NativePeerProfiles.Rejected("VALIDATION_IPV4_NAT_UNAVAILABLE");
        out.clear();
        return shell.run(out,"ip6tables -w 3 -t nat -S")==0&&out.stream().anyMatch(x->x.startsWith("-P OUTPUT "));
    }
    static void requireCleanFilterBeforeBootstrap(Context c)throws Exception{
        synchronized(LOCK){
            if(pending(c))throw new IllegalStateException("EGRESS_JOURNAL_PENDING");
            NativeEgressGuardRuntime runtime=new NativeEgressGuardRuntime(new RootShell(c.getApplicationContext())::run);
            List<String> remaining=runtime.retainedFilterObjects();
            if(!remaining.isEmpty()){
                android.util.Log.w("WonheeAppRouting","GUARD AUDIT — retained filter objects without active journal: "+remaining);
                throw new NativePeerProfiles.Rejected("EGRESS_RETAINED_FILTER_OBJECTS");
            }
            android.util.Log.i("WonheeAppRouting","GUARD AUDIT — no retained Wonhee filter objects before bootstrap");
        }
    }
    // Read-only maintenance audit, broader than the bootstrap filter inventory.
    // Refuse any Wonhee-labelled object, even one not in the current journal.
    static void verifyUpdateFirewallClean(Context c)throws Exception{
        synchronized(LOCK){
            if(NativeAppRoutingService.running()||pending(c))throw new IllegalStateException("UPDATE_GUARD_PENDING");
            RootShell shell=new RootShell(c.getApplicationContext());
            for(String cmd:new String[]{"iptables-save","ip6tables-save"}){
                List<String> out=new ArrayList<>();
                if(shell.run(out,cmd)!=0||out.stream().noneMatch(x->x.equals("*filter"))||out.stream().noneMatch(x->x.equals("COMMIT")))
                    throw new IllegalStateException("UPDATE_FIREWALL_AUDIT_UNAVAILABLE");
                for(String line:out)if(line.matches(".*(WNE[46]_|WNE_|WNV[46]_|WNV_|WN_|WN-MULTI).*"))
                    throw new IllegalStateException("UPDATE_RETAINED_FIREWALL_OBJECTS");
            }
        }
    }
    void install(String tun,String[] configs,boolean discovery,int validationPort,boolean validationDual,boolean strictIp)throws Exception{
        synchronized(LOCK){
            if(pending(context))throw new IllegalStateException("EGRESS_JOURNAL_PENDING");
            if(strictIp&&(discovery||validationPort!=0))throw new IllegalStateException("EGRESS_STRICT_CONFIG_REFUSED");
            byte[] bytes=new byte[6];new SecureRandom().nextBytes(bytes);
            StringBuilder token=new StringBuilder();for(byte b:bytes)token.append(String.format(Locale.ROOT,"%02x",b&255));
            plan=new NativeEgressGuardPlan(token.toString(),tun,android.os.Process.myUid(),strictIp?NativeEgressGuardPlan.STRICT_IP:NativeEgressGuardPlan.DNS_IPV6,discovery,NativeEgressGuardPlan.endpoints(configs),validationPort,true,validationDual,validationPort!=0);
            runtime.requireNoRetainedFilterObjects();
            runtime.preflight(plan);
            if(plan.validationPlan()!=null)runtime.preflight(plan.validationPlan());
            String encoded=plan.encode();int boot=bootCount(context);
            if(!prefs(context).edit().putString(KEY,encoded).putInt(BOOT,boot).commit())throw new IllegalStateException("EGRESS_JOURNAL_WRITE_FAILED");
            // Verify the committed record before the first kernel mutation.
            if(!encoded.equals(prefs(context).getString(KEY,null))||prefs(context).getInt(BOOT,-1)!=boot)
                throw new IllegalStateException("EGRESS_JOURNAL_READBACK_FAILED");
            android.util.Log.i("WonheeAppRouting","GUARD AUDIT — ownership journal committed; UID="+android.os.Process.myUid()+" boot="+boot);
            try{
                if(strictIp)runtime.installStrict(plan);else runtime.install(plan);
                if(plan.validationPlan()!=null)runtime.installValidation(plan.validationPlan());
                // Recheck both families after all owned anchors are installed.
                verifyAndPublish();
                if(!proofFresh())throw new IllegalStateException("EGRESS_INITIAL_PROOF_STALE");
                auditor.scheduleWithFixedDelay(this::audit,5,5,TimeUnit.SECONDS);
            }catch(Exception error){
                failed=true;proof.clear();status="Install unconfirmed · Stop to remove exact owned rules";
                throw error;
            }
        }
    }
    // Counter presentation is diagnostic, not the verified rule integrity check.
    private String verifiedStatus(){
        String result;
        try{result="Verified · "+runtime.counters(plan);}
        catch(Exception e){result="Verified · filter counters unavailable";}
        if(plan.mode==NativeEgressGuardPlan.STRICT_IP)result+=" · strict IP preview";
        if(plan.validationPlan()!=null){
            try{result+=" · "+runtime.validationCounters(plan.validationPlan());}
            catch(Exception e){result+=" · NAT counters unavailable";}
        }else result+=" · NAT redirect off";
        return result+" · AFWall anchor repairs="+anchorRepairs;
    }
    private void verifyAndPublish()throws Exception{
        // Age is measured from the beginning, not end, of the audit.
        long began=android.os.SystemClock.elapsedRealtime();
        runtime.verify(plan);if(plan.validationPlan()!=null)runtime.verify(plan.validationPlan());
        proof.publish(began);
        status=verifiedStatus();
    }
    private void audit(){
        synchronized(LOCK){
            if(closing||plan==null||failed)return;
            try{
                verifyAndPublish();
            }catch(Exception error){
                proof.clear();
                status="Guard audit failed · holding forwarding while checking owned anchor";
                android.util.Log.w("WonheeAppRouting","GUARD AUDIT — verification failed: "+auditReason(error));
                // Restore only the exact observed displacement; never relax
                // guard rules, move AFWall's rule itself or retry indefinitely.
                if(!closing&&anchorRepairs<MAX_ANCHOR_REPAIRS){
                    try{
                        if(runtime.repairAfwallDisplacement(plan)){
                            anchorRepairs++;
                            if(closing)return;
                            verifyAndPublish();
                            android.util.Log.i("WonheeAppRouting","GUARD AUDIT — AFWall displacement repaired; count="+anchorRepairs);
                            return;
                        }
                    }catch(Exception repairError){
                        android.util.Log.w("WonheeAppRouting","GUARD AUDIT — repair refused/failed: "+auditReason(repairError));
                    }
                }
                failed=true;proof.clear();status="Verification failed · captured traffic held; protection unconfirmed";
            }
        }
    }
    private static String auditReason(Exception e){
        String message=e.getMessage();
        return message!=null&&message.matches("EGRESS_[A-Z_]+")?message:e.getClass().getSimpleName();
    }
    void retain(){
        closing=true;proof.clear();auditor.shutdown();
        synchronized(LOCK){
            // Unexpected orderly teardown: try removing the NAT redirect before
            // closing the listener. Keep the original journal for offline cleanup.
            if(plan!=null&&plan.validationPlan()!=null)try{runtime.remove(plan.validationPlan());}
            catch(Exception ignored){}
            status=pending(context)?"Guard journal retained · kernel protection unconfirmed · inspect or recover offline":"Not installed";
        }
    }
    boolean remove(java.util.function.BooleanSupplier releaseAllowed){
        closing=true;proof.clear();auditor.shutdown();
        synchronized(LOCK){
            for(int attempt=0;attempt<2;attempt++){
                try{
                    if(!releaseAllowed.getAsBoolean())throw new IllegalStateException("EGRESS_RELEASE_NOT_AUTHORIZED");
                    // Never mutate against a mismatching or unreadable persistent record.
                    String data=prefs(context).getString(KEY,null);
                    if(data==null){
                        if(plan!=null)runtime.requireRebootAbsence(plan);
                        status="Not installed · owned rules absent";return true;
                    }
                    if(plan==null||!plan.encode().equals(data)||plan.uid!=android.os.Process.myUid())throw new IllegalStateException("EGRESS_JOURNAL_MISMATCH");
                    if(plan.validationPlan()!=null)runtime.remove(plan.validationPlan());
                    runtime.remove(plan);
                    runtime.requireRebootAbsence(plan);
                    if(!releaseAllowed.getAsBoolean()||!data.equals(prefs(context).getString(KEY,null)))throw new IllegalStateException("EGRESS_JOURNAL_MISMATCH");
                    if(!clearJournal(context,"Explicit Stop: owned rules absent after cleanup"))throw new IllegalStateException("EGRESS_JOURNAL_CLEAR_FAILED");
                    status="Removed · exact-owned cleanup verified";plan=null;return true;
                }catch(Exception e){
                    String reason=auditReason(e);
                    if(!releaseAllowed.getAsBoolean()||!NativeGuardLifecycle.retryOwnedCleanup(reason,attempt)){
                        android.util.Log.w("WonheeAppRouting","GUARD STOP — cleanup unconfirmed: "+reason);
                        status="Cleanup unconfirmed · "+reason+" · finish disconnect or inspect offline";return false;
                    }
                    Thread.interrupted();
                    android.util.Log.i("WonheeAppRouting","GUARD STOP — bounded exact-owned cleanup retry: "+reason);
                }
            }
            return false;
        }
    }
    static String inspectOffline(Context c)throws Exception{
        synchronized(LOCK){
            if(NativeAppRoutingService.running())throw new IllegalStateException("STOP_VPN_FIRST");
            String data=prefs(c).getString(KEY,null);
            if(data==null){
                NativeEgressGuardRuntime scan=new NativeEgressGuardRuntime(new RootShell(c.getApplicationContext())::run);
                List<String> retained=scan.retainedFilterObjects();
                return retained.isEmpty()?"No owned guard journal; no Wonhee filter objects observed; protection unconfirmed · "+lastCleanup(c):
                    "Unjournaled Wonhee filter objects: "+retained+"\nNo ownership proof; nothing removed. Reboot with Android lockdown retained if possible; inspect again before connecting.";
            }
            NativeEgressGuardPlan p=NativeEgressGuardPlan.decode(data);
            RootShell shell=new RootShell(c.getApplicationContext());
            NativeEgressGuardRuntime runtime=new NativeEgressGuardRuntime(shell::run);
            String filter=runtime.offlineState(p);
            String nat=p.validationPlan()==null?"Not configured":runtime.offlineState(p.validationPlan());
            String counters="Counters unavailable unless filter integrity is verified";
            if(filter.equals("Exact rules and first anchors present")){
                try{counters=runtime.counters(p);runtime.verify(p);}
                catch(Exception e){counters="Counters or subsequent verification unconfirmed";filter="Verification unconfirmed";}
            }
            return (p.mode==NativeEgressGuardPlan.STRICT_IP?"Strict IP preview":"DNS/IPv6 guard")
                +" · filter: "+filter+" · NAT: "+nat+"\n"+bootEvidence(c)+"\n"+counters
                +"\nJournal retained; counters are cumulative, packet protection not proven";

        }
    }
    // Explicit user action only; no kernel mutation or automatic VPN start.
    static String acknowledgeReboot(Context c)throws Exception{
        synchronized(LOCK){
            if(NativeAppRoutingService.running())throw new IllegalStateException("STOP_VPN_FIRST");
            String data=prefs(c).getString(KEY,null);
            if(data==null||!rebootCheckAvailable(c))throw new IllegalStateException("EGRESS_REBOOT_UNCONFIRMED");
            NativeEgressGuardPlan p=NativeEgressGuardPlan.decode(data);
            RootShell shell=new RootShell(c.getApplicationContext());
            NativeEgressGuardRuntime runtime=new NativeEgressGuardRuntime(shell::run);
            runtime.requireRebootAbsence(p);
            if(!data.equals(prefs(c).getString(KEY,null))||!rebootCheckAvailable(c)||NativeAppRoutingService.running())
                throw new IllegalStateException("EGRESS_JOURNAL_MISMATCH");
            if(!clearJournal(c,"Later boot: owned rules absent; no reboot protection established"))
                throw new IllegalStateException("EGRESS_JOURNAL_CLEAR_FAILED");
            return "Previous rules absent · VPN not active; start manually to establish new protection";
        }
    }
    // System lockdown is the independent protection layer during restart.
    // Reconcile only a retained strict plan belonging to this exact app UID.
    // No automatic cleanup under normal/manual VPN operation.
    static void reconcileUnderLockdown(NativeAppRoutingService service)throws Exception{
        synchronized(LOCK){
            if(!service.lockdownActive())throw new IllegalStateException("EGRESS_LOCKDOWN_REQUIRED");
            String data=prefs(service).getString(KEY,null);
            if(data==null)return;
            NativeEgressGuardPlan p=NativeEgressGuardPlan.decode(data);
            if(p.mode!=NativeEgressGuardPlan.STRICT_IP||p.validationPort!=0||p.localDiscovery||p.uid!=android.os.Process.myUid())
                throw new IllegalStateException("EGRESS_LOCKDOWN_JOURNAL_REFUSED");
            NativeEgressGuardRuntime runtime=new NativeEgressGuardRuntime(new RootShell(service.getApplicationContext())::run);
            // Exact-owned removal refuses duplicates, foreign references and
            // altered rules before mutation. Do not flush or alter AFWall.
            if(!service.lockdownActive())throw new IllegalStateException("EGRESS_LOCKDOWN_REQUIRED");
            runtime.remove(p);
            if(!service.lockdownActive()||!data.equals(prefs(service).getString(KEY,null)))
                throw new IllegalStateException("EGRESS_LOCKDOWN_JOURNAL_UNCONFIRMED");
            if(!clearJournal(service,"Android lockdown restart: previous exact owned strict rules absent"))
                throw new IllegalStateException("EGRESS_JOURNAL_CLEAR_FAILED");
            android.util.Log.i("WonheeAppRouting","LOCKDOWN — previous strict guard reconciled under Android lockdown");
        }
    }
    // Android 16 restricts normal app reads of the always-on owner.
    // Existing owned journal only; background thread; no settings writes.
    static boolean rootDisconnectSwitchesOff(Context c){
        return pending(c)&&rootMaintenanceSwitchesOff(c);
    }
    // Explicit rooted maintenance may audit even after the journal was cleared.
    // Never call from ordinary Standard connection/stop or UI polling.
    static boolean rootMaintenanceSwitchesOff(Context c){
        if(android.os.Process.myUid()/100000!=0)return false;
        try{
            RootShell shell=new RootShell(c.getApplicationContext());
            List<String> values=new ArrayList<>();
            if(shell.run(values,"am get-current-user && settings --user 0 get secure always_on_vpn_app && settings --user 0 get secure always_on_vpn_lockdown")!=0||values.size()!=3)return false;
            boolean off=NativeGuardLifecycle.rootSwitchesOff(values.get(0).trim(),values.get(1).trim(),values.get(2).trim());
            android.util.Log.i("WonheeAppRouting","DISCONNECT ROOT SETTINGS — "+(off?"both off":"not confirmed off"));
            return off;
        }catch(Exception e){android.util.Log.w("WonheeAppRouting","DISCONNECT ROOT SETTINGS — "+e.getClass().getSimpleName());return false;}
    }
    static String recoverForDisconnect(Context c,java.util.function.BooleanSupplier authorized)throws Exception{
        synchronized(LOCK){
            if(!authorized.getAsBoolean()||NativeAppRoutingService.running())throw new IllegalStateException("EGRESS_RELEASE_NOT_AUTHORIZED");
            String data=prefs(c).getString(KEY,null);
            if(data==null)return "No owned guard journal";
            NativeEgressGuardPlan p=NativeEgressGuardPlan.decode(data);
            if(p.uid!=android.os.Process.myUid())throw new IllegalStateException("EGRESS_JOURNAL_MISMATCH");
            NativeEgressGuardRuntime runtime=new NativeEgressGuardRuntime(new RootShell(c.getApplicationContext())::run);
            if(!authorized.getAsBoolean())throw new IllegalStateException("EGRESS_RELEASE_NOT_AUTHORIZED");
            if(p.validationPlan()!=null)runtime.remove(p.validationPlan());
            runtime.remove(p);
            runtime.requireRebootAbsence(p);
            if(!authorized.getAsBoolean()||!data.equals(prefs(c).getString(KEY,null)))throw new IllegalStateException("EGRESS_JOURNAL_MISMATCH");
            if(!clearJournal(c,"Intentional disconnect: retained owned rules absent"))throw new IllegalStateException("EGRESS_JOURNAL_CLEAR_FAILED");
            return "Owned guard removed and verified";
        }
    }
    static String recover(Context c)throws Exception{
        synchronized(LOCK){
            if(NativeAppRoutingService.running())throw new IllegalStateException("STOP_VPN_FIRST");
            String data=prefs(c).getString(KEY,null);
            if(data==null)return "No owned guard journal";
            NativeEgressGuardPlan p=NativeEgressGuardPlan.decode(data);
            RootShell shell=new RootShell(c.getApplicationContext());
            NativeEgressGuardRuntime runtime=new NativeEgressGuardRuntime(shell::run);
            String before=runtime.offlineState(p);
            if(p.validationPlan()!=null)runtime.remove(p.validationPlan());
            runtime.remove(p);
            if(!clearJournal(c,"Explicit offline recovery: prior filter "+before+"; owned rules absent after cleanup"))throw new IllegalStateException("EGRESS_JOURNAL_CLEAR_FAILED");
            return "Owned guard removed and verified";
        }
    }
}
