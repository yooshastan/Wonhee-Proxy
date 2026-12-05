package com.yooshastan.wonheeproxy;

import android.content.Context;
import android.content.SharedPreferences;
import com.wireguard.android.util.RootShell;
import java.util.*;

/** Historical owned-firewall journal inspection and explicit offline recovery only.
 * No installation, active audit, automatic reconciliation or forwarding authority. */
final class NativeEgressGuard {
    private static final String PREFS="native_egress_guard_v1", KEY="owned_plan", BOOT="owned_boot_count", RECEIPT="last_cleanup", RECEIPT_AT="last_cleanup_at";
    private static final Object LOCK=new Object();
    private NativeEgressGuard(){}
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

}
