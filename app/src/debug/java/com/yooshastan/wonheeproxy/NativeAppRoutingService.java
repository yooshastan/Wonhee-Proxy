package com.yooshastan.wonheeproxy;

import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.*;
import android.os.*;
import android.provider.Settings;
import android.system.*;
import android.util.Log;
import java.net.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Opt-in debug app routing. No root, no live policy mutation, no direct fallback. */
public final class NativeAppRoutingService extends VpnService {
    static final String START="com.yooshastan.wonheeproxy.APP_ROUTE_START",STOP="com.yooshastan.wonheeproxy.APP_ROUTE_STOP";
    static final String PREFS="native_app_route_status",TAG="WonheeAppRouting";
    static final String MONITOR_RECOVERY="com.yooshastan.wonheeproxy.APP_ROUTE_MONITOR_RECOVERY";
    static final String BOOT_RECOVERY="com.yooshastan.wonheeproxy.APP_ROUTE_BOOT_RECOVERY";
    static final String MANUAL_LOCKDOWN_RETRY="com.yooshastan.wonheeproxy.APP_ROUTE_LOCKDOWN_RETRY";
    private boolean automaticStart,manualRetry,automaticOutcomeRecorded;
    static final int UNKNOWN_DNS=-2, RELAY_UID=-3;
    static final String GUARD_TEST="com.yooshastan.wonheeproxy.APP_ROUTE_GUARD_TEST";
    static final String RECOVERY_TEST="com.yooshastan.wonheeproxy.APP_ROUTE_RECOVERY_TEST";
    private volatile boolean guardTest,recoveryTest;
    static final String ROLE_RECOVERY_TEST="com.yooshastan.wonheeproxy.APP_ROUTE_ROLE_RECOVERY_TEST";
    private final java.util.concurrent.atomic.AtomicInteger roleRecoveryRequest=new java.util.concurrent.atomic.AtomicInteger(-1);
    private final NativeRecoveryPlan.RoleRetry[] roleRetry={new NativeRecoveryPlan.RoleRetry(),new NativeRecoveryPlan.RoleRetry(),new NativeRecoveryPlan.RoleRetry()};
    private final long[] roleRestarts=new long[3],roleRecovered=new long[3];
    private long expectedProtected,homeGraceUntil;
    private boolean roleReady(int role){
        return NativeRoutingSafety.verifiedRole(role,count,peerAge)&&handles[role]>0&&!roleRetry[role].pending;
    }
    static final String ISOLATION_TEST="com.yooshastan.wonheeproxy.APP_ROUTE_ISOLATION_TEST";
    private final java.util.concurrent.atomic.AtomicInteger isolationRequest=new java.util.concurrent.atomic.AtomicInteger(-2);
    private int isolationRole=-1;
    private long isolationUntil;
    private final long[] isolationOut=new long[3],isolationIn=new long[3];
    private final long[][] categoryFlows=new long[AppUseCategories.LABELS.length][3];
    static final String DNS_TEST="com.yooshastan.wonheeproxy.APP_ROUTE_DNS_TEST";
    private final AtomicBoolean dnsTest=new AtomicBoolean(),functionalTest=new AtomicBoolean(),webTest=new AtomicBoolean();
    static final String WEB_TEST="com.yooshastan.wonheeproxy.APP_ROUTE_WEB_TEST";
    static final String DNS_FUNCTIONAL_TEST="com.yooshastan.wonheeproxy.APP_ROUTE_DNS_FUNCTIONAL_TEST";
    private volatile boolean autoRecovery=true;
    private int networkPreference=NativeUnderlayPolicy.WIFI_FIRST;
    private final NativeUnderlayPolicy.Debounce migration=new NativeUnderlayPolicy.Debounce();
    private final AtomicBoolean networkDirty=new AtomicBoolean(true);
    private volatile Network systemBest;
    private ConnectivityManager.NetworkCallback physicalCallback,bestCallback,captureCallback;
    private volatile boolean callbacksRegistered,bestRegistered,captureCallbackRegistered;
    private long networkMigrations,lastRecoveryMs,recoveryStarted;
    private String lastRecoveryReason="none";
    private Network recoveryFrom,recoveryRequested;
    private String trialStatus="No recovery trial";
    private final long[] peerAge={-1,-1,-1},peerRx=new long[3],peerTx=new long[3];
    private boolean startupProbePending;
    private long unavailableOut,unavailableIn;
    private boolean internetReady(){return NativeRoutingSafety.internetReady(count,peerAge);}
    private boolean homeUnavailable(){return NativeRoutingSafety.homeUnavailable(count,peerAge);}
    private String lastVerifiedUnderlay="none";
    private long recoveryAttempts,recoverySuccess,recoveryDiscard,priorBlocked;
    private int dnsGeneration;
    private String retiredDnsStats="";
    private String[] sessionConfigs,sessionAddresses;
    private String sessionHomeCidr="";
    private Set<Integer> homeDnsHosts=Collections.emptySet();
    private volatile NativeLocalLanRelay localLan;
    // One capture network per established descriptor. Never substitute a new VPN
    // just because its virtual address happens to match.
    private volatile Network captureNetwork;
    private volatile boolean captureLossLatched;
    private volatile String lanStartStatus="Off · not requested";
    private void lanReceipt(String status){lanStartStatus=status;Log.i(TAG,"LAN START — "+status);}
    private String localLanStatus(){NativeLocalLanRelay relay=localLan;return relay==null?lanStartStatus:relay.status()+(relay.closed()&&!lanSavedToken.isEmpty()?" · restore: "+lanStartStatus:"");}
    private String localLanSummary(){
        NativeLocalLanRelay relay=localLan;
        if(relay!=null&&!relay.closed())return relay.summary();
        if(!lanSavedToken.isEmpty()){
            try{if(isAlwaysOn()||isLockdownEnabled())return "Unavailable · Android VPN protection";}
            catch(RuntimeException e){return "Unavailable · checking protection";}
            return "Waiting for remembered Wi-Fi";
        }
        return relay==null?lanStartStatus:relay.summary();
    }
    private final Object lanRestoreLock=new Object();
    private long lanEpoch;
    private long lanNextCheck,lanAttemptEpoch=-1,lanLastAttempt,lanNextTokenCheck;
    private volatile String lanSavedToken="";
    private volatile boolean lanForegroundRecognition;
    private java.util.concurrent.FutureTask<LanRestore> lanAttempt;
    private final AtomicBoolean lanRefreshRequested=new AtomicBoolean();
    private static final class LanRestore{
        final NativeLocalLanLink link;final NativeLocalLanPolicy.Scope scope;final String reason;final long began;
        LanRestore(NativeLocalLanLink l,NativeLocalLanPolicy.Scope s,String r,long b){link=l;scope=s;reason=r;began=b;}
    }
    static void recheckRememberedLan(){
        NativeAppRoutingService s=currentService;
        if(s!=null)s.lanRefreshRequested.set(true);
    }
    private NativeLocalLanRelay lanNetworkEvent(){
        synchronized(lanRestoreLock){lanEpoch++;return localLan;}
    }
    private void retireLocalLan(){
        NativeLocalLanRelay relay=lanNetworkEvent();if(relay!=null)relay.close();
        if(lanAttempt!=null){lanAttempt.cancel(true);lanAttempt=null;}
        lanNextCheck=0;
    }
    private LanRestore inspectRememberedLan(Network candidate,String token){
        long began=SystemClock.elapsedRealtime();
        if(!callbacksRegistered||!localLanLive(candidate)||!token.equals(NativeTrustedLan.authorizationToken(this)))
            return new LanRestore(null,null,"Waiting for protected connection",began);
        NativeLocalLanLink link=NativeLocalLanLink.read(cm(),candidate);
        if(link==null)return new LanRestore(null,null,"Waiting for remembered Wi-Fi",began);
        NativeTrustedLan.Match match=NativeTrustedLan.check(this,link);
        if(match.range==null)return new LanRestore(null,null,match.reason,began);
        try{
            NativeLocalLanPolicy.Scope scope=new NativeLocalLanPolicy.Scope(candidate.getNetworkHandle(),1,match.range,link.ranges,sessionHomeCidr);
            if(!token.equals(NativeTrustedLan.authorizationToken(this))||!localLanLive(candidate)||!link.same(NativeLocalLanLink.read(cm(),candidate)))
                return new LanRestore(null,null,"Wi-Fi or protection changed",began);
            return new LanRestore(link,scope,"Matched",began);
        }catch(RuntimeException e){return new LanRestore(null,null,"Connected range or Home overlap refused",began);}
    }
    // Only called by the forwarding worker. Identity lookup is bounded and
    // runs off the packet pump. A completed result is consumed once, under
    // the network-event epoch lock, with a short freshness limit.
    private void restoreRememberedLan(long now){
        if(lanSavedToken.isEmpty()||persistentSession||stopping||revoked||captureLossLatched)return;
        // No preferences allocation on every packet-pump iteration.
        if(now>=lanNextTokenCheck){
            lanNextTokenCheck=now+1000;
            if(!lanSavedToken.equals(NativeTrustedLan.authorizationToken(this))){
                retireLocalLan();lanSavedToken="";lanReceipt("Off · remembered approval removed");return;
            }
        }
        if(localLan!=null&&!localLan.closed())return;
        if(lanRefreshRequested.getAndSet(false))lanNextCheck=0;
        if(lanAttempt!=null){
            if(!lanAttempt.isDone())return;
            LanRestore result=null;
            try{result=lanAttempt.get();}catch(Exception ignored){}
            lanAttempt=null;
            if(result==null){lanReceipt("Waiting · Wi-Fi recognition unavailable");return;}
            if(result.link==null){lanReceipt("Waiting · "+result.reason);return;}
            final Network approved=result.link.network;
            // A packet-loop timestamp can precede the asynchronous check.
            // Use current time and recheck after potentially slow Binder reads.
            if(!NativeLanRestoreTiming.fresh(result.began,SystemClock.elapsedRealtime())||
                !localLanLive(approved)||!result.link.same(NativeLocalLanLink.read(cm(),approved))){
                lanNextCheck=0;lanReceipt("Waiting · Wi-Fi or protection observation changed");return;
            }
            synchronized(lanRestoreLock){
                if(lanEpoch!=lanAttemptEpoch||!localLanFast(approved)||!callbacksRegistered||
                    !lanSavedToken.equals(NativeTrustedLan.authorizationToken(this))||
                    !NativeLanRestoreTiming.fresh(result.began,SystemClock.elapsedRealtime())){
                    lanNextCheck=0;lanReceipt("Waiting · Wi-Fi recognition changed before activation");return;
                }
                localLan=new NativeLocalLanRelay(this,result.link,result.scope,policy,()->localLanLive(approved),()->localLanFast(approved));
                localLan.startVerifier();
                lanReceipt("Remembered Wi-Fi restored · awaiting live verification");
            }
            return;
        }
        long epoch;
        synchronized(lanRestoreLock){epoch=lanEpoch;}
        if(epoch!=lanAttemptEpoch)lanNextCheck=0;
        if(!NativeLanRestoreTiming.due(now,lanNextCheck,lanLastAttempt)||!localLanFast(underlay)||!callbacksRegistered)return;
        final Network candidate=underlay;
        final String token=lanSavedToken;
        lanAttemptEpoch=epoch;lanLastAttempt=now;lanNextCheck=now+NativeLanRestoreTiming.NORMAL_RECHECK_MS;
        lanAttempt=new java.util.concurrent.FutureTask<>(()->inspectRememberedLan(candidate,token));
        Thread checker=new Thread(lanAttempt,"WonheeRememberedLan");checker.setDaemon(true);checker.start();
    }
    private boolean localLanFast(Network n){
        return !stopping&&!revoked&&!captureLossLatched&&!persistentSession&&n!=null&&n.equals(underlay)&&tun!=null
            &&internetReady()&&isolationRole<0&&!roleRetry[0].pending&&!roleRetry[1].pending;
    }
    // Confirmed restrictions retire the LAN session; a Binder exception is
    // uncertainty, never permission. localLanLive still must succeed.
    boolean localLanHardDenied(Network n){
        if(!localLanFast(n))return true;
        try{return isAlwaysOn()||isLockdownEnabled();}
        catch(RuntimeException e){return false;}
    }
    private boolean localLanLive(Network n){
        try{return localLanFast(n)&&!isAlwaysOn()&&!isLockdownEnabled()&&captureIntact();}
        catch(RuntimeException e){return false;}
    }
    boolean protectLocal(int fd,Network n){
        if(!localLanLive(n)||!super.protect(fd))return false;
        try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(fd)){
            n.bindSocket(copy.getFileDescriptor());return localLanLive(n);
        }catch(Exception e){return false;}
    }
    private static final int MAX_RECOVERY_ATTEMPTS=5;
    private static volatile boolean serviceRunning;
    static boolean running(){return serviceRunning;}
    private static volatile NativeAppRoutingService currentService;
    static String disconnectState(){
        NativeAppRoutingService s=currentService;
        try{
            // Switch state is queried from the live VpnService, independent of
            // whether its network is currently visible or capture is healthy.
            if(s==null||!serviceRunning)return "UNKNOWN";
            return s.isAlwaysOn()||s.isLockdownEnabled()?"PERSISTENT":"OFF";
        }catch(RuntimeException e){return "UNKNOWN";}
    }
    static boolean liveLockdownProof(){
        NativeAppRoutingService s=currentService;
        try{return s!=null&&serviceRunning&&!s.stopping&&s.captureIntact()&&s.lockdownActive();}
        catch(RuntimeException e){return false;}
    }
    // Local, process-memory-only diagnostic. Never include names, remote
    // addresses, or per-UID activity in exported logs or persistent preferences.
    private static volatile Map<Integer,String> uidEvidence=Collections.emptyMap();
    private static volatile long uidEvidenceAt;
    static String inspectUid(int uid){
        long age=SystemClock.elapsedRealtime()-uidEvidenceAt;
        if(!serviceRunning||uidEvidenceAt==0||age<0||age>8000)return "No fresh active observation";
        String evidence=uidEvidence.get(uid);
        return evidence==null?"No current admitted tuples observed for this UID":evidence;
    }
    private void publishUidEvidence(String state,long now){
        if(!"ACTIVE".equals(state)){uidEvidenceAt=0;uidEvidence=Collections.emptyMap();return;}
        Map<Integer,int[]> counts=new HashMap<>();
        for(NativeAppRoutingPolicy.Owner o:ledger.entries.values())
            if(o.uid>=10000&&o.role>=0&&o.role<3&&o.expiry>now)counts.computeIfAbsent(o.uid,k->new int[5])[o.role]++;
        for(NativeAppRoutingPolicy.Owner o:dnsLedger.entries.values())
            if(o.uid>=10000&&o.role>=0&&o.role<2&&o.expiry>now)counts.computeIfAbsent(o.uid,k->new int[5])[3+o.role]++;
        Map<Integer,String> result=new HashMap<>();
        for(Map.Entry<Integer,int[]> e:counts.entrySet()){
            int[] c=e.getValue();
            result.put(e.getKey(),"Admitted unexpired tuples — Exit A: "+c[0]+" · Exit B: "+c[1]+" · Home: "+c[2]
                +"\nManaged DNS tuples — Exit A: "+c[3]+" · Exit B: "+c[4]);
        }
        uidEvidence=Collections.unmodifiableMap(result);uidEvidenceAt=now;
    }
    private long lastSample,lastOut,lastIn,upRate,downRate;
    private long deniedRoute,deniedLedger,deniedNative,relayEnded;
    private String notificationLine="Connecting…";
    // Each exit owns its own TCP DNS state, socket pools, cache and pending queries.
    private final NativeProtectedDnsRelay[] dnsRelays=new NativeProtectedDnsRelay[2];
    private final NativeAppRoutingPolicy.Ledger dnsLedger=new NativeAppRoutingPolicy.Ledger();
    private int dnsStrategy=NativeAppRoutingPolicy.DNS_GLOBAL;
    private static final int FUNCTIONAL_A=-4,FUNCTIONAL_B=-5;
    private long dnsUnattributed,dnsUnattributedDropped,dnsIsolationDropped,dnsReplyRejected;
    private long activeBlocked(){long n=0;for(NativeProtectedDnsRelay r:dnsRelays)if(r!=null)n+=r.blocked.get();return n;}
    private NativeProtectedDnsRelay relayForSocket(NativeAppRoutingPolicy.Key key){
        if(key==null)return null;
        NativeProtectedDnsRelay found=null;
        for(NativeProtectedDnsRelay r:dnsRelays)if(r!=null&&r.owns(key)){
            if(found!=null)return null;found=r;
        }
        return found;
    }
    private int functionalOwner(NativeAppRoutingPolicy.Key key){
        int found=-1;
        for(NativeProtectedDnsRelay r:dnsRelays)if(r!=null&&r.functionalOwns(key)){
            if(found!=-1)return -1;found=r.role==0?FUNCTIONAL_A:FUNCTIONAL_B;
        }
        return found;
    }
    private String dnsStatus(int which){
        StringBuilder b=new StringBuilder();
        for(NativeProtectedDnsRelay r:dnsRelays)if(r!=null){
            if(b.length()>0)b.append(" · ");
            b.append(NativePeerProfiles.SLOTS[r.role]).append(": ").append(which==0?r.health():which==1?r.probeStatus():r.functionalStatus());
        }
        return b.length()==0?"Not active":b.toString();
    }
    private String dnsRouteLabel(){return dnsStrategy==NativeAppRoutingPolicy.DNS_GLOBAL?"Global "+NativePeerProfiles.SLOTS[dnsRole]:dnsStrategy==NativeAppRoutingPolicy.DNS_STRICT?"Follow DNS route · unattributed blocked":"Follow DNS route · unattributed via "+NativePeerProfiles.SLOTS[dnsRole];}
    private void runDnsTests(boolean functional,long now){
        for(NativeProtectedDnsRelay r:dnsRelays)if(r!=null&&roleReady(r.role)&&!NativeRoutingSafety.held(r.role,isolationRole,now,isolationUntil)){
            if(functional)r.testFunctional();else r.testProvider();
        }
    }
    private long dnsFirewallDrops,ipv6Drops,otherUnsupported,unsupportedIpv4TcpUdp,unsupportedIpv4Other,unsupportedVersion,unknownTcp,unknownUdp,unknownDns;
    private boolean blockExternal853,allApps;
    private final Map<String,NativeAppRoutingPolicy.App> packageRules=new HashMap<>();
    private final long[][] portFlows=new long[NativeAppRoutingPolicy.SELECTORS.length][3];
    private int dnsProvider,dnsRole,dnsMode,dnsAlternate;
    private Set<String> blocklist=Collections.emptySet();
    private final AtomicBoolean started=new AtomicBoolean();
    private volatile boolean stopping,explicitStop,revoked,persistentSession;
    private String egressStatus(){return NativeEgressGuard.staleStatus(this);}
    private String validationStatus(){return "Retired";}
    private volatile NativeEndpointBootstrap bootstrap;
    private Thread worker;
    private final Object stopSignalLock=new Object();
    private boolean teardownStarted;
    private final long[] handles=new long[3];
    private final MultiTunnelIpv4Rewriter[] rewrite=new MultiTunnelIpv4Rewriter[3];
    private final NativeAppRoutingPolicy.Ledger ledger=new NativeAppRoutingPolicy.Ledger();
    private final Map<Integer,NativeAppRoutingPolicy.App> owners=new HashMap<>();
    private final long[] outgoing=new long[3],incoming=new long[3],outBytes=new long[3],inBytes=new long[3],opened=new long[3];
    private long unknown,policyDrop,unsupported,foreignReply,queueDrop;
    private final long[] nativeReplyDrop=new long[3],nativeInvalidReplyDrop=new long[3],nativeUnownedReplyDrop=new long[3],nativeExpiredReplyDrop=new long[3],javaReplyDrop=new long[3],rewriteReplyDrop=new long[3],roleQueueDrop=new long[3],generationOut=new long[3],generationIn=new long[3];
    private boolean registered,cleanupFailed;
    private ParcelFileDescriptor tun;
    private volatile Network underlay;
    private NativeAppRoutingPolicy policy;
    private int count;
    private final byte[] buffer=new byte[1280];
    // Android uses the most recent onStartCommand result. Diagnostic commands
    // must not cancel restart eligibility of an existing persistent session.
    private int restartPolicy(){
        return NativeGuardLifecycle.keepSticky(started.get(),persistentSession,stopping,explicitStop,revoked)?START_STICKY:START_NOT_STICKY;
    }
    @Override public int onStartCommand(Intent intent,int flags,int id){
        String action=intent==null?null:intent.getAction();
        if(WEB_TEST.equals(action)){if(started.get())webTest.set(true);else stopSelf();return restartPolicy();}
        if(DNS_FUNCTIONAL_TEST.equals(action)){if(started.get())functionalTest.set(true);else stopSelf();return restartPolicy();}
        if(DNS_TEST.equals(action)){if(started.get())dnsTest.set(true);else stopSelf();return restartPolicy();}
        if(ROLE_RECOVERY_TEST.equals(action)){if(started.get()&&autoRecovery)roleRecoveryRequest.set(intent.getIntExtra("role",-1));else if(!started.get())stopSelf();return restartPolicy();}
        if(RECOVERY_TEST.equals(action)){if(started.get()&&autoRecovery)recoveryTest=true;else if(!started.get())stopSelf();return restartPolicy();}
        if(ISOLATION_TEST.equals(action)){if(started.get())isolationRequest.set(intent.getIntExtra("role",-1));else stopSelf();return restartPolicy();}
        if(GUARD_TEST.equals(action)){if(started.get())guardTest=true;else stopSelf();return restartPolicy();}
        if(STOP.equals(action)){
            if(isAlwaysOn()||isLockdownEnabled()){Log.w(TAG,"LOCKDOWN — disable Android Always-on and Block connections without VPN in Settings before Stop");return restartPolicy();}
            if(!NativeRecoveryMonitor.pauseForDisconnect(this)){Log.w(TAG,"STOP — recovery pause not persisted");return restartPolicy();}
            Log.i(TAG,"STOP — authorized; signaling worker; capture retained until cleanup");
            explicitStop=true;qualificationEvent("STOP_AUTHORIZED");requestStop();if(!started.get())stopSelf();return START_NOT_STICKY;
        }
        boolean systemStart=action==null||VpnService.SERVICE_INTERFACE.equals(action)||BOOT_RECOVERY.equals(action)||MONITOR_RECOVERY.equals(action);
        boolean userRetry=MANUAL_LOCKDOWN_RETRY.equals(action);
        // App-requested recovery cannot race an intentional disconnect.
        // Do not suppress an OS-mandated lockdown start; it must still prove capture.
        if((BOOT_RECOVERY.equals(action)||MONITOR_RECOVERY.equals(action))&&NativeRecoveryMonitor.pausedForDisconnect(this)){
            if(!started.get())stopSelf();return restartPolicy();
        }
        if(!START.equals(action)&&!systemStart&&!userRetry){if(!started.get())stopSelf();return restartPolicy();}
        if(!started.compareAndSet(false,true))return restartPolicy();
        persistentSession=systemStart||userRetry||lockdownActive();
        qualificationEvent(persistentSession?"START_PERSISTENT_REQUESTED":"START_MANUAL_REQUESTED");
        automaticStart=systemStart;manualRetry=userRetry;
        if(automaticStart||manualRetry){
            String source=manualRetry?"Manual saved retry":MONITOR_RECOVERY.equals(action)?"Recovery monitor":BOOT_RECOVERY.equals(action)?"BOOT_COMPLETED":action==null?"sticky restart":"Android VPN start";
            NativeBootAudit.record(this,manualRetry?"manual":"automatic",source+" · pid="+android.os.Process.myPid()+" · flags="+flags+" · startId="+id+" · lockdown at entry="+lockdownActive());
            NativeRecoveryMonitor.serviceEvent(this,"lastServiceStart",source+" · pid="+android.os.Process.myPid());
        }
        currentService=this;serviceRunning=true;
        Notification n=notification();
        // Only a visible, explicit manual Connect with remembered Wi-Fi
        // opts into location-sensitive identity recognition. No background
        // location permission or location updates. If Android refuses the
        // optional type, continue ordinary VPN operation.
        boolean recognize=!persistentSession&&!systemStart&&!userRetry&&START.equals(action)&&intent!=null
            &&intent.getBooleanExtra("localLanAutoRestore",false)&&NativeTrustedLan.permission(this)&&NativeTrustedLan.saved(this);
        lanForegroundRecognition=false;
        int baseType=Build.VERSION.SDK_INT>=34?ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE:0;
        if(Build.VERSION.SDK_INT>=29&&recognize){
            try{
                startForeground(8402,n,baseType|ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION);
                lanForegroundRecognition=true;
            }catch(SecurityException|IllegalArgumentException e){
                Log.w(TAG,"LAN TRUST — optional location foreground type refused; continuing VPN without automatic LAN restoration",e);
            }
        }
        if(!lanForegroundRecognition){
            try{startForeground(8402,n,baseType);}
            catch(SecurityException|IllegalArgumentException e){
                Log.e(TAG,"VPN foreground service promotion refused",e);
                report("NOT STARTED — Android refused VPN foreground service");
                started.set(false);serviceRunning=false;
                if(currentService==this)currentService=null;
                stopSelf();
                return START_NOT_STICKY;
            }
        }
        report((systemStart||userRetry)?"STARTING — restoring saved configuration for held VPN capture":persistentSession?"STARTING — Android lockdown requested; restoring saved configuration":"STARTING — apps are not captured until VPN establishment");
        worker=new Thread(()->{
            Intent chosen=intent;
            if(persistentSession){
                try{chosen=NativeLockdownSnapshot.restore(this);}
                catch(Exception|LinkageError failure){
                    boolean retired=failure instanceof NativePeerProfiles.Rejected&&"EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD".equals(((NativePeerProfiles.Rejected)failure).code);
                    report(retired?"NOT STARTED — legacy Enhanced configuration retired; resolve any owned firewall journal offline and explicitly save Standard persistent protection":"NOT STARTED — saved lockdown configuration missing, changed or invalid; check Protection and Android VPN settings");
                    serviceRunning=false;if(currentService==this)currentService=null;stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();return;
                }
            }
            android.util.Log.i("WonheeAppRouting","START SOURCE="+(persistentSession?"saved-persistent":"manual-draft")+"; requested="+(manualRetry?"saved-retry":automaticStart?"system":"connect"));
            run(chosen);
        },"WonheeAppRoutingWorker");worker.start();
        return restartPolicy();
    }
    // Redacted event markers for local capture correlation; not a proof of egress.
    private void qualificationEvent(String event){
        Log.i(TAG,"QUAL_LIFECYCLE event="+event+" elapsed_ns="+SystemClock.elapsedRealtimeNanos()+" pid="+android.os.Process.myPid());
    }
    private void requestStop(){
        // Signal immediately. LAN/native teardown can wait on socket workers;
        // never run it on the Android main thread. The forwarding worker owns
        // retirement before TUN release (including error and recovery paths).
        stopping=true;
        synchronized(stopSignalLock){if(worker!=null&&!teardownStarted)worker.interrupt();}
        NativeEndpointBootstrap b=bootstrap;if(b!=null)b.close();
    }
    @Override public void onRevoke(){NativeRecoveryMonitor.disarm(this,"Android revoked VPN");revoked=true;qualificationEvent("ANDROID_REVOKED");requestStop();super.onRevoke();}
    @Override public void onDestroy(){qualificationEvent("SERVICE_DESTROY");requestStop();super.onDestroy();}
    private ConnectivityManager cm(){return (ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);}
    boolean lockdownActive(){return Build.VERSION.SDK_INT>=29&&isAlwaysOn()&&isLockdownEnabled();}
    private boolean startupLinkUsable(Network n){return usable(n)||(persistentSession&&lockdownActive()&&eligibleLink(n));}
    private boolean dnsOff(){return "off".equals(Settings.Global.getString(getContentResolver(),"private_dns_mode"));}
    private boolean physical(Network n){
        NetworkCapabilities c=n==null?null:cm().getNetworkCapabilities(n);
        return c!=null&&!c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&(c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)||c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR));
    }
    private boolean noVpn(){
        for(Network n:cm().getAllNetworks()){NetworkCapabilities c=cm().getNetworkCapabilities(n);if(c!=null&&c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return false;}
        return true;
    }
    private Network initialNetwork(){
        if(!noVpn())return null;
        Network normal=preferredNetwork();
        if(normal!=null||!persistentSession)return normal;
        return pickNetwork(true,false);
    }
    private boolean ownNetwork(){return vpnNetwork()!=null;}
    // JNI invokes this virtual method before exposing either WireGuard socket.
    // Duplicate the descriptor; binding/closing the duplicate does not close the native socket.
    @Override public boolean protect(int fd){
        Network n=underlay;
        if(stopping||revoked||captureLossLatched||(persistentSession&&!startupCaptureIntact())||!physical(n)||!super.protect(fd))return false;
        try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(fd)){
            n.bindSocket(copy.getFileDescriptor());
            return n.equals(underlay)&&physical(n)&&!stopping;
        }catch(Exception failure){return false;}
    }
    private final Map<Long,Long> underlayCooldown=new HashMap<>();
    private String peerEvidence="Not verified";
    private long validationLosses;
    private boolean lastAndroidValidated=true;
    private boolean standardPersistent;
    private boolean standardLockdownProof(){
        return NativeGuardLifecycle.standardLockdownProof(standardPersistent,persistentSession,allApps,
            captureIntact(),lockdownActive(),NativeEgressGuard.pending(this),stopping);
    }
    private boolean eligibleLink(Network n){
        NetworkCapabilities c=n==null?null:cm().getNetworkCapabilities(n);
        if(!physical(n)||c==null||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            ||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            ||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
            ||c.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL))return false;
        LinkProperties lp=cm().getLinkProperties(n);
        return lp!=null&&lp.getInterfaceName()!=null&&!lp.getInterfaceName().isEmpty();
    }
    private boolean sessionUsable(Network n){
        return NativeUnderlayPolicy.sessionCandidate(eligibleLink(n),usable(n),standardLockdownProof());
    }
    private boolean usable(Network n){
        NetworkCapabilities c=n==null?null:cm().getNetworkCapabilities(n);
        return eligibleLink(n)&&c!=null&&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            &&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            &&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            &&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            &&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED);
    }
    private static long id(Network n){return n==null?0:n.getNetworkHandle();}
    private Network preferredNetwork(){return pickNetwork(false,false);}
    private Network pickNetwork(boolean allowUnvalidated,boolean honorCooldown){
        long now=SystemClock.elapsedRealtime();
        underlayCooldown.entrySet().removeIf(e->e.getValue()<=now);
        Map<Long,Integer> candidates=new HashMap<>();
        Map<Long,Network> networks=new HashMap<>();
        for(Network n:cm().getAllNetworks())if(usable(n)||(allowUnvalidated&&(sessionUsable(n)||(persistentSession&&eligibleLink(n))))){
            NetworkCapabilities c=cm().getNetworkCapabilities(n);if(c==null)continue;
            long key=id(n);
            if(honorCooldown&&!NativeUnderlayPolicy.trialAllowed(now,underlayCooldown.getOrDefault(key,0L)))continue;
            candidates.put(key,c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?NativeUnderlayPolicy.WIFI:NativeUnderlayPolicy.CELL);
            networks.put(key,n);
        }
        Network best=systemBest;
        if(best==null){Network active=cm().getActiveNetwork();if(usable(active))best=active;}
        return networks.get(NativeUnderlayPolicy.pick(networkPreference,id(underlay),id(best),candidates));
    }
    private boolean protectedUnderlayTrials(){return standardLockdownProof();}
    private Network migrationCandidate(boolean peerReady){
        if(!protectedUnderlayTrials())return preferredNetwork();
        // Do not follow Android's best-network score off a still-working link
        // merely because the direct validation probes are blocked.
        if(NativeUnderlayPolicy.retainUnvalidated(networkPreference,true,eligibleLink(underlay),usable(underlay),peerReady))return underlay;
        // Explicit Wi-Fi/cellular preferences may trial an attached but
        // unvalidated candidate. A failed authenticated trial is cooled down.
        if(networkPreference==NativeUnderlayPolicy.WIFI_FIRST||networkPreference==NativeUnderlayPolicy.CELL_FIRST)
            return pickNetwork(true,true);
        Network candidate=pickNetwork(false,true);
        return candidate==null?underlay:candidate;
    }
    private Network recoveryCandidate(int attempt){
        if(!protectedUnderlayTrials())return preferredNetwork();
        long now=SystemClock.elapsedRealtime();
        Map<Long,Integer> eligible=new HashMap<>();
        Map<Long,Network> candidates=new HashMap<>();
        for(Network n:cm().getAllNetworks())if(sessionUsable(n)&&NativeUnderlayPolicy.trialAllowed(now,underlayCooldown.getOrDefault(id(n),0L))){
            candidates.put(id(n),n);eligible.put(id(n),1);
        }
        long target=NativeUnderlayPolicy.recoveryTarget(attempt,id(recoveryRequested),id(recoveryFrom),eligible);
        if(target!=0)return candidates.get(target);
        Network candidate=pickNetwork(true,true);
        // When every eligible link is cooled down, bounded recovery may
        // retry an eligible link rather than strand a single-network device.
        // No forwarding until both required Internet peers are verified.
        return candidate!=null?candidate:pickNetwork(true,false);
    }
    private String peerDetails(long now){
        StringBuilder b=new StringBuilder();
        for(int i=0;i<count;i++){
            if(i>0)b.append("\n");
            b.append(NativePeerProfiles.SLOTS[i]).append(" · ");
            if(NativeRoutingSafety.held(i,isolationRole,now,isolationUntil))b.append("traffic held · ");
            b.append(peerAge[i]<0?"handshake unverified":"handshake age "+peerAge[i]+" s");
            b.append(" · peer RX/TX ").append(peerRx[i]).append("/").append(peerTx[i]).append(" bytes");
            long sent=outgoing[i]-generationOut[i],received=incoming[i]-generationIn[i];
            b.append(" · data ").append(received>0?(sent>0?"bidirectional observed":"receive observed"):sent>0?"no admitted reply yet":"not observed").append(" (out/in ").append(sent).append("/").append(received).append(")");
        }
        return b.length()==0?"Not verified":b.toString();
    }
    // Loss of the exact already-pinned VPN is terminal, never a reason
    // to adopt a different network handle.
    private synchronized void observedCaptureLoss(Network n){
        if(stopping||revoked||captureLossLatched||captureNetwork==null||!captureNetwork.equals(n))return;
        captureLossLatched=true;
        networkDirty.set(true);
        qualificationEvent("CAPTURE_CALLBACK_LOST");
    }
    private void watchNetworks(){
        // clearCapabilities() was introduced in API 30. Android 10 retains
        // the established exact-network proof polling; never call the newer
        // method on API 29 or silently weaken the pinned-handle checks.
        if(Build.VERSION.SDK_INT>=30){
            try{
                NetworkRequest vpnRequest=new NetworkRequest.Builder().clearCapabilities()
                    .addTransportType(NetworkCapabilities.TRANSPORT_VPN).build();
                captureCallback=new ConnectivityManager.NetworkCallback(){
                    @Override public void onLost(Network n){observedCaptureLoss(n);}
                    @Override public void onAvailable(Network n){networkDirty.set(true);}
                };
                cm().registerNetworkCallback(vpnRequest,captureCallback);captureCallbackRegistered=true;
            }catch(RuntimeException e){Log.i(TAG,"CAPTURE WATCH — callback unavailable; existing proof polling retained");}
        }else Log.i(TAG,"CAPTURE WATCH — Android 10; existing proof polling retained");
        NetworkRequest request=new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI).addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR).build();
        physicalCallback=new ConnectivityManager.NetworkCallback(){
            @Override public void onAvailable(Network n){networkDirty.set(true);lanNetworkEvent();}
            @Override public void onLost(Network n){networkDirty.set(true);NativeLocalLanRelay relay=lanNetworkEvent();if(relay!=null)relay.linkChanged(n,true);}
            @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities c){networkDirty.set(true);NativeLocalLanRelay relay=lanNetworkEvent();if(relay!=null)relay.capabilitiesChanged(n,c);}
            @Override public void onLinkPropertiesChanged(Network n,LinkProperties p){networkDirty.set(true);NativeLocalLanRelay relay=lanNetworkEvent();if(relay!=null)relay.propertiesChanged(n,p);}
        };
        try{cm().registerNetworkCallback(request,physicalCallback);callbacksRegistered=true;}
        catch(RuntimeException e){Log.i(TAG,"UNDERLAY WATCH — callback unavailable; polling retained");}
        if(Build.VERSION.SDK_INT>=31&&networkPreference==NativeUnderlayPolicy.SYSTEM){
            // Best physical match, not the app's VPN default. VALIDATED is a
            // listen-only capability; suitability is rechecked by the worker.
            bestCallback=new ConnectivityManager.NetworkCallback(){
                @Override public void onAvailable(Network n){systemBest=n;networkDirty.set(true);}
                @Override public void onLost(Network n){if(n.equals(systemBest))systemBest=null;networkDirty.set(true);}
                @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities c){networkDirty.set(true);}
            };
            try{cm().registerBestMatchingNetworkCallback(request,bestCallback,new Handler(Looper.getMainLooper()));bestRegistered=true;}
            catch(RuntimeException e){Log.i(TAG,"UNDERLAY WATCH — best match unavailable; physical default/sticky fallback");}
        }
    }
    private void unwatchNetworks(){
        if(captureCallbackRegistered){try{cm().unregisterNetworkCallback(captureCallback);}catch(RuntimeException ignored){}captureCallbackRegistered=false;}
        if(callbacksRegistered){try{cm().unregisterNetworkCallback(physicalCallback);}catch(RuntimeException ignored){}callbacksRegistered=false;}
        if(bestRegistered){try{cm().unregisterNetworkCallback(bestCallback);}catch(RuntimeException ignored){}bestRegistered=false;}
        systemBest=null;
    }
    private String physicalLabel(Network n){
        if(n==null)return "none";
        NetworkCapabilities c=cm().getNetworkCapabilities(n);
        String type=c==null?"unavailable":c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?"Wi-Fi":c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)?"Cellular":"other";
        return type+" #"+n.toString()+" ("+(usable(n)?"Android validated":eligibleLink(n)?"Android not validated · link eligible":"link unavailable/restricted")+")";
    }
    // Android's VPN and physical-network validation are separate observations.
    // These values are diagnostic only: they grant no forwarding authority.
    private String vpnValidation(){
        if(Build.VERSION.SDK_INT<30)return "Unknown";
        Network vpn=vpnNetwork();
        NetworkCapabilities c=vpn==null?null:cm().getNetworkCapabilities(vpn);
        if(c==null||c.getOwnerUid()!=android.os.Process.myUid())return "Unknown";
        return c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?"Validated":"Not validated";
    }
    private boolean wifiValidationMismatch(String vpnValidation){
        NetworkCapabilities c=underlay==null?null:cm().getNetworkCapabilities(underlay);
        return c!=null&&c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            &&eligibleLink(underlay)&&!usable(underlay)&&"Validated".equals(vpnValidation);
    }
    private String underlaySummary(){
        return "underlay="+physicalLabel(underlay)+" preference="+NativeUnderlayPolicy.LABELS[networkPreference]
            +" network migrations="+networkMigrations+" last recovery reason="+lastRecoveryReason+" last recovery ms="+lastRecoveryMs
            +" physical callback="+callbacksRegistered+" system best callback="+bestRegistered
            +" last verified underlay="+lastVerifiedUnderlay
            +" Android validation losses="+validationLosses+" peer evidence="+peerEvidence
            +" health classification="+NativeUnderlayPolicy.healthLabel(eligibleLink(underlay),usable(underlay),NativeRoutingSafety.anyInternetReady(count,peerAge)&&protectedSockets(),false)
            +" VPN Android validation="+vpnValidation()+" candidate cooldowns="+underlayCooldown.size()+" trial="+trialStatus;
    }
    private boolean captureIntact(){return !captureLossLatched&&!revoked&&tun!=null&&ownNetwork()&&VpnService.prepare(this)==null;}
    private void heapReceipt(String stage){
        Runtime runtime=Runtime.getRuntime();
        Log.i(TAG,"HEAP STAGE "+stage+" java used="+(runtime.totalMemory()-runtime.freeMemory())
            +" java committed="+runtime.totalMemory()+" native allocated="+android.os.Debug.getNativeHeapAllocatedSize()
            +" native heap="+android.os.Debug.getNativeHeapSize()+" hosts="+blocklist.size());
    }
    private void discardCaptured(){
        if(tun==null)return;
        for(int k=0;k<128;k++){
            try{int n=Os.read(tun.getFileDescriptor(),buffer,0,buffer.length);if(n<=0)break;recoveryDiscard++;}
            catch(Exception ignored){break;}
        }
    }
    private void retireDns(){
        retireLocalLan();
        StringBuilder stats=new StringBuilder();
        for(NativeProtectedDnsRelay old:dnsRelays)if(old!=null)old.close();
        for(int i=0;i<dnsRelays.length;i++){
            NativeProtectedDnsRelay old=dnsRelays[i];if(old==null)continue;
            if(!old.awaitStopped())cleanupFailed=true;
            priorBlocked+=old.blocked.get();
            if(stats.length()>0)stats.append("\n");
            stats.append("last DNS generation=").append(dnsGeneration).append(" role=").append(NativePeerProfiles.SLOTS[i]).append(" queries=").append(old.queries.get()).append(" authenticated=").append(old.verified.get()).append(" blocked=").append(old.blocked.get()).append(" failed=").append(old.failed.get()).append(" overflow=").append(old.overflow.get());
            dnsRelays[i]=null;
        }
        if(stats.length()>0)retiredDnsStats=stats.toString();
        dnsLedger.entries.clear();
    }
    private void newRelay()throws Exception{
        Network vpn=vpnNetwork();if(vpn==null)throw new IllegalStateException();
        for(int role=0;role<Math.min(2,count);role++)if(dnsStrategy!=NativeAppRoutingPolicy.DNS_GLOBAL||role==dnsRole)
            dnsRelays[role]=new NativeProtectedDnsRelay(vpn,dnsProvider,role,dnsMode,dnsAlternate,blocklist);
        dnsGeneration++;startupProbePending=true;
    }
    private void createPeers()throws Exception{
        System.arraycopy(outgoing,0,generationOut,0,3);System.arraycopy(incoming,0,generationIn,0,3);
        peerEvidence="Awaiting fresh protected peer handshakes";
        Arrays.fill(peerAge,-1);Arrays.fill(peerRx,0);Arrays.fill(peerTx,0);
        if(stopping)throw new NativePeerProfiles.Rejected("START_CANCELLED");
        if(!dnsOff())throw new NativePeerProfiles.Rejected("PRIVATE_DNS_CHANGED");
        if(!physical(underlay))throw new NativePeerProfiles.Rejected("PHYSICAL_UNDERLAY_LOST");
        if(sessionConfigs==null)throw new NativePeerProfiles.Rejected("SESSION_CONFIG_MISSING");
        count=sessionConfigs.length;
        homeGraceUntil=0;
        for(NativeRecoveryPlan.RoleRetry r:roleRetry)r.reset();
        expectedProtected=2L*count;
        if(!RootlessNativeBridge.setVpnService(this))throw new NativePeerProfiles.Rejected("JNI_SERVICE_REGISTRATION_FAILED");registered=true;
        for(int i=0;i<count;i++){
            rewrite[i]=new MultiTunnelIpv4Rewriter("10.253.0.1",sessionAddresses[i]);
            long h=RootlessNativeBridge.createRouteSession(NativePeerProfiles.IDS[i],sessionConfigs[i],sessionAddresses[i],i==2?sessionHomeCidr:"");
            if(h<=0){
                long[] p=RootlessNativeBridge.protectionStats();
                String counts=p!=null&&p.length>=2?"; protected="+p[0]+"; failed="+p[1]:"; protection counters unavailable";
                throw new NativePeerProfiles.Rejected(NativePeerProfiles.SLOTS[i]+"/"+nativeStartupReason(h)+" (code "+h+")"+counts);
            }
            handles[i]=h;
        }
    }
    // Only the worker mutates role state. Never change endpoint, policy, VPN
    // registration or another role's ledger during a scoped replacement.
    private void retireRole(int role)throws Exception{
        if(role<2&&dnsRelays[role]!=null){
            NativeProtectedDnsRelay old=dnsRelays[role];
            old.close();if(!old.awaitStopped()){cleanupFailed=true;throw new IllegalStateException("role DNS cleanup unconfirmed");}
            priorBlocked+=old.blocked.get();dnsRelays[role]=null;
        }
        ledger.entries.entrySet().removeIf(e->e.getValue().role==role);
        dnsLedger.entries.entrySet().removeIf(e->e.getValue().role==role);
        if(handles[role]>0){
            if(!RootlessNativeBridge.closeSession(handles[role])){cleanupFailed=true;throw new IllegalStateException("role close unconfirmed");}
            handles[role]=0;
        }
        peerAge[role]=-1;peerRx[role]=0;peerTx[role]=0;
    }
    private void beginRoleRecovery(int role,long now)throws Exception{
        if(roleRetry[role].pending)return;
        roleRetry[role].begin(now);retireRole(role);
        Log.i(TAG,"ROLE RECOVERY — "+NativePeerProfiles.SLOTS[role]+" held; other assigned routes retained");
    }
    private void advanceRoleRecovery(long now)throws Exception{
        for(int role=0;role<count;role++){
            NativeRecoveryPlan.RoleRetry r=roleRetry[role];
            if(!r.pending&&peerAge[role]<0){
                if(role==2&&handles[role]>0&&now<homeGraceUntil)continue;
                beginRoleRecovery(role,now);
            }
            if(!r.pending)continue;
            if(handles[role]>0&&NativeRoutingSafety.verifiedRole(role,count,peerAge)){
                if(role<2&&(dnsStrategy!=NativeAppRoutingPolicy.DNS_GLOBAL||role==dnsRole)){
                    Network vpn=vpnNetwork();if(vpn==null)throw new IllegalStateException();
                    dnsRelays[role]=new NativeProtectedDnsRelay(vpn,dnsProvider,role,dnsMode,dnsAlternate,blocklist);
                    dnsGeneration++;
                }
                r.reset();roleRecovered[role]++;
                if(role<2&&dnsRelays[role]!=null)dnsRelays[role].testProvider();
                Log.i(TAG,"ROLE RECOVERY — "+NativePeerProfiles.SLOTS[role]+" verified; original TUN retained");
                continue;
            }
            if(!r.due(now))continue;
            if(handles[role]>0)retireRole(role);
            if(!r.canAttempt())continue; // held until explicit retry or full recovery
            if(!protectedSockets())throw new IllegalStateException("socket protection accounting changed");
            r.attempt(now);roleRestarts[role]++;
            long h=RootlessNativeBridge.createRouteSession(NativePeerProfiles.IDS[role],sessionConfigs[role],sessionAddresses[role],role==2?sessionHomeCidr:"");
            if(h>0){
                handles[role]=h;
                expectedProtected+=2;
                if(!protectedSockets())throw new IllegalStateException("replacement socket protection unverified");
                generationOut[role]=outgoing[role];generationIn[role]=incoming[role];
                rewrite[role]=new MultiTunnelIpv4Rewriter("10.253.0.1",sessionAddresses[role]);
                r.waitHandshake(now);
            }else{
                // A refusal before any protect callback is safe to retry. A
                // changed counter cannot be attributed safely: block globally.
                if(!protectedSockets())throw new NativePeerProfiles.Rejected("ROLE_REPLACEMENT_PROTECTION_UNCONFIRMED");
                Log.i(TAG,"ROLE RECOVERY — "+NativePeerProfiles.SLOTS[role]+"/"+nativeStartupReason(h));
            }
        }
    }
    private static String nativeStartupReason(long code){
        if(code==-1)return "JNI_INPUT_OR_SERVICE_UNAVAILABLE";
        if(code==-2)return "SESSION_CONSTRUCTION_FAILED";
        if(code==-4)return "WIREGUARD_IPC_CONFIG_REJECTED";
        if(code==-5)return "NATIVE_DEVICE_START_FAILED";
        if(code==-6)return "HANDLE_ALLOCATION_FAILED";
        if(code==-7)return "ROUTE_SCOPE_REJECTED";
        if(code==-31)return "ROUTE_LOCAL_IPV4_REJECTED";
        if(code==-32)return "ROUTE_PEER_CONFIG_REJECTED";
        if(code==-33)return "ROUTE_ROLE_REJECTED";
        if(code==-34)return "ROUTE_HOME_SCOPE_INVALID";
        if(code==-35)return "ROUTE_ALLOWED_IPS_COVERAGE_MISSING";
        if(code==-21)return "BIND_OR_PROTECTOR_MISSING";
        if(code==-22)return "SOCKET_DESCRIPTOR_API_UNAVAILABLE";
        if(code==-23)return "UDP_BIND_OPEN_FAILED";
        if(code==-24)return "DUAL_FAMILY_BIND_INCOMPLETE";
        if(code==-25)return "SOCKET_DESCRIPTOR_INVALID";
        if(code==-26)return "IPV4_SOCKET_PROTECT_REFUSED";
        if(code==-27)return "IPV6_SOCKET_PROTECT_REFUSED";
        return "UNKNOWN_NATIVE_START_FAILURE";
    }
    private boolean recover()throws InterruptedException{
        if(!autoRecovery||guardTest||cleanupFailed||!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof()))return false;
        for(int attempt=0;attempt<MAX_RECOVERY_ATTEMPTS&&!stopping&&!guardTest;attempt++){
            long wait=NativeRecoveryPlan.delay(attempt),until=SystemClock.elapsedRealtime()+wait;
            report(stats("RECOVERING — selected apps held in existing TUN; retry "+(attempt+1)+"/"+MAX_RECOVERY_ATTEMPTS));
            while(SystemClock.elapsedRealtime()<until&&!stopping&&!guardTest){
                if(!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof()))return false;discardCaptured();Thread.sleep(50);
            }
            if(stopping||guardTest||!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof())||!dnsOff())return false;
            Network next=recoveryCandidate(attempt);
            // Waiting for Android to supply an eligible underlay is not a
            // failed socket/handshake trial. Hold the existing capture and
            // give link validation a separate bounded wait budget.
            if(next==null){
                NativeRecoveryPlan.CandidateWait candidateWait=new NativeRecoveryPlan.CandidateWait(SystemClock.elapsedRealtime());
                Log.i(TAG,"UNDERLAY WAIT — no eligible candidate; forwarding held");
                report(stats("RECOVERING — waiting for eligible physical network; traffic held"));
                while(next==null&&!stopping&&!guardTest&&candidateWait.mayWait(SystemClock.elapsedRealtime())){
                    if(!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof())||!dnsOff())return false;
                    discardCaptured();
                    Thread.sleep(100);
                    long checkNow=SystemClock.elapsedRealtime();
                    if(candidateWait.mayPoll(checkNow))next=recoveryCandidate(attempt);
                }
                if(next==null){Log.i(TAG,"UNDERLAY WAIT — ended without eligible candidate");return false;}
                Log.i(TAG,"UNDERLAY WAIT — eligible candidate appeared");
            }
            if(stopping||guardTest||!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof())||!dnsOff())return false;
            recoveryAttempts++;
            underlay=next;
            boolean speculative=protectedUnderlayTrials()&&recoveryFrom!=null&&!next.equals(recoveryFrom);
            long budget=NativeUnderlayPolicy.handshakeBudget(speculative);
            trialStatus="Testing "+physicalLabel(next)+"; budget "+budget+" ms";
            Log.i(TAG,"UNDERLAY TRIAL — "+trialStatus+"; forwarding held until fresh peer handshakes");
            try{
                if(!setUnderlyingNetworks(new Network[]{next}))throw new IllegalStateException();
                createPeers();
                long deadline=SystemClock.elapsedRealtime()+budget;
                while(!stopping&&!guardTest){
                    if(!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof())||!dnsOff()||!sessionUsable(next)||!protectedSockets())throw new IllegalStateException();
                    discardCaptured();
                    // Optional LAN peer must not consume the whole cellular trial.
                    if(ready()||internetReady())break;
                    if(SystemClock.elapsedRealtime()>=deadline)throw new IllegalStateException();
                    Thread.sleep(100);
                }
                ready(); // Refresh every peer; optional Home may remain held.
                if(stopping||guardTest||!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof())||!dnsOff()||!sessionUsable(next)||!protectedSockets()||!internetReady())throw new IllegalStateException();
                discardCaptured();
                ledger.entries.clear();
                newRelay();
                homeGraceUntil=homeUnavailable()?SystemClock.elapsedRealtime()+60000L:0;
                recoverySuccess++;
                if(recoveryFrom!=null&&!recoveryFrom.equals(next))networkMigrations++;
                lastRecoveryMs=SystemClock.elapsedRealtime()-recoveryStarted;
                lastVerifiedUnderlay=physicalLabel(next);lastAndroidValidated=usable(next);migration.reset();
                underlayCooldown.remove(id(next));
                trialStatus="Verified "+physicalLabel(next);
                if(isolationRole>=0&&SystemClock.elapsedRealtime()<isolationUntil)
                    Log.i(TAG,"ISOLATION TEST — retained "+NativePeerProfiles.SLOTS[isolationRole]+" through recovery; original deadline unchanged");
                report(stats("ACTIVE — recovery verified; same TUN retained; "+lastRecoveryReason+"; "+lastRecoveryMs+" ms"));
                return true;
            }catch(Exception|LinkageError failure){
                retireDns();if(!closePeers())cleanupFailed=true;
                if(protectedUnderlayTrials()){
                    underlayCooldown.put(id(next),SystemClock.elapsedRealtime()+NativeUnderlayPolicy.FAILED_TRIAL_COOLDOWN_MS);
                    trialStatus="Failed "+physicalLabel(next)+"; candidate cooled down";
                    Log.i(TAG,"UNDERLAY TRIAL — not verified; candidate cooled down for 120 seconds");
                }
                if(cleanupFailed)return false;
                report(stats("RECOVERING — attempt refused; forwarding remains disabled; "+(failure instanceof NativePeerProfiles.Rejected?((NativePeerProfiles.Rejected)failure).code:failure.getClass().getSimpleName())));
                if(failure instanceof InterruptedException)throw (InterruptedException)failure;
            }
        }
        return false;
    }
    private synchronized Network vpnNetwork(){
        // Persistent startup alone owns initial pinning. Diagnostic readers
        // cannot accidentally pin the pre-lockdown network agent.
        if(persistentSession&&captureNetwork==null)return null;
        return observeVpnNetwork(true);
    }
    private synchronized Network observeVpnNetwork(boolean pin){
        if(tun==null||captureLossLatched||revoked)return null;
        Network found=null;
        for(Network n:cm().getAllNetworks()){
            if(captureNetwork!=null&&!captureNetwork.equals(n))continue;
            NetworkCapabilities c=cm().getNetworkCapabilities(n);if(c==null||!c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
            // API 30+ exposes the owner to the owning VPN. Refuse a known foreign
            // owner; older/redacted observations still require the exact pinned handle.
            if(Build.VERSION.SDK_INT>=30&&c.getOwnerUid()>=0&&c.getOwnerUid()!=android.os.Process.myUid())continue;
            LinkProperties lp=cm().getLinkProperties(n);
            if(lp!=null)for(LinkAddress a:lp.getLinkAddresses())if(a.getPrefixLength()==32&&"10.253.0.1".equals(a.getAddress().getHostAddress())){
                if(found!=null&&!found.equals(n))return null;
                found=n;break;
            }
        }
        if(pin){if(found!=null&&captureNetwork==null)captureNetwork=found;}
        return found;
    }
    private boolean awaitInitialLockdownCapture()throws InterruptedException{
        NativeInitialCaptureGate gate=new NativeInitialCaptureGate();
        long until=SystemClock.elapsedRealtime()+20000;
        while(!stopping&&!revoked&&SystemClock.elapsedRealtime()<until){
            discardCaptured();
            // Never treat a pre-lockdown observation as the initial pin.
            // No endpoint resolution, peer sockets, or forwarding yet.
            Network candidate=observeVpnNetwork(false);
            boolean authorized=lockdownActive()&&VpnService.prepare(this)==null;
            if(gate.observe(SystemClock.elapsedRealtime(),
                    candidate==null?0L:candidate.getNetworkHandle(),authorized)){
                synchronized(this){
                    if(!stopping&&!revoked&&!captureLossLatched&&captureNetwork==null
                            &&lockdownActive()&&VpnService.prepare(this)==null
                            &&candidate!=null&&candidate.equals(observeVpnNetwork(false))){
                        captureNetwork=candidate;
                        return startupCaptureIntact();
                    }
                }
                gate.reset();
            }
            publishMetrics("STARTING");Thread.sleep(100);
        }
        return false;
    }
    private ParcelFileDescriptor establishCapture(boolean home,String homeCidr,String[] apps)throws Exception{
            Builder builder=new Builder().setSession(allApps?"Wonhee all-app preview":"Wonhee selected apps").setMtu(1280).setBlocking(false)
                .addAddress("10.253.0.1",32).addRoute("0.0.0.0",0)
                .addAddress("fd00:776f:6e68:6565::1",128).addRoute("::",0)
                .addDnsServer("1.1.1.1").setUnderlyingNetworks(new Network[]{underlay});
            // Capture the service UID as well for VPN Network visibility; no
            // ordinary service-owned flows are admitted by the UID ledger.
            if(!allApps)builder.addAllowedApplication(getPackageName());
            if(home)for(String range:NativeHomeRoutes.normalize(homeCidr).split(",")){
                String[] parts=range.split("/",-1);builder.addRoute(parts[0],Integer.parseInt(parts[1]));
            }
            if(!allApps)for(String app:apps)builder.addAllowedApplication(app);
            ParcelFileDescriptor fd=builder.establish();if(fd==null)throw new IllegalStateException();return fd;

    }
    private boolean startupCaptureIntact(){
        return persistentSession?captureIntact()&&lockdownActive():noVpn();
    }
    private void run(Intent intent){
        String stage="preflight";boolean captured=false;
        lanStartStatus="Off · not requested";
        try{
            // Explicit saved retry must not establish capture without both OS switches.
            // OS-initiated starts retain their existing bounded verification path.
            if(manualRetry&&!lockdownActive())throw new NativePeerProfiles.Rejected("LOCKDOWN_SWITCHES_NOT_ENABLED");
            // Production is Standard-only, including old saved lockdown snapshots.
            // Never silently reinterpret an Enhanced configuration as Standard.
            if(intent.getBooleanExtra("rootEgressGuard",false)||intent.getBooleanExtra("strictIpGuard",false)
                ||intent.getBooleanExtra("validationCompat",false)||intent.getBooleanExtra("rootLocalDiscovery",false))
                throw new NativePeerProfiles.Rejected("EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD");
            if(persistentSession&&!NativeLockdownSnapshot.eligible(intent))throw new NativePeerProfiles.Rejected("LOCKDOWN_CONFIG_REQUIRED");
            standardPersistent=persistentSession&&NativeLockdownSnapshot.standard(intent);
            if(NativeEgressGuard.pending(this))throw new NativePeerProfiles.Rejected("EGRESS_JOURNAL_PENDING_RECOVER_OFFLINE");
            boolean rootGuard=intent.getBooleanExtra("rootEgressGuard",false);
            boolean validationCompat=intent.getBooleanExtra("validationCompat",false);
            boolean strictIp=intent.getBooleanExtra("strictIpGuard",false);
            if(strictIp&&(!rootGuard||validationCompat||intent.getBooleanExtra("rootLocalDiscovery",false)))throw new NativePeerProfiles.Rejected("STRICT_IP_REQUIRES_GUARD_NO_BRIDGE_NO_DISCOVERY");
            if(validationCompat&&(!rootGuard||intent.getIntExtra("dnsStrategy",0)!=NativeAppRoutingPolicy.DNS_STRICT))throw new NativePeerProfiles.Rejected("VALIDATION_REQUIRES_ROOT_GUARD_AND_STRICT_DNS");
            if(rootGuard&&!intent.getBooleanExtra("allApps",false))throw new NativePeerProfiles.Rejected("EGRESS_REQUIRES_ALL_APP_CAPTURE");
            if(Build.VERSION.SDK_INT<29){stage="preflight/API_UNSUPPORTED";throw new IllegalStateException();}
            if(!dnsOff()){stage="preflight/PRIVATE_DNS_NOT_OFF";throw new IllegalStateException();}
            if(VpnService.prepare(this)!=null){stage="preflight/VPN_PERMISSION_REQUIRED";throw new IllegalStateException();}
            if(!RootlessNativeBridge.available()){stage="preflight/NATIVE_LIBRARY_LOAD_FAILED";throw new IllegalStateException();}
            autoRecovery=intent.getBooleanExtra("autoRecovery",true);
            networkPreference=intent.getIntExtra("networkPreference",NativeUnderlayPolicy.WIFI_FIRST);
            if(!NativeUnderlayPolicy.valid(networkPreference)){networkPreference=NativeUnderlayPolicy.WIFI_FIRST;throw new IllegalArgumentException();}
            watchNetworks();
            underlay=initialNetwork();
            if(persistentSession){
                long waitUntil=SystemClock.elapsedRealtime()+60000;
                while(underlay==null&&!stopping&&noVpn()&&SystemClock.elapsedRealtime()<waitUntil){
                    publishMetrics("STARTING");Thread.sleep(500);underlay=initialNetwork();
                }
                if(stopping)return;
            }
            if(underlay==null){stage=noVpn()?"preflight/NO_ELIGIBLE_PHYSICAL_NETWORK (check connectivity or firewall)":"preflight/EXISTING_VPN_ACTIVE";throw new IllegalStateException();}
            boolean home=intent.getBooleanExtra("home",false);
            boolean single=intent.getBooleanExtra("singleExit",false);
            int requestedCount=NativeRoutingSafety.peerCount(single,home,rootGuard);
            String homeCidr=home?intent.getStringExtra("homeCidr"):"";sessionHomeCidr=homeCidr;
            stage="preflight/home-route";
            if(home)NativePeerProfiles.requireSavedHomeRoute(this,homeCidr);
            String homeDns=intent.getStringExtra("homeDnsHosts");if(homeDns==null)homeDns="";
            if(!home&&!homeDns.isEmpty())throw new NativePeerProfiles.Rejected("HOME_DNS_NOT_AUTHORIZED");
            homeDnsHosts=NativePeerProfiles.requireSavedHomeDns(this,homeCidr,homeDns);
            policy=NativeAppRoutingPolicy.forHomeRanges(home?homeCidr:null,intent.getIntExtra("default",0),intent.getIntArrayExtra("categories"),intent.getIntArrayExtra("protocols"),requestedCount);
            String lanRanges=intent.getStringExtra("localLanRanges");
            boolean rememberedLan=intent.getBooleanExtra("localLanTrusted",false);
            // Only the explicit launch path attaches this opt-in. It is never
            // included in a persistent snapshot or system-started session.
            if(lanForegroundRecognition&&!persistentSession&&!rootGuard&&intent.getBooleanExtra("allApps",false)
                &&START.equals(intent.getAction())&&intent.getBooleanExtra("localLanAutoRestore",false)
                &&!isAlwaysOn()&&!isLockdownEnabled())lanSavedToken=NativeTrustedLan.authorizationToken(this);
            NativeLocalLanLink lanLink=null;
            NativeLocalLanPolicy.Scope lanScope=null;
            String uiLanReason=intent.getStringExtra("localLanRestoreReason");
            if((lanRanges==null||lanRanges.isEmpty())&&uiLanReason!=null&&!uiLanReason.isEmpty())
                lanReceipt("Not enabled · Connect: "+uiLanReason);
            if(lanRanges!=null&&!lanRanges.isEmpty()){
                lanReceipt("Checking approved Wi-Fi");
                // The live service, not Activity Settings.Secure hints, owns
                // this gate. A remembered grant must never block VPN-only use.
                if(persistentSession||rootGuard||isAlwaysOn()||isLockdownEnabled()||!intent.getBooleanExtra("allApps",false)){
                    if(!rememberedLan)throw new NativePeerProfiles.Rejected("LAN_MANUAL_STANDARD_ONLY");
                    lanReceipt("Not enabled · service requires manual Standard all-app mode and both Android VPN switches off");
                    lanRanges=null;
                }
            }
            if(lanRanges!=null&&!lanRanges.isEmpty()){
                lanLink=NativeLocalLanLink.read(cm(),underlay);
                boolean linkMatches=lanLink!=null&&lanLink.network.getNetworkHandle()==intent.getLongExtra("localLanNetwork",0)
                    &&lanLink.ranges.equals(intent.getStringExtra("localLanConnected"))
                    &&lanLink.local.equals(intent.getStringExtra("localLanAddress"))
                    &&lanLink.iface.equals(intent.getStringExtra("localLanInterface"));
                if(!linkMatches){
                    if(!rememberedLan)throw new NativePeerProfiles.Rejected("LAN_LINK_CHANGED");
                    lanLink=null;lanReceipt("Not enabled · selected physical network differs from approved Wi-Fi");Log.i(TAG,"LAN TRUST — selected underlay differs; continuing without LAN");
                }
                if(lanLink!=null){
                    try{lanScope=new NativeLocalLanPolicy.Scope(lanLink.network.getNetworkHandle(),1,lanRanges,lanLink.ranges,homeCidr);}
                    catch(IllegalArgumentException e){
                        if(!rememberedLan)throw new NativePeerProfiles.Rejected("LAN_SCOPE_REFUSED");
                        lanLink=null;lanScope=null;lanReceipt("Not enabled · connected range or Home overlap refused");Log.i(TAG,"LAN TRUST — scope refused; continuing without LAN");
                    }
                }
                if(rememberedLan&&lanLink!=null){
                    String refusal=NativeTrustedLan.refusal(this,lanLink,lanRanges);
                    if(refusal!=null){lanLink=null;lanScope=null;lanReceipt("Not enabled · service preflight: "+refusal);}
                }
            }
            stage="protection-config/DNS_SELECTION";
            dnsStrategy=intent.getIntExtra("dnsStrategy",0);
            dnsProvider=intent.getIntExtra("dnsProvider",0);dnsRole=intent.getIntExtra("dnsRole",0);dnsMode=intent.getIntExtra("dnsMode",0);dnsAlternate=intent.getIntExtra("dnsAlternate",0);
            if(dnsStrategy<0||dnsStrategy>2||!NativeDnsTransportPolicy.supports(dnsProvider,dnsMode)||dnsRole<0||dnsRole>=Math.min(2,requestedCount)||dnsAlternate<0||dnsAlternate>1)throw new IllegalArgumentException();
            blockExternal853=intent.getBooleanExtra("blockExternal853",true);
            stage="protection-config/HOSTS";
            heapReceipt("HOSTS_BEFORE");
            if(intent.getBooleanExtra("hostsEnabled",false)){
                RootBlocklistStore.Snapshot snapshot=RootBlocklistStore.current(getFilesDir());
                if(snapshot==null)throw new IllegalStateException("missing hosts snapshot");
                blocklist=Collections.unmodifiableSet(new HashSet<>(snapshot.domains));
            }
            heapReceipt("HOSTS_AFTER");
            stage="app-config";
            allApps=intent.getBooleanExtra("allApps",false);
            String[] apps=intent.getStringArrayExtra("apps");int[] categories=intent.getIntArrayExtra("appCategories"),roles=intent.getIntArrayExtra("appRoles");
            if(apps==null||(!allApps&&apps.length<1)||apps.length>512||categories==null||roles==null||apps.length!=categories.length||apps.length!=roles.length)throw new NativePeerProfiles.Rejected("INVALID_APP_RULE_ARRAYS_OR_LIMIT");
            Set<String> selected=new HashSet<>(Arrays.asList(apps));
            if(selected.size()!=apps.length||selected.contains(getPackageName()))throw new NativePeerProfiles.Rejected("DUPLICATE_OR_SELF_APP_RULE");
            PackageManager pm=getPackageManager();
            for(int i=0;i<apps.length;i++){
                if(!AppUseCategories.validPackageName(apps[i]))throw new NativePeerProfiles.Rejected("INVALID_PACKAGE_RULE");
                NativeAppRoutingPolicy.App assignment=new NativeAppRoutingPolicy.App(categories[i],roles[i]);
                packageRules.put(apps[i],assignment);
            }
            if(!allApps)for(String app:apps){
                int uid=pm.getApplicationInfo(app,0).uid;
                String[] shared=pm.getPackagesForUid(uid);
                if(uid<10000||uid==android.os.Process.myUid()||shared==null||shared.length==0||shared.length>512)throw new NativePeerProfiles.Rejected("SELECTED_UID_UNSUPPORTED_USE_ALL_APP_MODE");
                NativeAppRoutingPolicy.App assignment=packageRules.get(app);
                for(String member:shared){
                    if(!selected.contains(member)||pm.getApplicationInfo(member,0).uid!=uid||!assignment.same(packageRules.get(member)))
                        throw new NativePeerProfiles.Rejected("SHARED_UID_REQUIRES_ALL_MEMBERS_SAME_RULE_OR_ALL_APP_MODE");
                }
                owners.put(uid,assignment);
            }
            Log.i(TAG,"PREFLIGHT — "+(allApps?"all-app capture; explicit rules=":"selected-app capture; packages=")+apps.length+"; validated UID groups="+owners.size()+"; bootstrap="+intent.getIntExtra("bootstrapOption",0));
            if(persistentSession){
                // Android 16 checks running VPN ownership before answering the
                // public Always-on/lockdown queries. Establish full capture
                // with NO forwarding, then prove both flags before any socket,
                // bootstrap DNS, or root journal cleanup.
                stage="lockdown-held-capture";
                if(stopping||!noVpn()||VpnService.prepare(this)!=null)throw new NativePeerProfiles.Rejected("LOCKDOWN_CAPTURE_REFUSED");
                tun=establishCapture(home,homeCidr,apps);captured=true;qualificationEvent("TUN_ESTABLISHED_PERSISTENT");
                report("STARTING — all-app capture held; verifying Android lockdown");
                boolean initialProof=awaitInitialLockdownCapture();
                if(stopping)return;
                if(!initialProof)throw new NativePeerProfiles.Rejected("LOCKDOWN_NOT_CONFIRMED_AFTER_CAPTURE");
                if(!startupCaptureIntact())throw new NativePeerProfiles.Rejected("LOCKDOWN_NOT_CONFIRMED_AFTER_CAPTURE");
                Log.i(TAG,"LOCKDOWN — held capture established; Always-on and lockdown confirmed");
            }
            if(standardPersistent&&NativeEgressGuard.pending(this))throw new NativePeerProfiles.Rejected("EGRESS_JOURNAL_PENDING_RECOVER_OFFLINE");
            stage="bootstrap";
            qualificationEvent("ENDPOINT_BOOTSTRAP_BEGIN");
            if(persistentSession&&!startupCaptureIntact())throw new NativePeerProfiles.Rejected("LOCKDOWN_CHANGED");
            String[] addresses=new String[3],configs=null;
            NativeEndpointBootstrap resolver=new NativeEndpointBootstrap(this,underlay,intent.getIntExtra("bootstrapOption",0));bootstrap=resolver;
            try{
                configs=NativePeerProfiles.prepare(this,home,intent.getStringArrayExtra("overrides"),addresses,resolver,false,single,homeCidr,homeDns);
                if(home)NativePeerProfiles.requireHomeRoute(configs[2],homeCidr);
                report(resolver.summary());
                if(stopping||!dnsOff()||!startupLinkUsable(underlay)||!startupCaptureIntact())throw new IllegalStateException();
                // Immutable session snapshot: recovery cannot silently load a newly
                // imported profile or change a resolved endpoint. No disk persistence.
                sessionConfigs=configs.clone();sessionAddresses=addresses.clone();
                stage="route-scope-preflight";
                for(int i=0;i<sessionConfigs.length;i++){
                    int code=RootlessNativeBridge.validateRouteScope(NativePeerProfiles.IDS[i],sessionConfigs[i],sessionAddresses[i],i==2?sessionHomeCidr:"");
                    if(code!=1)throw new NativePeerProfiles.Rejected(NativePeerProfiles.SLOTS[i]+"/"+nativeStartupReason(code)+" (code "+code+")");
                }
                stage="native-registration";
                createPeers();
            }finally{resolver.close();bootstrap=null;qualificationEvent("ENDPOINT_BOOTSTRAP_END");if(configs!=null)Arrays.fill(configs,null);}
            stage="handshakes";
            long deadline=SystemClock.elapsedRealtime()+60000;
            while(!stopping){
                if(!dnsOff())throw new NativePeerProfiles.Rejected("PRIVATE_DNS_CHANGED");
                if(!startupLinkUsable(underlay))throw new NativePeerProfiles.Rejected("UNDERLAY_NOT_VALIDATED");
                if(persistentSession&&!lockdownActive())throw new NativePeerProfiles.Rejected("LOCKDOWN_CHANGED");
                if(!startupCaptureIntact())throw new NativePeerProfiles.Rejected("VPN_CAPTURE_OR_LOCKDOWN_CHANGED");
                if(!protectedSockets())throw new NativePeerProfiles.Rejected("PEER_SOCKET_PROTECTION_FAILED");
                if(captured)discardCaptured();
                if(ready())break;
                if(SystemClock.elapsedRealtime()>=deadline){
                    if(internetReady())break; // Home stays captured and denied until verified.
                    throw new NativePeerProfiles.Rejected("PEER_HANDSHAKE_TIMEOUT");
                }
                Thread.sleep(250);
            }
            if(stopping)return;
            stage="establish";
            if(persistentSession&&!lockdownActive())throw new NativePeerProfiles.Rejected("LOCKDOWN_CHANGED");
            if(!captured){tun=establishCapture(home,homeCidr,apps);captured=true;qualificationEvent("TUN_ESTABLISHED_MANUAL");}
            stage="vpn-visible";
            long visibleUntil=SystemClock.elapsedRealtime()+8000;
            while(!stopping&&!ownNetwork()){if(SystemClock.elapsedRealtime()>visibleUntil)throw new IllegalStateException();Thread.sleep(50);}
            if(stopping)return;
            stage="dns-relay";
            newRelay();
            if(lanLink!=null){
                final Network approved=lanLink.network;
                if(!callbacksRegistered||!lanLink.same(NativeLocalLanLink.read(cm(),approved))||!localLanLive(approved)){
                    if(!rememberedLan)throw new NativePeerProfiles.Rejected("LAN_LINK_CHANGED");
                    lanReceipt("Not enabled · post-capture "+(!callbacksRegistered?"network observer unavailable":!lanLink.same(NativeLocalLanLink.read(cm(),approved))?"Wi-Fi link changed":"live protection check failed"));
                }else{
                    String refusal=rememberedLan?NativeTrustedLan.refusal(this,lanLink,lanRanges):null;
                    if(refusal!=null)lanReceipt("Not enabled · post-capture: "+refusal);
                    else{
                        localLan=new NativeLocalLanRelay(this,lanLink,lanScope,policy,()->localLanLive(approved),()->localLanFast(approved));
                        localLan.startVerifier();
                        lanReceipt("Relay created · awaiting live verification");
                    }
                }
            }
            lastVerifiedUnderlay=physicalLabel(underlay);lastAndroidValidated=usable(underlay);
            heapReceipt("FORWARDING_BEGIN");
            stage="forwarding";qualificationEvent("FORWARDING_BEGIN");report("ACTIVE — "+(homeUnavailable()?2:count)+" verified peers; "+(allApps?"all-app preview":apps.length+" selected apps")+"; configured "+NativeDnsTransportPolicy.LABELS[dnsMode]+" · "+dnsRouteLabel()+"; hosts="+blocklist.size()+"; IPv6 blocked");
            long nextReport=0,nextHealth=0,lastPacketWork=SystemClock.elapsedRealtime();
            while(!stopping){
                long now=SystemClock.elapsedRealtime();
                if(captureLossLatched){stage="vpn-capture-lost";qualificationEvent("CAPTURE_PROOF_LOST");throw new IllegalStateException();}
                if(persistentSession&&!lockdownActive()){stage="android-lockdown-changed";throw new IllegalStateException();}
                if(standardPersistent&&!standardLockdownProof()){stage="standard-lockdown-proof-lost";throw new IllegalStateException();}
                String reason=null;Network requestedMigration=null;
                if(now>=nextHealth||networkDirty.getAndSet(false)){
                    if(!dnsOff()){stage="private-dns-changed";throw new IllegalStateException();}
                    if(!captureIntact()){captureLossLatched=true;stage="vpn-capture-lost";qualificationEvent("CAPTURE_PROOF_LOST");throw new IllegalStateException();}
                    boolean androidValidated=usable(underlay);
                    ready();
                    boolean socketProof=protectedSockets();
                    boolean peerReady=socketProof&&NativeRoutingSafety.anyInternetReady(count,peerAge);
                    if(androidValidated!=lastAndroidValidated){
                        if(!androidValidated)validationLosses++;
                        Log.i(TAG,"UNDERLAY VALIDATION — "+(androidValidated?"Android validated":"Android validation lost")
                            +"; link eligible="+eligibleLink(underlay)+"; recent peer proof="+peerReady);
                        lastAndroidValidated=androidValidated;
                    }
                    if(!sessionUsable(underlay))reason="physical-underlay-lost";
                    else if(!socketProof||(!internetReady()&&(!autoRecovery||!peerReady)))reason="peer-health";
                    else if(autoRecovery&&internetReady()&&!roleRetry[0].pending&&!roleRetry[1].pending){
                        Network candidate=migrationCandidate(peerReady);
                        NetworkCapabilities target=candidate==null?null:cm().getNetworkCapabilities(candidate);
                        boolean targetWifi=target!=null&&target.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
                        long settle=NativeUnderlayPolicy.migrationSettle(false,androidValidated,targetWifi,usable(candidate));
                        if(migration.due(id(underlay),id(candidate),now,settle)){reason="preferred-network-migration";requestedMigration=candidate;}
                    }else migration.reset();
                    nextHealth=now+1000;
                }
                if(guardTest){stage="controlled-guard-test";throw new IllegalStateException();}
                int request=isolationRequest.getAndSet(-2);
                if(request==-1||(isolationRole>=0&&now>=isolationUntil)){
                    isolationRole=-1;isolationUntil=0;Log.i(TAG,"ISOLATION TEST — ended; normal assigned routes restored");
                }
                if(request>=0){
                    if(NativeRoutingSafety.isolationAllowed(request,count,dnsRole,dnsStrategy!=NativeAppRoutingPolicy.DNS_GLOBAL)){
                        isolationRole=request;isolationUntil=now+NativeRoutingSafety.ISOLATION_MS;
                        Log.i(TAG,"ISOLATION TEST — holding "+NativePeerProfiles.SLOTS[request]+" for 90 seconds; no reroute");
                    }else Log.i(TAG,"ISOLATION TEST — refused: inactive slot or configured DNS exit");
                }
                if(recoveryTest||reason!=null){
                    stage=recoveryTest?"controlled-recovery-test":reason;recoveryTest=false;
                    // Recovery does not cancel an isolation test. The original
                    // elapsedRealtime deadline remains authoritative in pump().
                    lastRecoveryReason=stage;recoveryStarted=SystemClock.elapsedRealtime();recoveryFrom=underlay;
                    recoveryRequested=stage.equals("preferred-network-migration")?requestedMigration:recoveryFrom;
                    migration.reset();
                    qualificationEvent("RECOVERY_HOLD_BEGIN");report(stats("RECOVERING — "+stage+"; stopping forwarding"));
                    retireDns();if(!closePeers())cleanupFailed=true;ledger.entries.clear();
                    if(!recover())throw new IllegalStateException("recovery unavailable");
                    stage="forwarding";qualificationEvent("RECOVERY_FORWARDING_RESUMED");nextHealth=0;nextReport=0;continue;
                }
                int roleRequest=roleRecoveryRequest.getAndSet(-1);
                if(autoRecovery&&roleRequest>=0&&roleRequest<count){
                    if(roleRetry[roleRequest].pending&&!roleRetry[roleRequest].canAttempt()&&handles[roleRequest]==0)roleRetry[roleRequest].reset();
                    beginRoleRecovery(roleRequest,now);
                }
                boolean roleWork=false;for(int i=0;i<count;i++)if(roleRetry[i].pending||peerAge[i]<0){roleWork=true;break;}
                if(autoRecovery&&roleWork&&sessionUsable(underlay)&&protectedSockets())advanceRoleRecovery(now);
                if(dnsTest.getAndSet(false))runDnsTests(false,now);
                if(functionalTest.getAndSet(false))runDnsTests(true,now);
                webTest.set(false); // retired root-only web probe
                if(localLan!=null&&!localLan.closed()&&!localLanFast(localLan.link.network))localLan.close("session protection changed");
                restoreRememberedLan(now);
                if(pump(now))lastPacketWork=SystemClock.elapsedRealtime();
                // Prime configured encrypted relays after the pump is running;
                // skip any held role and never use the physical resolver.
                if(startupProbePending){startupProbePending=false;runDnsTests(false,now);}
                for(NativeProtectedDnsRelay r:dnsRelays)if(r!=null&&roleReady(r.role)&&!NativeRoutingSafety.held(r.role,isolationRole,now,isolationUntil))r.retryUnhealthyProbe(now);
                if(now>=nextReport){report(stats("ACTIVE"));nextReport=now+2000;}
                // Keep existing cadence for persistent protection and
                // active traffic; only manual Standard idles back to 8 ms.
                Thread.sleep(!persistentSession&&SystemClock.elapsedRealtime()-lastPacketWork>=50?8:2);
            }
        }catch(Exception|LinkageError failure){
            if(!stopping){
                String why=failure instanceof NativePeerProfiles.Rejected?((NativePeerProfiles.Rejected)failure).code:failure.getClass().getSimpleName();
                if(captured){
                    qualificationEvent("FAILURE_HOLD_REQUESTED");
                    final String blockedReason="BLOCKED — "+stage+"/"+why+"; captured apps held in TUN until Stop";
                    final String lostReason="CAPTURE LOST — VPN capture unconfirmed ("+stage+"/"+why+"); blocking cannot be guaranteed; press Stop";
                    // Publish loss before potentially slow DNS/peer teardown. A
                    // later visible network is not evidence of uninterrupted capture.
                    if(!captureIntact()){captureLossLatched=true;retireLocalLan();report(lostReason);}
                    retireDns();
                    if(!closePeers())cleanupFailed=true;
                    if(!captureIntact())captureLossLatched=true;
                    report(stats(captureLossLatched?lostReason:blockedReason));
                    // Keep the default routes in the established VPN; discard rather
                    // than silently release selected applications to direct Internet.
                    long nextBlockedReport=0;
                    while(!stopping){
                        long now=SystemClock.elapsedRealtime();if(now>=nextBlockedReport){
                            if(!captureIntact())captureLossLatched=true;
                            if(captureLossLatched)report(lostReason);
                            else report(stats(blockedReason));
                            nextBlockedReport=now+2000;
                        }
                        discardCaptured();
                        try{Thread.sleep(10);}catch(InterruptedException ignored){}
                    }
                }else report("NOT STARTED — "+stage+"/"+why+"; apps were not captured"+
                    ("PEER_HANDSHAKE_TIMEOUT".equals(why)?"; peers: "+peerEvidence:""));
            }
        }finally{
            // A stop wakes the forwarding loop, not the cleanup commands.
            // Later Android lifecycle callbacks must not interrupt teardown.
            synchronized(stopSignalLock){teardownStarted=true;Thread.interrupted();}
            if(explicitStop&&!revoked)report("STOPPING — closing tunnel sessions");
            unwatchNetworks();
            Log.i(TAG,"STOP CLEANUP — retiring LAN and DNS");
            retireDns();
            Log.i(TAG,"STOP CLEANUP — LAN and DNS retired");
            blocklist=Collections.emptySet();
            heapReceipt("AFTER_RELAY_RETIRE");
            if(sessionConfigs!=null)Arrays.fill(sessionConfigs,null);
            if(sessionAddresses!=null)Arrays.fill(sessionAddresses,null);
            boolean ok=closePeers()&&!cleanupFailed;
            Log.i(TAG,"STOP CLEANUP — peer close complete; cleanup="+ok);
            if(tun!=null){qualificationEvent("TUN_RELEASE_BEGIN");try{tun.close();qualificationEvent("TUN_RELEASE_RETURNED");}catch(Exception e){ok=false;qualificationEvent("TUN_RELEASE_ERROR");}tun=null;}
            Log.i(TAG,"STOP CLEANUP — TUN descriptor released; cleanup="+ok);
            if(stopping||captured){
                String end=revoked?"CAPTURE LOST — Android revoked VPN; protection unconfirmed":
                    ok?(lockdownActive()?"STOPPED — TUN closed; Android lockdown still configured":"STOPPED — peer sessions released; TUN closed; normal networking resumes"):
                    NativeEgressGuard.pending(this)?"STOPPED — owned guard journal retained; inspect/recover offline; protection unconfirmed":"STOPPED — cleanup unconfirmed";
                report(stats(end));
            }
            serviceRunning=false;if(currentService==this)currentService=null;
            stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();
        }
    }
    private boolean protectedSockets(){long[] p=RootlessNativeBridge.protectionStats();return p!=null&&p.length>=2&&p[0]==expectedProtected&&p[1]==0;}
    private boolean ready(){
        long now=System.currentTimeMillis()/1000L;
        String missing=null;
        StringBuilder evidence=new StringBuilder();
        for(int i=0;i<count;i++){
            if(i>0)evidence.append("; ");
            evidence.append(NativePeerProfiles.SLOTS[i]).append('=');
            long[] s=RootlessNativeBridge.peerStats(handles[i]);
            if(s==null||s.length<3||s[0]<=0||s[1]<=0||s[2]<=0||now-s[0]>240||now-s[0]<-5){
                peerAge[i]=-1;peerRx[i]=0;peerTx[i]=0;
                if(missing==null)missing=NativePeerProfiles.SLOTS[i];
                evidence.append("unverified");continue;
            }
            peerAge[i]=Math.max(0,now-s[0]);peerRx[i]=s[1];peerTx[i]=s[2];
            evidence.append("verified (").append(peerAge[i]).append(" s)");
        }
        if(homeUnavailable())ledger.entries.entrySet().removeIf(e->e.getValue().role==NativeAppRoutingPolicy.HOME);
        peerEvidence=evidence.toString();
        return missing==null;
    }
    // Resolve a reported UID, never infer an owner from a packet or default-route an unknown UID.
    private boolean resolveOwner(int uid){
        if(uid<0||uid==android.os.Process.myUid())return false;
        if(!allApps)return owners.containsKey(uid);
        PackageManager pm=getPackageManager();
        String[] pkgs=pm.getPackagesForUid(uid);
        if(pkgs==null||pkgs.length==0||pkgs.length>512){owners.remove(uid);return false;}
        NativeAppRoutingPolicy.App common=null;
        for(String pkg:pkgs){
            NativeAppRoutingPolicy.App a=packageRules.get(pkg);
            try{
                android.content.pm.ApplicationInfo info=pm.getApplicationInfo(pkg,0);
                if(info.uid!=uid){owners.remove(uid);return false;}
                if(a==null)a=new NativeAppRoutingPolicy.App(NativeAppCategorySuggestions.suggest(pkg,info.category,(info.flags&android.content.pm.ApplicationInfo.FLAG_SYSTEM)!=0),NativeAppRoutingPolicy.INHERIT);
            }catch(Exception e){owners.remove(uid);return false;}
            if(common!=null&&!common.same(a)){owners.remove(uid);return false;}
            common=a;
        }
        if(owners.size()>=8192&&!owners.containsKey(uid))return false;
        owners.put(uid,common);return true;
    }
    private int uid(NativeAppRoutingPolicy.Key key){
        try{
            InetAddress local=InetAddress.getByAddress(new byte[]{10,(byte)253,0,1});
            int r=key.remote;
            InetAddress remote=InetAddress.getByAddress(new byte[]{(byte)(r>>>24),(byte)(r>>>16),(byte)(r>>>8),(byte)r});
            int uid=cm().getConnectionOwnerUid(key.proto,new InetSocketAddress(local,key.localPort),new InetSocketAddress(remote,key.remotePort));
            if(uid==android.os.Process.myUid()){
                int functional=functionalOwner(key);if(functional!=-1)return functional;
                return relayForSocket(key)!=null?RELAY_UID:-1;
            }
            // Android's shared system resolver is not proof of originating app.
            if(dnsStrategy!=NativeAppRoutingPolicy.DNS_GLOBAL&&key.fixedDns()&&uid<10000)return UNKNOWN_DNS;
            if(resolveOwner(uid))return uid;
            // Android resolver may own the DNS socket rather than selected app.
            // Only the fixed in-tunnel DNS server has a resolver exception.
            if(key.fixedDns()&&(uid<0||uid<10000))return UNKNOWN_DNS;
        }catch(Exception ignored){}
        return -1;
    }
    private boolean pump(long now)throws Exception{
        if(captureLossLatched||revoked||stopping)return false;
        if(persistentSession&&!lockdownActive())return false;
        if(standardPersistent&&!standardLockdownProof())return false;
        boolean work=false;
        ledger.sweep(now);dnsLedger.sweep(now);
        for(int k=0;k<64;k++){
            int n;try{n=Os.read(tun.getFileDescriptor(),buffer,0,buffer.length);}catch(ErrnoException e){if(e.errno==OsConstants.EAGAIN)break;throw e;}
            if(n<=0)throw new IllegalStateException();
            work=true;
            // Parse only the bytes returned by read; stale buffer tail is not
            // packet data. Dropped packets never need an owned byte array.
            NativeAppRoutingPolicy.Key key=NativeAppRoutingPolicy.key(buffer,n,false);
            if(key==null){unsupported++;if((buffer[0]&0xf0)==0x60)ipv6Drops++;else{otherUnsupported++;if((buffer[0]&0xf0)==0x40&&n>=20){int proto=buffer[9]&255;if(proto==6||proto==17)unsupportedIpv4TcpUdp++;else unsupportedIpv4Other++;}else unsupportedVersion++;}continue;}
            byte[] p=Arrays.copyOf(buffer,n);
            boolean syn=NativeAppRoutingPolicy.syn(p);
            NativeLocalLanRelay lan=localLan;
            if(lan!=null&&NativeAppRoutingPolicy.privateIp(key.remote)&&!policy.homeContains(key.remote)){
                // Same TCP ownership rule as the existing tunnel ledger: only
                // an existing exact tuple may reuse its verified UID; every
                // SYN and every UDP datagram receives a fresh Android lookup.
                int owner=key.proto==6&&!syn?lan.tcpOwner(key,now):-1;
                if(owner<0&&(syn||key.proto==17)){long at=SystemClock.elapsedRealtimeNanos();owner=uid(key);lan.recordOwnerLookup(SystemClock.elapsedRealtimeNanos()-at);}
                if(!lan.submit(p,key,owner,owners.get(owner),now))policyDrop++;
                continue; // never fall through to an Internet exit or Home
            }
            NativeAppRoutingPolicy.Owner prior=(key.fixedDns()?dnsLedger:ledger).get(key,now);
            int owner=prior!=null&&key.proto==6&&!syn?prior.uid:uid(key);
            if(owner==-1){unknown++;if(key.proto==6)unknownTcp++;else if(key.proto==17)unknownUdp++;if(key.fixedDns())unknownDns++;continue;}
            if(key.remotePort==53&&!key.fixedDns()&&policy.homeDnsExit(key,owners.get(owner),homeDnsHosts)!=NativeAppRoutingPolicy.HOME){dnsFirewallDrops++;continue;}
            if(key.remotePort==53&&key.fixedDns()){
                if(owner==UNKNOWN_DNS)dnsUnattributed++;
                int route=owner==FUNCTIONAL_A?0:owner==FUNCTIONAL_B?1:policy.dnsExit(key,owners.get(owner),owner==UNKNOWN_DNS,dnsStrategy,dnsRole);
                if(route<0||route>1||dnsRelays[route]==null){
                    if(owner==UNKNOWN_DNS)dnsUnattributedDropped++;
                    dnsFirewallDrops++;continue;
                }
                if(!roleReady(route)){unavailableOut++;continue;}
                if(NativeRoutingSafety.held(route,isolationRole,now,isolationUntil)){dnsIsolationDropped++;continue;}
                if(dnsLedger.admit(key,syn,owner,route,now)==null){dnsReplyRejected++;continue;}
                NativeProtectedDnsRelay dnsRelay=dnsRelays[route];
                if(key.proto==17){dnsRelay.submit(p);continue;}
                if(key.proto==6&&dnsRelay.feedTcp(p))continue;
                dnsFirewallDrops++;continue;
            }
            if(owner!=RELAY_UID&&key.remotePort==853&&blockExternal853){dnsFirewallDrops++;continue;}
            NativeProtectedDnsRelay dnsRelay=owner==RELAY_UID?relayForSocket(key):null;
            int role=key.remotePort==53?policy.homeDnsExit(key,owners.get(owner),homeDnsHosts):owner==RELAY_UID?(dnsRelay==null?-1:dnsRelay.role):policy.choose(key,owners.get(owner),false);
            if(role<0||role>=count){policyDrop++;if(owner==RELAY_UID)relayEnded++;else deniedRoute++;continue;}
            if(!roleReady(role)){unavailableOut++;continue;}
            if(NativeRoutingSafety.held(role,isolationRole,now,isolationUntil)){isolationOut[role]++;continue;}
            byte[] translated=rewrite[role].toSession(p);
            if(translated==null){unsupported++;continue;}
            NativeAppRoutingPolicy.Owner admitted=ledger.admit(key,syn,owner,role,now);
            if(admitted==null){policyDrop++;deniedLedger++;continue;}
            int result=RootlessNativeBridge.injectPacket(handles[role],translated);
            if(result==-4){queueDrop++;roleQueueDrop[role]++;continue;}if(result!=1){policyDrop++;deniedNative++;continue;}
            if(prior==null){
                opened[role]++;
                if(owner!=RELAY_UID){int selector=NativeAppRoutingPolicy.selector(key);if(selector>=0)portFlows[selector][role]++;NativeAppRoutingPolicy.App app=owners.get(owner);if(app!=null)categoryFlows[app.category][role]++;}
            }
            if(owner==RELAY_UID&&dnsRelay!=null&&dnsRelay.quicOwns(key))dnsRelay.quicTunTx.incrementAndGet();
            outgoing[role]++;outBytes[role]+=n;
        }
        NativeLocalLanRelay lan=localLan;
        if(lan!=null&&!lan.closed())for(byte[] response:lan.poll(now,owners)){
            work=true;if(!lan.replyAllowed())break;
            try{if(Os.write(tun.getFileDescriptor(),response,0,response.length)!=response.length)throw new IllegalStateException();}
            catch(ErrnoException e){if(e.errno==OsConstants.EAGAIN){queueDrop++;continue;}throw e;}
        }
        for(NativeProtectedDnsRelay dnsRelay:dnsRelays)if(dnsRelay!=null){
            boolean held=!roleReady(dnsRelay.role)||NativeRoutingSafety.held(dnsRelay.role,isolationRole,now,isolationUntil);
            if(!held)dnsRelay.drainTcpQueries();
            for(int k=0;k<64;k++){
            byte[] response=dnsRelay.poll();if(response==null)break;work=true;
            if(held){dnsIsolationDropped++;continue;}
            NativeAppRoutingPolicy.Key reply=NativeAppRoutingPolicy.key(response,true);
            if(reply==null||!reply.fixedDns()||!dnsLedger.reply(reply,dnsRelay.role,now)){dnsReplyRejected++;continue;}
            try{if(Os.write(tun.getFileDescriptor(),response,0,response.length)!=response.length)throw new IllegalStateException();}
            catch(ErrnoException e){if(e.errno==OsConstants.EAGAIN){queueDrop++;continue;}throw e;}
            }
        }
        for(int i=0;i<count;i++)for(int k=0;k<64;k++){
            if(handles[i]<=0)break;
            int n=RootlessNativeBridge.pollRoutePacket(handles[i],buffer);
            if(n==0)break;work=true;if(n==-4||n==-5||n==-6){foreignReply++;nativeReplyDrop[i]++;if(n==-4)nativeInvalidReplyDrop[i]++;else if(n==-5)nativeUnownedReplyDrop[i]++;else nativeExpiredReplyDrop[i]++;continue;}if(n<0)throw new IllegalStateException();
            if(!roleReady(i)){unavailableIn++;continue;}
            if(NativeRoutingSafety.held(i,isolationRole,now,isolationUntil)){isolationIn[i]++;continue;}
            byte[] p=rewrite[i].toTun(Arrays.copyOf(buffer,n));
            NativeAppRoutingPolicy.Key key=NativeAppRoutingPolicy.key(p,true);
            NativeProtectedDnsRelay dnsRelay=relayForSocket(key);
            if(key==null||!ledger.reply(key,i,now)){if(dnsRelay!=null&&dnsRelay.quicOwns(key))dnsRelay.quicTunRejected.incrementAndGet();foreignReply++;if(key==null)rewriteReplyDrop[i]++;else javaReplyDrop[i]++;continue;}
            try{if(Os.write(tun.getFileDescriptor(),p,0,p.length)!=p.length)throw new IllegalStateException();}
            catch(ErrnoException e){if(e.errno==OsConstants.EAGAIN){queueDrop++;roleQueueDrop[i]++;continue;}throw e;}
            if(dnsRelay!=null&&dnsRelay.quicOwns(key)&&i==dnsRelay.role)dnsRelay.quicTunRx.incrementAndGet();
            incoming[i]++;inBytes[i]+=p.length;
        }
        return work;
    }
    private boolean closePeers(){
        peerEvidence="Peer sessions closed";Arrays.fill(peerAge,-1);Arrays.fill(peerRx,0);Arrays.fill(peerTx,0);
        boolean ok=true;
        for(int i=handles.length-1;i>=0;i--)if(handles[i]>0){
            try{if(!RootlessNativeBridge.closeSession(handles[i]))ok=false;}catch(Exception|LinkageError e){ok=false;}handles[i]=0;
        }
        if(registered){try{if(!RootlessNativeBridge.clearVpnService(this))ok=false;}catch(Exception|LinkageError e){ok=false;}registered=false;}
        return ok;
    }
    private String stats(String prefix){
        StringBuilder b=new StringBuilder(prefix);
        for(int i=0;i<count;i++)b.append("\nRole recovery ").append(NativePeerProfiles.SLOTS[i]).append(" pending=").append(roleRetry[i].pending).append(" attempts=").append(roleRestarts[i]).append(" verified=").append(roleRecovered[i]);
        b.append("\nUnavailable peer drops out/in=").append(unavailableOut).append("/").append(unavailableIn);
        b.append("\nRoot egress guard=").append(egressStatus());
        b.append("\nValidation DNS bridge=").append(validationStatus());
        b.append("\nIsolation test=").append(isolationRole>=0?NativePeerProfiles.SLOTS[isolationRole]:"off").append(" held out A/B/Home=").append(isolationOut[0]).append("/").append(isolationOut[1]).append("/").append(isolationOut[2]).append(" held in A/B/Home=").append(isolationIn[0]).append("/").append(isolationIn[1]).append("/").append(isolationIn[2]);
        for(int j=0;j<categoryFlows.length;j++)if(categoryFlows[j][0]+categoryFlows[j][1]+categoryFlows[j][2]>0)b.append("\nCategory flows ").append(AppUseCategories.LABELS[j]).append(" A/B/Home=").append(categoryFlows[j][0]).append("/").append(categoryFlows[j][1]).append("/").append(categoryFlows[j][2]);
        b.append("\nCapture mode=").append(allApps?"all-app preview":"selected apps").append(" resolved UIDs=").append(owners.size());
        for(int j=0;j<portFlows.length;j++)if(portFlows[j][0]+portFlows[j][1]+portFlows[j][2]>0)b.append("\nPort flows ").append(NativeAppRoutingPolicy.SELECTOR_NAMES[j]).append(" A/B/Home=").append(portFlows[j][0]).append("/").append(portFlows[j][1]).append("/").append(portFlows[j][2]);
        for(int i=0;i<count;i++)b.append("\n").append(NativePeerProfiles.SLOTS[i]).append(" new flows=").append(opened[i]).append(" packets out/in=").append(outgoing[i]).append('/').append(incoming[i]).append(" bytes out/in=").append(outBytes[i]).append('/').append(inBytes[i]);
        for(int i=0;i<count;i++)b.append("\nReply evidence ").append(NativePeerProfiles.SLOTS[i]).append(" native scope=").append(nativeReplyDrop[i]).append(" native invalid/scope,unowned,expired=").append(nativeInvalidReplyDrop[i]).append("/").append(nativeUnownedReplyDrop[i]).append("/").append(nativeExpiredReplyDrop[i]).append(" Java owner=").append(javaReplyDrop[i]).append(" rewrite/key=").append(rewriteReplyDrop[i]).append(" queue=").append(roleQueueDrop[i]);
        b.append("\nDNS strategy=").append(dnsRouteLabel()).append(" unattributed packets=").append(dnsUnattributed).append(" unattributed denied=").append(dnsUnattributedDropped).append(" isolation DNS drops=").append(dnsIsolationDropped).append(" DNS ownership rejections=").append(dnsReplyRejected);
        for(NativeProtectedDnsRelay dnsRelay:dnsRelays)if(dnsRelay!=null)b.append("\nDNS provider=").append(NativeProtectedDnsRelay.NAMES[dnsProvider]).append(" role=").append(NativePeerProfiles.SLOTS[dnsRelay.role]).append(" queries=").append(dnsRelay.queries.get()).append(" authenticated=").append(dnsRelay.verified.get()).append(" blocked=").append(dnsRelay.blocked.get()).append(" failed=").append(dnsRelay.failed.get()).append(" overflow=").append(dnsRelay.overflow.get()).append(" hosts=").append(blocklist.size()).append(" cache hits=").append(dnsRelay.cacheHits.get()).append(" cached entries=").append(dnsRelay.cacheSize()).append(" TLS opened=").append(dnsRelay.tlsConnections.get()).append(" TLS reused=").append(dnsRelay.tlsReuse.get()).append(" TLS fresh retries=").append(dnsRelay.tlsRetries.get()).append(" TLS closed=").append(dnsRelay.tlsClosed.get()).append(" retry EOF=").append(dnsRelay.retryEof.get()).append(" retry timeout=").append(dnsRelay.retryTimeout.get()).append(" retry TLS=").append(dnsRelay.retryTls.get()).append(" retry other=").append(dnsRelay.retryOther.get()).append(" active relay sockets=").append(dnsRelay.socketCount()).append(" registered relay ports=").append(dnsRelay.portCount()).append(" DNS transport=").append(NativeDnsTransportPolicy.LABELS[dnsMode]).append(" UDP queries=").append(dnsRelay.udpQueries.get()).append(" TCP queries=").append(dnsRelay.tcpQueries.get()).append(" TCP rejected=").append(dnsRelay.tcpRejected.get()).append(" UDP truncated=").append(dnsRelay.udpTruncated.get()).append(" QUIC cold trials=").append(dnsRelay.coldQuicTrials.get()).append(" QUIC cold gate waits=").append(dnsRelay.coldQuicWaits.get()).append(" total/max ms=").append(dnsRelay.coldQuicWaitMs.get()).append("/").append(dnsRelay.coldQuicMaxWaitMs.get()).append(" QUIC opened=").append(dnsRelay.quicOpened.get()).append(" QUIC verified=").append(dnsRelay.quicVerified.get()).append(" QUIC failed=").append(dnsRelay.quicFailed.get()).append(" QUIC attempts=").append(dnsRelay.quicAttempts.get()).append(" QUIC reused=").append(dnsRelay.quicReused.get()).append(" QUIC closed=").append(dnsRelay.quicClosed.get()).append(" QUIC backoff=").append(dnsRelay.quicBackoff.get()).append(" QUIC timeout=").append(dnsRelay.quicTimeout.get()).append(" QUIC certificate=").append(dnsRelay.quicCertificate.get()).append(" QUIC socket error=").append(dnsRelay.quicSocketError.get()).append(" QUIC invalid=").append(dnsRelay.quicInvalid.get()).append(" QUIC other=").append(dnsRelay.quicOther.get()).append(" last classified socket failure=").append(dnsRelay.socketFailure()).append(" DNS coalesced=").append(dnsRelay.coalesced.get()).append(" DNS latency samples=").append(dnsRelay.dnsLatencySamples.get()).append(" DNS upstream total ms=").append(dnsRelay.dnsLatencyTotalMs.get()).append(" DNS upstream max ms=").append(dnsRelay.dnsLatencyMaxMs.get()).append(" endpoint=").append(dnsRelay.endpoint).append(" QUIC fresh retries=").append(dnsRelay.quicFreshRetries.get()).append(" QUIC retry success=").append(dnsRelay.quicRetrySuccess.get()).append(" QUIC fresh failures=").append(dnsRelay.quicFreshFailures.get()).append(" QUIC handshake timeout=").append(dnsRelay.quicHandshakeTimeout.get()).append(" endpoint port=").append(NativeDnsTransportPolicy.port(dnsMode)).append(" SNI=").append(NativeProtectedDnsRelay.HOSTS[dnsProvider]).append(" ALPN=").append(dnsMode==NativeDnsTransportPolicy.DOQ?"doq":dnsMode==NativeDnsTransportPolicy.DOH3?"h3":"n/a").append(" QUIC handshake retries=").append(dnsRelay.quicHandshakeRetries.get()).append(" QUIC handshake timeout last ms=").append(dnsRelay.quicHandshakeTimeoutLastMs.get()).append(" QUIC fresh exchange last ms=").append(dnsRelay.quicFreshExchangeLastMs.get()).append(" QUIC stream reset=").append(dnsRelay.quicStreamReset.get()).append(" QUIC remote close=").append(dnsRelay.quicRemoteClose.get()).append(" QUIC transport error=").append(dnsRelay.quicTransportError.get()).append(" QUIC TLS error=").append(dnsRelay.quicTlsError.get()).append(" QUIC socket tx=").append(dnsRelay.quicSocketTx.get()).append(" rx=").append(dnsRelay.quicSocketRx.get()).append(" tx min/max=").append(dnsRelay.quicTxMin.get()).append('/').append(dnsRelay.quicTxMax.get()).append(" rx min/max=").append(dnsRelay.quicRxMin.get()).append('/').append(dnsRelay.quicRxMax.get()).append(" write/read errors=").append(dnsRelay.quicWriteErrors.get()).append('/').append(dnsRelay.quicReadErrors.get()).append(" timeout tx/rx=").append(dnsRelay.lastTimeoutTx.get()).append('/').append(dnsRelay.lastTimeoutRx.get()).append(" QUIC TUN tx=").append(dnsRelay.quicTunTx.get()).append(" rx=").append(dnsRelay.quicTunRx.get()).append(" rejected=").append(dnsRelay.quicTunRejected.get()).append(" DNS auto rechecks=").append(dnsRelay.autoProbeAttempts.get()).append(" DNS probe attempts=").append(dnsRelay.probeAttempts.get()).append(" DNS probe passed=").append(dnsRelay.probePassed.get()).append(" DNS probe failed=").append(dnsRelay.probeFailed.get()).append(" DNS health=").append(dnsRelay.health()).append(" DNS probe=").append(dnsRelay.probeStatus()).append(" DNS functional test=").append(dnsRelay.functionalStatus());
        if(dnsRelays[0]==null&&dnsRelays[1]==null&&!retiredDnsStats.isEmpty())b.append("\n").append(retiredDnsStats);
        b.append("\n").append(underlaySummary());
        b.append("\nPeer transport evidence: ").append(peerDetails(SystemClock.elapsedRealtime()).replace("\n"," | "));
        b.append("\nrecovery attempts=").append(recoveryAttempts).append(" successes=").append(recoverySuccess).append(" discarded packets=").append(recoveryDiscard).append(" DNS generation=").append(dnsGeneration).append(" session blocked=").append(priorBlocked+activeBlocked());
        b.append("\nExplicit Home DNS hosts enabled=").append(homeDnsHosts.size());
        b.append("\nLocal LAN=").append(localLanStatus());
        b.append("\nDNS firewall drops=").append(dnsFirewallDrops).append(" IPv6 drops=").append(ipv6Drops).append(" other unsupported=").append(otherUnsupported).append(" unsupported IPv4 TCP/UDP=").append(unsupportedIpv4TcpUdp).append(" unsupported IPv4 other protocol=").append(unsupportedIpv4Other).append(" unsupported version/header=").append(unsupportedVersion);
        b.append("\npolicy classification route=").append(deniedRoute).append(" ledger=").append(deniedLedger).append(" native=").append(deniedNative).append(" relay port no longer registered=").append(relayEnded);
        return b.append("\nactive tuples=").append(ledger.entries.size()).append(" unknown UID drops=").append(unknown).append(" unknown TCP=").append(unknownTcp).append(" unknown UDP=").append(unknownUdp).append(" unknown fixed DNS=").append(unknownDns).append(" policy drops=").append(policyDrop).append(" unsupported drops=").append(unsupported).append(" foreign reply drops=").append(foreignReply).append(" queue drops=").append(queueDrop).toString();
    }
    private void report(String s){
        if(s.startsWith("ACTIVE")&&homeUnavailable())s="ACTIVE — PARTIAL; Home traffic blocked pending authenticated handshake\n"+s;
        if((automaticStart||manualRetry)&&!automaticOutcomeRecorded&&(s.startsWith("ACTIVE")||s.startsWith("NOT STARTED")||s.startsWith("BLOCKED")||s.startsWith("CAPTURE LOST")||s.startsWith("STOPPED"))){
            automaticOutcomeRecorded=true;
            // Existing status headlines are redacted; do not retain traffic,
            // profiles or the multiline diagnostic payload.
            NativeBootAudit.record(this,manualRetry?"manualOutcome":"outcome",s.split("\\n",2)[0]);
            NativeRecoveryMonitor.serviceEvent(this,"lastServiceOutcome",s.split("\\n",2)[0]);
        }
        Log.i(TAG,s);getSharedPreferences(PREFS,MODE_PRIVATE).edit().putString("status",s).apply();
        String state=s.startsWith("ACTIVE")?"ACTIVE":s.startsWith("BLOCKED")?"BLOCKED":s.startsWith("RECOVERING")?"RECOVERING":s.startsWith("CAPTURE LOST")?"CAPTURE_LOST":s.startsWith("STOPPED")?"STOPPED":s.startsWith("STOPPING")?"STOPPING":s.startsWith("NOT STARTED")?"FAILED":"STARTING";
        publishMetrics(state);
        if(state.equals("ACTIVE")&&standardPersistent&&NativeGuardLifecycle.standardMonitorAllowed(
            standardLockdownProof(),protectedSockets(),internetReady()))NativeRecoveryMonitor.verifiedActive(this);
    }
    private void publishMetrics(String state){
        long now=SystemClock.elapsedRealtime(),out=0,in=0;
        publishUidEvidence(state,now);
        for(int i=0;i<count;i++){out+=outBytes[i];in+=inBytes[i];}
        if(state.equals("ACTIVE")&&lastSample>0){upRate=NativeRoutingMetrics.perSecond(lastOut,out,now-lastSample);downRate=NativeRoutingMetrics.perSecond(lastIn,in,now-lastSample);}else{upRate=0;downRate=0;}
        lastSample=now;lastOut=out;lastIn=in;
        long blocked=priorBlocked+activeBlocked();
        String vpnValidation=state.equals("ACTIVE")?vpnValidation():"Not active";
        boolean wifiValidationMismatch=state.equals("ACTIVE")&&wifiValidationMismatch(vpnValidation);
        int readyMask=0;
        if(state.equals("ACTIVE"))for(int i=0;i<count;i++)if(roleReady(i))readyMask|=1<<i;
        getSharedPreferences(PREFS,MODE_PRIVATE).edit().putInt("activePeerCount",state.equals("ACTIVE")?count:0).putInt("readyPeerMask",readyMask).putString("state",state).putBoolean("homeUnavailable",state.equals("ACTIVE")&&homeUnavailable()).putLong("heartbeat",now).putLong("upRate",upRate).putLong("downRate",downRate).putLong("blocked",blocked)
            .putString("dnsHealth",state.equals("ACTIVE")?dnsStatus(0):"Not active").putString("dnsProbe",state.equals("ACTIVE")?dnsStatus(1):"Not active").putString("dnsFunctional",state.equals("ACTIVE")?dnsStatus(2):"Not active").putString("dnsActiveConfig",state.equals("ACTIVE")?NativeProtectedDnsRelay.NAMES[dnsProvider]+" · "+NativeDnsTransportPolicy.LABELS[dnsMode]+" · "+dnsRouteLabel():"None")
            .putInt("dnsActiveStrategy",dnsStrategy).putInt("dnsActiveProvider",dnsProvider).putInt("dnsActiveMode",dnsMode).putInt("dnsActiveRole",dnsRole).putInt("dnsActiveAlternate",dnsAlternate)
            .putBoolean("androidLockdown",lockdownActive()).putBoolean("standardLockdownProof",state.equals("ACTIVE")&&standardLockdownProof()).putBoolean("persistentSession",persistentSession).putString("localLanStatus",state.equals("ACTIVE")?localLanStatus():"Not active").putString("localLanSummary",state.equals("ACTIVE")?localLanSummary():"Not active").putString("egressGuardStatus",egressStatus()).putString("validationStatus",validationStatus()).putString("peerEvidence",peerEvidence).putString("peerDetails",state.equals("ACTIVE")?peerDetails(now):"Not active").putString("trialStatus",trialStatus).putLong("validationLosses",validationLosses).putString("underlay",physicalLabel(underlay)).putString("vpnAndroidValidation",vpnValidation).putBoolean("wifiValidationMismatch",wifiValidationMismatch).putString("protectedWebTest","Retired").putString("networkPreference",NativeUnderlayPolicy.LABELS[networkPreference])
            .putLong("isolationUntil",isolationUntil).putInt("isolationRole",isolationRole).putLong("networkMigrations",networkMigrations).putLong("lastRecoveryMs",lastRecoveryMs).putString("lastRecoveryReason",lastRecoveryReason).apply();
        notificationLine=state.equals("ACTIVE")?(homeUnavailable()?"Home blocked · ":"")+(wifiValidationMismatch?"Wi-Fi unvalidated · VPN validated · ":"")+"↓ "+NativeRoutingMetrics.rate(downRate)+"  ↑ "+NativeRoutingMetrics.rate(upRate)+"  ·  blocked "+blocked:state.equals("BLOCKED")?(lockdownActive()?"Traffic blocked · Android lockdown configured":"Traffic blocked · Stop to release"):state.equals("RECOVERING")?"Recovering · traffic held":state.equals("CAPTURE_LOST")?"VPN capture lost · protection unconfirmed":state.equals("STOPPING")?"Disconnecting · cleaning up":state.equals("STARTING")?(persistentSession?"Connecting · lockdown verification pending":"Connecting · apps not yet protected"):state;
        if(state.equals("ACTIVE")||state.equals("BLOCKED")||state.equals("RECOVERING")||state.equals("CAPTURE_LOST")||state.equals("STARTING")||state.equals("STOPPING")){
            NotificationManager manager=getSystemService(NotificationManager.class);
            if(manager!=null)try{manager.notify(8402,notification());}catch(SecurityException ignored){}
        }
    }
    private Notification notification(){
        NotificationManager m=getSystemService(NotificationManager.class);
        if(m!=null)m.createNotificationChannel(new NotificationChannel(TAG,"Selected app routing",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open=PendingIntent.getActivity(this,8402,new Intent(this,NativeAppRoutingActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop=PendingIntent.getService(this,8403,new Intent(this,NativeAppRoutingService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder b=new Notification.Builder(this,TAG).setSmallIcon(R.drawable.ic_vpn_status).setContentTitle("Wonhee VPN · routing preview").setContentText(notificationLine).setStyle(new Notification.BigTextStyle().bigText(notificationLine)).setOnlyAlertOnce(true).setContentIntent(open).setOngoing(true);
        if(!lockdownActive())b.addAction(new Notification.Action.Builder(null,"Stop",stop).build());
        return b.build();
    }
}
