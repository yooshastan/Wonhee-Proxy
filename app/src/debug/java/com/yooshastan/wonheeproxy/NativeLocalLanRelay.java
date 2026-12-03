package com.yooshastan.wonheeproxy;

import android.net.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;

/** Bounded captured-flow relay. Only explicit session-approved local unicast.
 * No hostname resolution, route exclusions, arbitrary listener or direct fallback. */
final class NativeLocalLanRelay implements AutoCloseable {
    private static final int LIMIT=96;
    private static final long MAX_EMPTY_POLL_DELAY_MS=32;
    private static final long PENDING_CONNECT_MS=6000;
    private static final java.util.concurrent.atomic.AtomicLong NEXT_SESSION=new java.util.concurrent.atomic.AtomicLong();
    private final long nativeSession=NEXT_SESSION.incrementAndGet();
    private final NativeAppRoutingService service;
    final NativeLocalLanLink link;
    private final NativeLocalLanPolicy.Scope scope;
    private final NativeAppRoutingPolicy policy;
    private final int localAddress;
    private final BooleanSupplier live,fast;
    // Binder calls run on a dedicated verifier or connector, never the packet
    // pump or under the flow monitor. Expiry and callback invalidation deny.
    private final NativeLocalLanProof proof=new NativeLocalLanProof();
    private final ScheduledExecutorService verifier=Executors.newSingleThreadScheduledExecutor();
    private final java.util.concurrent.atomic.AtomicBoolean verificationStarted=new java.util.concurrent.atomic.AtomicBoolean();
    private final java.util.concurrent.atomic.AtomicLong proofChecks=new java.util.concurrent.atomic.AtomicLong(),proofNanos=new java.util.concurrent.atomic.AtomicLong(),proofMaxNanos=new java.util.concurrent.atomic.AtomicLong();
    private long batchPolls,batchPackets,ownerLookups,ownerNanos,ownerMaxNanos,ownerReuse,proofHeld,resetReclaimed,handshakeExpired,streamCompleted,streamFailed,idleReclaimed,replaced,policyReclaimed,queueDrops,connectResets,pendingExpired,emptyPolls,nonemptyPolls,backoffSkips;
    private final ExecutorService workers=new ThreadPoolExecutor(8,8,0,TimeUnit.MILLISECONDS,new ArrayBlockingQueue<>(LIMIT-8));
    private final Map<NativeAppRoutingPolicy.Key,Flow> flows=new HashMap<>();
    private final byte[] output=new byte[8*(1280+2)];
    private volatile boolean closed;
    private String suspensionReason="none";
    private long proofExpiryHolds,proofRetiredFlows,uncertainProofHolds;
    private int peakFlows;
    private long sent,received,denied,failed,completed,capacityDenied,ownerDenied,policyDenied,protectFailed,bindFailed,connectFailed,connectTimeout,nativeFailed,feedFailed;
    private static final class Flow{
        final NativeAppRoutingPolicy.Key key;final int uid;
        final int initialSequence;
        final long created;
        long at,handle,nextPoll;int emptyPollDelay;Closeable socket;boolean retired;
        final byte[] connectReset;boolean connectFailure;
        Flow(NativeAppRoutingPolicy.Key k,int u,long now,int seq,byte[] first){key=k;uid=u;at=now;created=now;initialSequence=seq;connectReset=NativeLocalLanTcpReset.forSyn(first,k);}
    }
    NativeLocalLanRelay(NativeAppRoutingService service,NativeLocalLanLink link,NativeLocalLanPolicy.Scope scope,NativeAppRoutingPolicy policy,BooleanSupplier live,BooleanSupplier fast){
        this.service=service;this.link=link;this.scope=scope;this.policy=policy;this.live=live;this.fast=fast;
        this.localAddress=MultiTunnelIpv4Rewriter.parseIpv4(link.local);
    }
    void startVerifier(){
        if(verificationStarted.compareAndSet(false,true)&&!closed){
            try{verifier.scheduleWithFixedDelay(this::refreshProof,0,30,TimeUnit.MILLISECONDS);}
            catch(RejectedExecutionException e){close("verifier unavailable");}
        }
    }
    private enum Observation { VERIFIED, UNCERTAIN, RETIRE }
    private Observation verifyLink(){
        long at=SystemClock.elapsedRealtimeNanos();
        try{
            if(closed||service.localLanHardDenied(link.network))return Observation.RETIRE;
            if(!live.getAsBoolean())return Observation.UNCERTAIN;
            NativeLocalLanLink observed=NativeLocalLanLink.read(service.getSystemService(ConnectivityManager.class),link.network);
            if(observed==null)return Observation.UNCERTAIN;
            return link.same(observed)?Observation.VERIFIED:Observation.RETIRE;
        }catch(RuntimeException ignored){return Observation.UNCERTAIN;}
        finally{long cost=SystemClock.elapsedRealtimeNanos()-at;proofChecks.incrementAndGet();proofNanos.addAndGet(cost);proofMaxNanos.accumulateAndGet(cost,Math::max);}
    }
    // Uncertain is never permission. Close all existing and pending flows,
    // invalidate concurrent socket openings, and retry the same approved link.
    // A terminal callback or confirmed protection/scope change still closes
    // the whole relay. A new link is never authorized by this retry.
    private synchronized void holdUncertainProof(){
        if(closed)return;
        proof.hold();uncertainProofHolds++;
        proofRetiredFlows+=flows.size();
        for(Flow f:flows.values())retire(f);flows.clear();
    }
    private boolean acceptObservation(Observation observed){
        if(observed==Observation.RETIRE){close("confirmed link or protection change");return false;}
        if(observed==Observation.UNCERTAIN){holdUncertainProof();return false;}
        return true;
    }
    private void refreshProof(){
        if(closed)return;
        long generation=proof.generation(),at=SystemClock.elapsedRealtime();
        if(!acceptObservation(verifyLink()))return;
        synchronized(this){
            if(closed)return;
            long now=SystemClock.elapsedRealtime();
            if(proof.expired(now)){holdExpiredProof(now);return;}
            proof.publish(generation,at,now);
        }
    }
    private boolean current(){
        if(closed)return false;
        if(!fast.getAsBoolean()){close("session protection changed");return false;}
        long now=SystemClock.elapsedRealtime();
        if(proof.expired(now)){holdExpiredProof(now);return false;}
        return proof.valid(now);
    }
    // A scheduling miss is not proof of a network change. Retire every socket
    // and invalidate all in-flight proofs; only a subsequent full verification
    // of the exact approved link may permit new connections. No stale traffic.
    private void holdExpiredProof(long now){
        if(!proof.expireAndInvalidate(now))return;
        proofExpiryHolds++;proofRetiredFlows+=flows.size();
        for(Flow f:flows.values())retire(f);flows.clear();
    }
    // New physical sockets require independent fresh evidence. A callback
    // between start/end invalidates the candidate even if the link looks equal.
    private long openingProof(){
        long generation=proof.generation(),at=SystemClock.elapsedRealtime();
        if(!acceptObservation(verifyLink()))return -1;
        return proof.sameGeneration(generation)&&SystemClock.elapsedRealtime()-at<NativeLocalLanProof.MAX_AGE_MS?generation:-1;
    }
    synchronized boolean replyAllowed(){return current();}
    synchronized int tcpOwner(NativeAppRoutingPolicy.Key key,long now){
        Flow f=flows.get(key);
        if(closed||key.proto!=6||f==null||f.retired||now-f.at>=300000)return -1;
        ownerReuse++;return f.uid;
    }
    synchronized void recordOwnerLookup(long nanos){ownerLookups++;ownerNanos+=nanos;ownerMaxNanos=Math.max(ownerMaxNanos,nanos);}
    private boolean allowed(NativeAppRoutingPolicy.Key key,NativeAppRoutingPolicy.App app){
        return key.remote!=localAddress&&NativeLocalLanPolicy.permits(scope,policy,key,app);
    }
    synchronized boolean submit(byte[] packet,NativeAppRoutingPolicy.Key key,int uid,NativeAppRoutingPolicy.App app,long now){
        if(!current()){denied++;proofHeld++;return false;}
        if(uid<10000){denied++;ownerDenied++;return false;}
        if(!allowed(key,app)){denied++;policyDenied++;return false;}
        Flow f=flows.get(key);
        int seq=key.proto==6?NativeAppRoutingPolicy.ip(packet,24):0;
        if(f!=null&&key.proto==6&&NativeAppRoutingPolicy.syn(packet)&&seq!=f.initialSequence){
            if(f.uid!=uid){denied++;return false;}
            flows.remove(key);retire(f);replaced++;f=null;
        }
        if(f!=null){
            if(f.uid!=uid||f.retired){denied++;return false;}
            f.at=now;f.nextPoll=0;f.emptyPollDelay=0;
            if(f.handle<=0){
                if(key.proto==6&&(packet[33]&4)!=0){flows.remove(key);retire(f);completed++;resetReclaimed++;}
                return true; // pending or terminal connect failure; pump owns response
            }
            if(NativeLocalLanBridge.feed(f.handle,packet)==1){
                sent++;
                if(key.proto==6&&(packet[33]&4)!=0){flows.remove(key);retire(f);completed++;resetReclaimed++;}
                return true;
            }
            failed++;feedFailed++;return false;
        }
        if(flows.size()>=LIMIT){denied++;capacityDenied++;return false;}
        if(key.proto==6&&!NativeAppRoutingPolicy.syn(packet)){denied++;ownerDenied++;return false;}
        f=new Flow(key,uid,now,seq,packet);flows.put(key,f);peakFlows=Math.max(peakFlows,flows.size());
        final Flow pending=f;
        try{workers.execute(()->open(pending,packet,app));return true;}
        catch(RejectedExecutionException e){failed++;capacityDenied++;
            if(f.connectReset!=null&&!closed){f.connectFailure=true;return true;}
            flows.remove(key);retire(f);return false;
        }
    }
    private synchronized boolean attach(Flow f,Closeable socket,NativeAppRoutingPolicy.App app){
        if(f.retired||f.connectFailure||SystemClock.elapsedRealtime()-f.created>=PENDING_CONNECT_MS||flows.get(f.key)!=f||closed||!fast.getAsBoolean()||!allowed(f.key,app))return false;
        f.socket=socket;return true;
    }
    private synchronized boolean openingAllowed(Flow f,NativeAppRoutingPolicy.App app,long generation){
        return generation>=0&&current()&&proof.sameGeneration(generation)&&!closed&&fast.getAsBoolean()&&!f.retired&&!f.connectFailure&&SystemClock.elapsedRealtime()-f.created<PENDING_CONNECT_MS&&flows.get(f.key)==f&&allowed(f.key,app);
    }
    private void open(Flow f,byte[] first,NativeAppRoutingPolicy.App app){
        Closeable socket=null;boolean keep=false;String stage="bind";
        try{
            InetAddress local=NativeLocalLanLink.addr(MultiTunnelIpv4Rewriter.parseIpv4(link.local));
            InetSocketAddress dest=new InetSocketAddress(NativeLocalLanLink.addr(f.key.remote),f.key.remotePort);
            if(f.key.proto==6){
                Socket tcp=new Socket();socket=tcp;
                if(!attach(f,tcp,app))return;
                tcp.bind(new InetSocketAddress(local,0));
                try(ParcelFileDescriptor fd=ParcelFileDescriptor.fromSocket(tcp)){
                    stage="protect";
                    long generation=openingProof();
                    if(!openingAllowed(f,app,generation)||!service.protectLocal(fd.getFd(),link.network)||!openingAllowed(f,app,generation))return;
                    stage="connect";tcp.connect(dest,3000);
                    stage="native";keep=activate(f,fd,first,app);
                }
            }else{
                DatagramSocket udp=new DatagramSocket(null);socket=udp;
                if(!attach(f,udp,app))return;
                udp.bind(new InetSocketAddress(local,0));
                try(ParcelFileDescriptor fd=ParcelFileDescriptor.fromDatagramSocket(udp)){
                    stage="protect";
                    long generation=openingProof();
                    if(!openingAllowed(f,app,generation)||!service.protectLocal(fd.getFd(),link.network)||!openingAllowed(f,app,generation))return;
                    stage="connect";udp.connect(dest);
                    stage="native";keep=activate(f,fd,first,app);
                }
            }
        }catch(SocketTimeoutException timeout){stage="timeout";}
        catch(Exception|LinkageError ignored){/* Aggregate counts only. */}
        finally{
            if(!keep){
                synchronized(this){if(flows.get(f.key)==f){failed++;
                    switch(stage){case "bind":bindFailed++;break;case "protect":protectFailed++;break;case "connect":connectFailed++;break;case "timeout":connectTimeout++;break;default:nativeFailed++;}
                    // Only a pre-handshake TCP connection failure may generate a reset.
                    // Keep the exact flow until the pump revalidates policy and link.
                    if(f.handle<=0&&f.connectReset!=null&&(stage.equals("connect")||stage.equals("timeout"))){f.connectFailure=true;}
                    else{flows.remove(f.key);retire(f);}
                }}
                if(socket!=null)try{socket.close();}catch(IOException ignored){}
            }
        }
    }
    private boolean activate(Flow f,ParcelFileDescriptor fd,byte[] first,NativeAppRoutingPolicy.App app){
        long generation=openingProof();
        if(!openingAllowed(f,app,generation))return false;
        long h=NativeLocalLanBridge.create(nativeSession,fd.getFd(),f.key.remote,f.key.localPort,f.key.remotePort,f.key.proto);
        if(h<=0)return false;
        boolean attached=false;
        try{
            synchronized(this){
                if(!openingAllowed(f,app,generation)||!current())return false;
                f.handle=h;attached=true;
                if(NativeLocalLanBridge.feed(h,first)!=1)return false;
                sent++;return true;
            }
        }finally{if(!attached)NativeLocalLanBridge.close(h);}
    }
    synchronized List<byte[]> poll(long now,Map<Integer,NativeAppRoutingPolicy.App> owners){
        if(!current())return Collections.emptyList();
        // Idle polls and backoff skips should not allocate a result list.
        // Keep the existing 32 ms polling cap and all proof deadlines.
        List<byte[]> replies=null;
        Iterator<Flow> it=flows.values().iterator();
        while(it.hasNext()){
            Flow f=it.next();
            long ttl=f.key.proto==6?300000:60000;
            if(now-f.at>=ttl){it.remove();retire(f);idleReclaimed++;continue;}
            if(!allowed(f.key,owners.get(f.uid))){it.remove();retire(f);policyReclaimed++;continue;}
            if(f.handle<=0){
                if(f.connectFailure||now-f.created>=PENDING_CONNECT_MS){
                    if(!f.connectFailure){pendingExpired++;failed++;}
                    if(f.connectReset!=null){if(replies==null)replies=new ArrayList<>();replies.add(f.connectReset);connectResets++;}
                    it.remove();retire(f);
                }
                continue;
            }
            if(now<f.nextPoll){backoffSkips++;continue;}
            boolean finished=false;
            int n=NativeLocalLanBridge.poll(f.handle,output);batchPolls++;
            if(n==0){emptyPolls++;f.emptyPollDelay=Math.min((int)MAX_EMPTY_POLL_DELAY_MS,Math.max(2,f.emptyPollDelay*2));f.nextPoll=now+f.emptyPollDelay;}
            else{if(n>0)nonemptyPolls++;f.emptyPollDelay=0;f.nextPoll=0;}
            if(n<=-100){queueDrops+=-(long)n-100;}
            else if(n==-2||n==-3||n==-4){if(n==-2)streamCompleted++;else if(n==-3)handshakeExpired++;else streamFailed++;finished=true;}
            else if(n<0||n>output.length){failed++;nativeFailed++;finished=true;}
            else{
                int offset=0,packets=0;
                while(offset<n){
                    if(n-offset<2||++packets>8){failed++;nativeFailed++;finished=true;break;}
                    int len=((output[offset]&255)<<8)|(output[offset+1]&255);offset+=2;
                    if(len<28||len>1280||len>n-offset){failed++;nativeFailed++;finished=true;break;}
                    byte[] b=Arrays.copyOfRange(output,offset,offset+len);offset+=len;
                    if(!f.key.equals(NativeAppRoutingPolicy.key(b,true))){denied++;continue;}
                    if(replies==null)replies=new ArrayList<>();
                    replies.add(b);received++;batchPackets++;f.at=now;
                }
            }
            if(finished){it.remove();retire(f);completed++;}
        }
        return replies==null?Collections.emptyList():replies;
    }
    void linkChanged(Network n,boolean lost){
        if(!link.network.equals(n))return;
        proof.invalidate();
        if(lost)close("approved Wi-Fi lost");
    }
    void capabilitiesChanged(Network n,NetworkCapabilities caps){
        if(!link.network.equals(n))return;
        proof.invalidate();
        if(!NativeLocalLanLink.validCapabilities(caps))close("approved Wi-Fi capabilities changed");
    }
    void propertiesChanged(Network n,LinkProperties properties){
        if(!link.network.equals(n))return;
        proof.invalidate();
        if(!link.same(NativeLocalLanLink.fromProperties(n,properties)))close("approved link properties changed");
    }
    synchronized boolean closed(){return closed;}
    synchronized String summary(){return closed?"Suspended · "+suspensionReason:!proof.valid(SystemClock.elapsedRealtime())?"Holding · verifying approved Wi-Fi":"Approved Wi-Fi · packets out/in "+sent+"/"+received+" · failed "+failed;}
    synchronized String status(){return (closed?"Suspended · next manual Connect rechecks approval · reason "+suspensionReason:!proof.valid(SystemClock.elapsedRealtime())?"Holding · verifying approved Wi-Fi":"Approved current Wi-Fi · active flows "+flows.size())+" · packets out/in "+sent+"/"+received+" · denied "+denied+" · failed "+failed+" · reclaimed "+completed+" · capacity denied "+capacityDenied+" · owner denied "+ownerDenied+" · policy denied "+policyDenied+" · bind/protect/connect/timeout/native/feed failures "+bindFailed+"/"+protectFailed+"/"+connectFailed+"/"+connectTimeout+"/"+nativeFailed+"/"+feedFailed+" · peak/cap "+peakFlows+"/"+LIMIT+" · UID lookup/reuse "+ownerLookups+"/"+ownerReuse+" · UID total/max us "+ownerNanos/1000+"/"+ownerMaxNanos/1000+" · link proof checks "+proofChecks.get()+" total/max us "+proofNanos.get()/1000+"/"+proofMaxNanos.get()/1000+" · proof held "+proofHeld+" · reclaim reset/handshake/complete/error/idle/replaced/policy "+resetReclaimed+"/"+handshakeExpired+"/"+streamCompleted+"/"+streamFailed+"/"+idleReclaimed+"/"+replaced+"/"+policyReclaimed+" · native queue drops "+queueDrops+" · batch polls/packets "+batchPolls+"/"+batchPackets+" · empty polls "+emptyPolls+" · nonempty polls "+nonemptyPolls+" · backoff skips "+backoffSkips+" · connect resets queued "+connectResets+" · pending expired "+pendingExpired+" · proof expiry holds "+proofExpiryHolds+" · uncertain proof holds "+uncertainProofHolds+" · proof retired flows "+proofRetiredFlows;}
    private void retire(Flow f){
        f.retired=true;
        if(f.handle>0){NativeLocalLanBridge.close(f.handle);f.handle=0;}
        if(f.socket!=null)try{f.socket.close();}catch(IOException ignored){}
    }
    @Override public void close(){close("session retired");}
    synchronized void close(String reason){
        if(closed)return;suspensionReason=reason;closed=true;proof.invalidate();verifier.shutdownNow();
        for(Flow f:flows.values())retire(f);flows.clear();workers.shutdownNow();
    }
}
