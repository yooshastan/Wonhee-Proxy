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
    private static final int LIMIT=16;
    private final NativeAppRoutingService service;
    final NativeLocalLanLink link;
    private final NativeLocalLanPolicy.Scope scope;
    private final NativeAppRoutingPolicy policy;
    private final BooleanSupplier live;
    private final ExecutorService workers=Executors.newFixedThreadPool(4);
    private final Map<NativeAppRoutingPolicy.Key,Flow> flows=new HashMap<>();
    private final byte[] output=new byte[1280];
    private boolean closed;
    private long sent,received,denied,failed,completed,capacityDenied,ownerDenied,policyDenied,protectFailed,bindFailed,connectFailed,connectTimeout,nativeFailed,feedFailed;
    private static final class Flow{
        final NativeAppRoutingPolicy.Key key;final int uid;
        final int initialSequence;
        long at,handle;Closeable socket;boolean retired;
        Flow(NativeAppRoutingPolicy.Key k,int u,long now,int seq){key=k;uid=u;at=now;initialSequence=seq;}
    }
    NativeLocalLanRelay(NativeAppRoutingService service,NativeLocalLanLink link,NativeLocalLanPolicy.Scope scope,NativeAppRoutingPolicy policy,BooleanSupplier live){
        this.service=service;this.link=link;this.scope=scope;this.policy=policy;this.live=live;
    }
    private boolean current(){
        return !closed&&live.getAsBoolean()&&link.same(NativeLocalLanLink.read(service.getSystemService(ConnectivityManager.class),link.network));
    }
    private boolean allowed(NativeAppRoutingPolicy.Key key,NativeAppRoutingPolicy.App app){
        return key.remote!=MultiTunnelIpv4Rewriter.parseIpv4(link.local)
            &&NativeLocalLanPolicy.admits(scope,link.network.getNetworkHandle(),scope.generation,link.ranges,true,true,false,false,false,false,policy,key,app);
    }
    synchronized boolean submit(byte[] packet,NativeAppRoutingPolicy.Key key,int uid,NativeAppRoutingPolicy.App app,long now){
        if(!current()){denied++;return false;}
        if(uid<10000){denied++;ownerDenied++;return false;}
        if(!allowed(key,app)){denied++;policyDenied++;return false;}
        Flow f=flows.get(key);
        int seq=key.proto==6?NativeAppRoutingPolicy.ip(packet,24):0;
        if(f!=null&&key.proto==6&&NativeAppRoutingPolicy.syn(packet)&&seq!=f.initialSequence){
            if(f.uid!=uid){denied++;return false;}
            flows.remove(key);retire(f);f=null;
        }
        if(f!=null){
            if(f.uid!=uid||f.retired){denied++;return false;}
            f.at=now;
            if(f.handle<=0)return true; // bounded pending connection; TCP retries
            if(NativeLocalLanBridge.feed(f.handle,packet)==1){
                sent++;
                if(key.proto==6&&(packet[33]&4)!=0){flows.remove(key);retire(f);completed++;}
                return true;
            }
            failed++;feedFailed++;return false;
        }
        if(flows.size()>=LIMIT){denied++;capacityDenied++;return false;}
        if(key.proto==6&&!NativeAppRoutingPolicy.syn(packet)){denied++;ownerDenied++;return false;}
        f=new Flow(key,uid,now,seq);flows.put(key,f);
        final Flow pending=f;
        try{workers.execute(()->open(pending,packet,app));return true;}
        catch(RejectedExecutionException e){flows.remove(key);failed++;return false;}
    }
    private synchronized boolean attach(Flow f,Closeable socket,NativeAppRoutingPolicy.App app){
        if(f.retired||flows.get(f.key)!=f||!current()||!allowed(f.key,app))return false;
        f.socket=socket;return true;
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
                    synchronized(this){if(f.retired||!current()||!allowed(f.key,app)||!service.protectLocal(fd.getFd(),link.network))return;}
                    stage="connect";tcp.connect(dest,3000);
                    stage="native";keep=activate(f,fd,first,app);
                }
            }else{
                DatagramSocket udp=new DatagramSocket(null);socket=udp;
                if(!attach(f,udp,app))return;
                udp.bind(new InetSocketAddress(local,0));
                try(ParcelFileDescriptor fd=ParcelFileDescriptor.fromDatagramSocket(udp)){
                    stage="protect";
                    synchronized(this){if(f.retired||!current()||!allowed(f.key,app)||!service.protectLocal(fd.getFd(),link.network))return;}
                    stage="connect";udp.connect(dest);
                    stage="native";keep=activate(f,fd,first,app);
                }
            }
        }catch(SocketTimeoutException timeout){stage="timeout";}
        catch(Exception|LinkageError ignored){/* Aggregate counts only. */}
        finally{
            if(!keep){
                synchronized(this){if(flows.get(f.key)==f){flows.remove(f.key);retire(f);failed++;
                    switch(stage){case "bind":bindFailed++;break;case "protect":protectFailed++;break;case "connect":connectFailed++;break;case "timeout":connectTimeout++;break;default:nativeFailed++;}}}
                if(socket!=null)try{socket.close();}catch(IOException ignored){}
            }
        }
    }
    private synchronized boolean activate(Flow f,ParcelFileDescriptor fd,byte[] first,NativeAppRoutingPolicy.App app){
        if(f.retired||flows.get(f.key)!=f||!current()||!allowed(f.key,app))return false;
        long h=NativeLocalLanBridge.create(fd.getFd(),f.key.remote,f.key.localPort,f.key.remotePort,f.key.proto);
        if(h<=0)return false;
        f.handle=h;
        if(NativeLocalLanBridge.feed(h,first)!=1)return false;
        sent++;return true;
    }
    synchronized List<byte[]> poll(long now,Map<Integer,NativeAppRoutingPolicy.App> owners){
        if(!current()){close();return Collections.emptyList();}
        List<byte[]> replies=new ArrayList<>();
        Iterator<Flow> it=flows.values().iterator();
        while(it.hasNext()){
            Flow f=it.next();
            long ttl=f.key.proto==6?300000:60000;
            if(now-f.at>=ttl||!allowed(f.key,owners.get(f.uid))){it.remove();retire(f);continue;}
            if(f.handle<=0)continue;
            boolean finished=false;
            for(int k=0;k<8;k++){
                int n=NativeLocalLanBridge.poll(f.handle,output);
                if(n==-2){finished=true;break;}
                if(n<=0){if(n<0){failed++;nativeFailed++;finished=true;}break;}
                byte[] b=Arrays.copyOf(output,n);
                if(!f.key.equals(NativeAppRoutingPolicy.key(b,true))){denied++;continue;}
                replies.add(b);received++;f.at=now;
            }
            if(finished){it.remove();retire(f);completed++;}
        }
        return replies;
    }
    synchronized void linkChanged(Network n,boolean lost){
        if(link.network.equals(n)&&(lost||!link.same(NativeLocalLanLink.read(service.getSystemService(ConnectivityManager.class),n))))close();
    }
    synchronized boolean closed(){return closed;}
    synchronized String status(){return (closed?"Suspended · approve again for next connection":"Approved current Wi-Fi · active flows "+flows.size())+" · packets out/in "+sent+"/"+received+" · denied "+denied+" · failed "+failed+" · reclaimed "+completed+" · capacity denied "+capacityDenied+" · owner denied "+ownerDenied+" · policy denied "+policyDenied+" · bind/protect/connect/timeout/native/feed failures "+bindFailed+"/"+protectFailed+"/"+connectFailed+"/"+connectTimeout+"/"+nativeFailed+"/"+feedFailed;}
    private void retire(Flow f){
        f.retired=true;
        if(f.handle>0){NativeLocalLanBridge.close(f.handle);f.handle=0;}
        if(f.socket!=null)try{f.socket.close();}catch(IOException ignored){}
    }
    @Override public synchronized void close(){
        if(closed)return;closed=true;
        for(Flow f:flows.values())retire(f);flows.clear();workers.shutdownNow();
    }
}
