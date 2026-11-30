package com.yooshastan.yscore.integration;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** One-shot optional negotiation. Never invoked from packet, recovery or UI paths.
 * Does not grant a capability. A synchronous Binder call has no hard cancellation
 * guarantee, so callers must isolate it from routing and avoid automatic retries.
 * Not wired into Wonhee until local opt-in and device boundary review. */
public final class OptionalCoreNegotiator {
    public enum Result { DISABLED, UNAVAILABLE, COMPATIBLE_NO_CAPABILITIES }
    private final Context context;
    private final AtomicBoolean used=new AtomicBoolean();
    public OptionalCoreNegotiator(Context context){this.context=context.getApplicationContext();}
    public Result negotiate(boolean explicitOptIn){
        if(!explicitOptIn)return Result.DISABLED;
        if(Looper.myLooper()==Looper.getMainLooper()||!used.compareAndSet(false,true))return Result.UNAVAILABLE;
        ComponentName target=PlatformBrokerIdentity.trustedComponent(context);
        if(target==null)return Result.UNAVAILABLE;
        Connection c=new Connection(target);
        boolean bound=false;
        try {
            bound=context.bindService(new Intent().setComponent(target),c,Context.BIND_AUTO_CREATE);
            if(!bound||!c.latch.await(5,TimeUnit.SECONDS))return Result.UNAVAILABLE;
            IBinder remote=c.remote;
            if(remote==null||c.dead||!target.equals(PlatformBrokerIdentity.trustedComponent(context)))return Result.UNAVAILABLE;
            Parcel data=Parcel.obtain(),reply=Parcel.obtain();
            try {
                data.writeInterfaceToken("com.yooshastan.yscore.integration.v1");
                data.writeByteArray(RequestFrame.negotiate().encode());
                if(!remote.transact(IBinder.FIRST_CALL_TRANSACTION,data,reply,0))return Result.UNAVAILABLE;
                if(reply.dataSize()>256||reply.hasFileDescriptors())return Result.UNAVAILABLE;
                reply.readException();
                byte[] offer=reply.createByteArray();
                return reply.dataAvail()==0&&!c.dead&&remote.isBinderAlive()&&
                    target.equals(PlatformBrokerIdentity.trustedComponent(context))&&CapabilityOffer.isDisabledOffer(offer)
                    ?Result.COMPATIBLE_NO_CAPABILITIES:Result.UNAVAILABLE;
            } finally {data.recycle();reply.recycle();}
        } catch(InterruptedException e){Thread.currentThread().interrupt();return Result.UNAVAILABLE;}
        catch(Exception|LinkageError e){return Result.UNAVAILABLE;}
        finally{c.dead=true;c.remote=null;if(bound)try{context.unbindService(c);}catch(RuntimeException ignored){}}
    }
    private static final class Connection implements ServiceConnection{
        final ComponentName target;final CountDownLatch latch=new CountDownLatch(1);
        volatile IBinder remote;volatile boolean dead;
        Connection(ComponentName t){target=t;}
        @Override public void onServiceConnected(ComponentName n,IBinder b){if(!dead&&target.equals(n))remote=b;latch.countDown();}
        @Override public void onServiceDisconnected(ComponentName n){dead=true;remote=null;latch.countDown();}
        @Override public void onBindingDied(ComponentName n){onServiceDisconnected(n);}
        @Override public void onNullBinding(ComponentName n){onServiceDisconnected(n);}
    }
}
