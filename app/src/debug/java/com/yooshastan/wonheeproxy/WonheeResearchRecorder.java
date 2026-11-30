package com.yooshastan.wonheeproxy;

import android.content.Context;
import android.os.Debug;
import android.os.SystemClock;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Research debug variant and explicit private marker required. No IPC or network. */
final class WonheeResearchRecorder {
    private static final ThreadPoolExecutor IO=new ThreadPoolExecutor(1,1,10,TimeUnit.SECONDS,
        new ArrayBlockingQueue<Runnable>(16),new ThreadPoolExecutor.DiscardPolicy());
    static {IO.allowCoreThreadTimeOut(true);}
    private static WonheeResearchRecorder activeWriter; // IO worker only
    private volatile boolean enabled;
    private int build; // installed package version, IO worker only
    private File target; // IO worker only
    private String session;
    private int seq;
    private long last=-1;
    WonheeResearchRecorder(Context context){
        Context app=context.getApplicationContext();
        enqueue(()->{
            File dir=app.getNoBackupFilesDir();
            if(!BuildConfig.DEBUG||!BuildConfig.YS_RESEARCH||!new File(dir,"ys-research.enabled").isFile())return;
            android.content.pm.PackageInfo info=app.getPackageManager().getPackageInfo(app.getPackageName(),0);
            long installed=android.os.Build.VERSION.SDK_INT>=28?info.getLongVersionCode():info.versionCode;
            if(installed<=0||installed>Integer.MAX_VALUE)return;
            build=(int)installed;
            session=UUID.randomUUID().toString();
            target=ResearchRetention.rotate(dir);
            if(activeWriter!=null)activeWriter.enabled=false;
            activeWriter=this;
            enabled=true;
        });
    }
    boolean due(long now){return enabled&&now>=0&&(last<0||now-last>=15000);}
    void sample(long now,int count,long ready,long generation,long[] tx,long[] rx,long[] drops,
        long attempts,long successes,long[] dns){
        if(!due(now))return;
        last=now;
        final long[] values=new long[22];
        values[0]=count;values[1]=ready;values[2]=generation;
        System.arraycopy(tx,0,values,3,3);System.arraycopy(rx,0,values,6,3);
        System.arraycopy(drops,0,values,9,3);values[12]=attempts;values[13]=successes;
        System.arraycopy(dns,0,values,14,8);
        enqueue(()->{
            if(!enabled||activeWriter!=this||target==null)return;
            if(!new File(target.getParentFile(),"ys-research.enabled").isFile()){enabled=false;return;}
            // Reserve a conservative bound for the next numeric record.
            if(seq>=256||target.length()>131072-4096){
                target=ResearchRetention.rotate(target.getParentFile());
                session=UUID.randomUUID().toString();seq=0;
            }
            int number=++seq;
            long heap=Debug.getNativeHeapAllocatedSize(), at=SystemClock.elapsedRealtime();
            String line=WonheeResearchRecord.encode(build,session,number,now,values,at,heap);
            if(line==null)return;
            byte[] bytes=line.getBytes(StandardCharsets.US_ASCII);
            if(target.length()+bytes.length>131072){enabled=false;return;}
            try(FileOutputStream out=new FileOutputStream(target,true)){out.write(bytes);}
        });
    }
    private interface Work {void run() throws Exception;}
    private void enqueue(Work work){
        try{IO.execute(()->{try{work.run();}catch(Exception ex){enabled=false;target=null;}});}
        catch(RuntimeException ignored){enabled=false;}
    }
}
