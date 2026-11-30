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
    private volatile boolean enabled;
    private File target; // IO worker only
    private String session;
    private int seq;
    private long last=-1;
    WonheeResearchRecorder(Context context){
        Context app=context.getApplicationContext();
        enqueue(()->{
            File dir=app.getNoBackupFilesDir();
            if(!BuildConfig.DEBUG||!BuildConfig.YS_RESEARCH||!new File(dir,"ys-research.enabled").isFile())return;
            session=UUID.randomUUID().toString();
            target=new File(dir,"ys-research.jsonl");
            try(FileOutputStream ignored=new FileOutputStream(target,false)){}
            enabled=true;
        });
    }
    boolean due(long now){return enabled&&seq<256&&now>=0&&(last<0||now-last>=5000);}
    void sample(long now,int count,long ready,long generation,long[] tx,long[] rx,long[] drops,
        long attempts,long successes,long[] dns){
        if(!due(now))return;
        last=now;
        int number=++seq;
        final long[] values=new long[22];
        values[0]=count;values[1]=ready;values[2]=generation;
        System.arraycopy(tx,0,values,3,3);System.arraycopy(rx,0,values,6,3);
        System.arraycopy(drops,0,values,9,3);values[12]=attempts;values[13]=successes;
        System.arraycopy(dns,0,values,14,8);
        enqueue(()->{
            if(!enabled||target==null)return;
            long heap=Debug.getNativeHeapAllocatedSize(), at=SystemClock.elapsedRealtime();
            String line=WonheeResearchRecord.encode(BuildConfig.VERSION_CODE,session,number,now,values,at,heap);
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
