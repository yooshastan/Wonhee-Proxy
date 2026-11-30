package com.yooshastan.wonheeproxy;
public final class WonheeResearchRecordTest {
    private static final String ID="bd658504-a68d-4b2d-9a42-4748c34927c1";
    private static void require(boolean ok){if(!ok)throw new AssertionError();}
    public static void main(String[] args){
        long[] v=new long[22];v[0]=2;v[1]=3;
        java.util.Arrays.fill(v,14,22,-1L);
        String s=WonheeResearchRecord.encode(214,ID,1,100,v,120,1024);
        require(s!=null&&s.contains("\"dns_a_queries\":null")&&s.contains("\"native_heap_allocated_bytes\":1024"));
        require(WonheeResearchRecord.encode(214,ID,257,100,v,120,1024)==null);
        require(WonheeResearchRecord.encode(214,"bad",1,100,v,120,1024)==null);
        require(WonheeResearchRecord.encode(214,ID,1,100,v,99,1024)==null);
        v[1]=4;require(WonheeResearchRecord.encode(214,ID,1,100,v,120,1024)==null);
        v[1]=1;v[3]=-1;require(WonheeResearchRecord.encode(214,ID,1,100,v,120,1024)==null);
        System.out.println("Wonhee research encoder: 6 checks passed");
    }
}
