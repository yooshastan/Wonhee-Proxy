package com.yooshastan.yscore.integration;
import java.util.Arrays;
public final class RoleEvidenceTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    static void bad(byte[] raw,int offset,int value){byte[] a=raw.clone();a[offset]=(byte)value;try{RoleEvidence.decode(a);throw new AssertionError("accepted mutation "+offset);}catch(IllegalArgumentException expected){}}
    public static void main(String[] args){
        byte[] ep=new byte[16],sid=new byte[16];ep[0]=1;sid[0]=2;
        for(int req=1;req<=63;req++)for(int own=1;own<=63;own++)if((own&~req)==0){
            for(int cover=0;cover<=63;cover++)if((cover&~own)==0){
                long[] e=new long[6],b=new long[6];
                for(int i=0;i<6;i++)if((cover&(1<<i))!=0){e[i]=i;b[i]=i*100;}
                RoleEvidence r=new RoleEvidence(req,own,cover,cover==0?1:2,ep,sid,7,1000,6000,36000,e,b);
                RoleEvidence d=RoleEvidence.decode(r.encode());
                check(Arrays.equals(d.encode(),r.encode()));check(d.isCurrent(ep,sid,7,req,6000,true));
                check(!d.isCurrent(ep,sid,8,req,6000,true));check(!d.isCurrent(ep,sid,7,req,5999,true));
                check(!d.isCurrent(ep,sid,7,req,36000,true));check(!d.isCurrent(ep,sid,7,req,6000,false));
                check(!d.isCurrent(sid,ep,7,req,6000,true));check(d.externalEgress().equals("not_tested"));
            }
        }
        RoleEvidence r=new RoleEvidence(63,3,1,2,ep,sid,7,1000,6000,36000,new long[]{1,0,0,0,0,0},new long[]{100,0,0,0,0,0});
        byte[] a=r.encode();bad(a,0,0);bad(a,8,2);bad(a,10,0);bad(a,11,0);bad(a,12,4);bad(a,13,1);bad(a,14,1);bad(a,16,0);bad(a,32,0);bad(a,55,0);bad(a,80,255);bad(a,103,1);
        try{RoleEvidence.decode(Arrays.copyOf(a,a.length+1));throw new AssertionError("trailing");}catch(IllegalArgumentException expected){}
        // The explicit covered mask distinguishes zero measured events from absent coverage.
        check(r.events(1)==0&&(r.covered&2)==0);
    }
}
