package com.yooshastan.yscore.integration;
public final class DiagnosticLifecycleTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    static final byte[] E={1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},S={2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    static RoleEvidence record(long g,int mask){return new RoleEvidence(mask,mask,0,1,E,S,g,10,10,40,new long[6],new long[6]);}
    public static void main(String[] a){
        DiagnosticLifecycle d=new DiagnosticLifecycle();
        check(!d.begin(E,S,true,true,true));d.optIn();
        check(!d.begin(E,S,false,true,true));check(d.requestRevision()==-1);
        check(!d.begin(E,S,true,true,true));d.optIn();
        check(d.begin(E,S,true,true,true));check(d.generationChanged(1,3));
        long r=d.requestRevision();check(d.requestRevision()==-1);check(d.accept(r,record(1,3),10,true,true));check(d.current(10,true,true)!=null);check(!d.accept(r,record(1,3),10,true,true));
        check(d.generationChanged(2,63));check(d.current(11,true,true)==null);
        check(!d.accept(r,record(1,3),11,true,true));
        long r2=d.requestRevision();check(!d.accept(r2,record(2,3),11,true,true));check(!d.accept(r2,record(2,63),11,true,true));r2=d.requestRevision();check(d.accept(r2,record(2,63),11,true,true));
        check(d.current(40,true,true)==null);check(!d.accept(r2,record(2,63),40,true,true));
        d.serviceLost();check(!d.begin(E,S,true,true,true));check(d.requestRevision()==-1);
        d.optIn();check(d.begin(E,S,true,true,true));check(d.generationChanged(1,3));
        check(d.current(41,true,false)==null);check(d.requestRevision()==-1);
        d.optIn();check(d.begin(E,S,true,true,true));check(d.generationChanged(-1L,3));check(!d.generationChanged(1,3));
        d.optIn();check(d.begin(E,S,true,true,true));check(d.generationChanged(1,3));d.disconnect();
        check(d.requestRevision()==-1);check(!d.begin(E,S,true,true,true));
    }
}
