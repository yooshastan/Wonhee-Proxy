package com.yooshastan.wonheeproxy;
public final class NativeTunnelLabelsTest{
    static void check(boolean ok){if(!ok)throw new AssertionError();}
    public static void main(String[] args)throws Exception{
        String a=NativeTunnelLabels.identity("synthetic config A"),b=NativeTunnelLabels.identity("synthetic config B");
        check(!a.equals(b));
        check(NativeTunnelLabels.boundLabel(a,a,"  Netherlands  ").equals("Netherlands"));
        check(NativeTunnelLabels.boundLabel(b,a,"Netherlands").isEmpty());
        check(NativeTunnelLabels.boundLabel(null,a,"Netherlands").isEmpty());
        check(NativeTunnelLabels.boundLabel(a,a,"bad\nname").isEmpty());
        check(NativeTunnelLabels.boundLabel(a,a,"bad\u202ename").isEmpty());
        check(NativeTunnelLabels.boundLabel(a,a,"x".repeat(49)).isEmpty());
        check(NativeTunnelLabels.normalize("  ").isEmpty());
        check(NativeTunnelLabels.normalize("홈").equals("홈"));
        System.out.println("Profile display labels: identity binding, bounds and formatting denial PASS");
    }
}
