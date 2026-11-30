package com.yooshastan.wonheeproxy;

/** Pure, bounded preview safety rules; never opens a socket or chooses a fallback. */
final class NativeRoutingSafety {
    static final long BOOTSTRAP_BUDGET_MS=60000L, BOOTSTRAP_IO_MS=7500L;
    static final long ISOLATION_MS=90000L;
    static boolean retryBootstrap(String code,int attempt,long remaining,boolean stopped){
        return !stopped&&attempt==0&&remaining>=1000L&&
            ("connect/CONNECT".equals(code)||"connect/TIMEOUT".equals(code)||"tls-handshake/TIMEOUT".equals(code)||
             "doh-read/TIMEOUT".equals(code)||"dot-read/TIMEOUT".equals(code));
    }
    static boolean isolationAllowed(int role,int count,int dnsRole){
        return role>=0&&role<count&&role!=dnsRole;
    }
    static boolean isolationAllowed(int role,int count,int dnsRole,boolean splitDns){
        return role>=0&&role<count&&(splitDns||role!=dnsRole);
    }
    static boolean held(int role,int testRole,long now,long until){
        return role>=0&&role==testRole&&now<until;
    }
    // Explicit single Exit A, or both public exits mandatory. Only Home can be unavailable.
    static int peerCount(boolean single,boolean home,boolean rootGuard){
        if(single&&(home||rootGuard))throw new IllegalArgumentException("SINGLE_REQUIRES_STANDARD_WITHOUT_HOME");
        return single?1:home?3:2;
    }
    // Offline setup readiness: profile import is not activation. Report the
    // first actionable blocker without mutating any chosen route or mode.
    static String setupProblem(boolean single,boolean home,boolean enhanced,boolean hasA,boolean hasB,boolean hasHome,boolean confirmed,int fallback,int dns){
        if(single&&home)return "CHOOSE_ONE_TOPOLOGY";
        if(single&&enhanced)return "SINGLE_REQUIRES_STANDARD";
        if(!hasA)return "exit-a/PROFILE_MISSING";
        if(!single&&!hasB)return "exit-b/PROFILE_MISSING";
        if(home&&!hasHome)return "home/PROFILE_MISSING";
        if(home&&!confirmed)return "HOME_CONFIRMATION_REQUIRED";
        if(single&&(fallback!=0||dns!=0))return "SINGLE_REQUIRES_STANDARD_EXIT_A";
        return "";
    }
    static boolean activeRole(int role,int count){return count>=1&&count<=3&&role>=0&&role<count;}
    static boolean internetReady(int count,long[] ages){
        return activeRole(0,count)&&ages!=null&&ages.length>=count&&ages[0]>=0&&(count==1||ages[1]>=0);
    }
    static boolean homeUnavailable(int count,long[] ages){
        return count==3&&(ages==null||ages.length<3||ages[2]<0);
    }
    static boolean peerTrafficAllowed(int role,int count,long[] ages){
        return role>=0&&role<count&&internetReady(count,ages)&&ages[role]>=0;
    }
    static boolean verifiedRole(int role,int count,long[] ages){
        return activeRole(role,count)&&ages!=null&&ages.length>=count&&ages[role]>=0;
    }
    static boolean anyInternetReady(int count,long[] ages){
        return verifiedRole(0,count,ages)||verifiedRole(1,count,ages);
    }
    private NativeRoutingSafety(){}
}
