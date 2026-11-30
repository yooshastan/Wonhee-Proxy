package com.yooshastan.wonheeproxy;

/** Pure bounded wire encoder; no free-text payloads or identifiers beyond ephemeral session. */
final class WonheeResearchRecord {
    private static final String[] KEYS={"peer_count","ready_mask","dns_generation",
        "a_tx_bytes","b_tx_bytes","home_tx_bytes","a_rx_bytes","b_rx_bytes","home_rx_bytes",
        "a_queue_drops","b_queue_drops","home_queue_drops","recovery_attempts","recovery_successes",
        "dns_a_queries","dns_a_failed","dns_a_latency_samples","dns_a_latency_total_ms",
        "dns_b_queries","dns_b_failed","dns_b_latency_samples","dns_b_latency_total_ms"};
    static String encode(int build,String session,int seq,long now,long[] v,long memoryAt,long heap) {
        if(build<=0||session==null||!session.matches("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")||
            seq<1||seq>256||now<0||v==null||v.length!=KEYS.length||v[0]<1||v[0]>3||
            v[1]<0||v[1]>7||(v[1]&~((1L<<v[0])-1))!=0||memoryAt<now||heap<0)return null;
        for(int i=0;i<v.length;i++)if(v[i]<(i>=14?-1:0))return null;
        StringBuilder b=new StringBuilder("{\"schema\":1,\"app\":\"wonhee\",\"build\":").append(build)
            .append(",\"clock\":\"android_elapsed_ms\",\"session_id\":\"").append(session)
            .append("\",\"seq\":").append(seq).append(",\"elapsed_ms\":").append(now)
            .append(",\"event\":\"vpn_active_snapshot\"");
        for(int i=0;i<v.length;i++){
            b.append(",\"").append(KEYS[i]).append("\":");
            if(v[i]<0)b.append("null");else b.append(v[i]);
        }
        return b.append(",\"native_heap_sample_elapsed_ms\":").append(memoryAt)
            .append(",\"native_heap_allocated_bytes\":").append(heap).append("}\n").toString();
    }
    private WonheeResearchRecord(){}
}
