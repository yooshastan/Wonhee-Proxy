package com.yooshastan.yscore.integration;
public final class YSCoreDisabledTrustTest {
    public static void main(String[] args){
        if(BrokerTrust.provisioned())throw new AssertionError("unexpected pin");
        String[] candidates={"","0".repeat(64),"1fc33005a4796b83b33cc0b3001bdfd499f39dfc068f302e289075b89f5e54bf"};
        for(String s:candidates)if(BrokerTrust.matches(BrokerTrust.PACKAGE,10001,false,false,new String[]{s}))throw new AssertionError("unprovisioned trust accepted");
        for(int i=1;i<=7;i++)if(ResponseFrame.decode(ResponseFrame.unavailable(i).encode()).status!=ResponseFrame.UNAVAILABLE)throw new AssertionError("unavailable");
    }
}
