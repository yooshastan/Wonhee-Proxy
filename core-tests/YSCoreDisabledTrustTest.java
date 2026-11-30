package com.yooshastan.yscore.integration;
public final class YSCoreDisabledTrustTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        String pin="4444a1aca2048dd12f73d52ace2b4c8156635887937bda1f9ceb3ebfe066e951";
        check(BrokerTrust.provisioned());
        check(BrokerTrust.matches(BrokerTrust.PACKAGE,10001,false,false,new String[]{pin}));
        check(!BrokerTrust.matches("other",10001,false,false,new String[]{pin}));
        check(!BrokerTrust.matches(BrokerTrust.PACKAGE,99001,false,false,new String[]{pin}));
        check(!BrokerTrust.matches(BrokerTrust.PACKAGE,10001,true,false,new String[]{pin}));
        check(!BrokerTrust.matches(BrokerTrust.PACKAGE,10001,false,true,new String[]{pin}));
        check(!BrokerTrust.matches(BrokerTrust.PACKAGE,10001,false,false,new String[]{pin,pin}));
        check(!BrokerTrust.matches(BrokerTrust.PACKAGE,10001,false,false,null));
        for(String s:new String[]{"","0".repeat(64),"1fc33005a4796b83b33cc0b3001bdfd499f39dfc068f302e289075b89f5e54bf"})
            check(!BrokerTrust.matches(BrokerTrust.PACKAGE,10001,false,false,new String[]{s}));
        for(int i=1;i<=7;i++)check(ResponseFrame.decode(ResponseFrame.unavailable(i).encode()).status==ResponseFrame.UNAVAILABLE);
    }
}
