package com.yooshastan.yscore.integration;
/** Build-time trust only; no IPC or preference can populate this pin. */
public final class BrokerTrust {
    public static final String PACKAGE="com.yooshastan.yscore.broker";
    public static final String SERVICE="com.yooshastan.yscore.integration.IntegrationBroker";
    // Owner-provisioned public certificate, verified against disabled reference APK.
    // Pin provisioning alone never enables diagnostics.
    private static final String PIN="4444a1aca2048dd12f73d52ace2b4c8156635887937bda1f9ceb3ebfe066e951";
    private BrokerTrust(){}
    public static boolean provisioned(){return PIN.matches("[0-9a-f]{64}");}
    public static boolean matches(String packageName,int uid,boolean shared,boolean multiple,String[] current) {
        int appId=uid%100000;
        return provisioned() && PACKAGE.equals(packageName) && uid>=10000 &&
            appId>=10000 && appId<=19999 && !shared && !multiple &&
            current!=null && current.length==1 && PIN.equals(current[0]);
    }
}
