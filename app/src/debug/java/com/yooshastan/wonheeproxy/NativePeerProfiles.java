package com.yooshastan.wonheeproxy;

import android.content.Context;
import com.wireguard.config.Config;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

final class NativePeerProfiles {
    static final String[] SLOTS={"Exit A","Exit B","Home"};
    static final String[] IDS={"exit-a","exit-b","home"};
    static final int LIMIT=32768;
    private NativePeerProfiles() {}
    // Only fixed reason codes and slot labels may cross the diagnostic boundary.
    static final class Rejected extends IllegalArgumentException {
        final String code;
        Rejected(String code) { super(code); this.code=code; }
    }
    private static Rejected reject(int slot,String reason) {
        return new Rejected(IDS[slot]+"/"+reason);
    }
    static Config parse(InputStream stream) throws Exception {
        if(stream==null) throw new IllegalArgumentException();
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        byte[] buffer=new byte[4096];
        byte[] data=null;
        try {
            int n;
            while((n=stream.read(buffer))!=-1) {
                if(out.size()+n>LIMIT) throw new IllegalArgumentException();
                out.write(buffer,0,n);
            }
            data=out.toByteArray();
            return Config.parse(new ByteArrayInputStream(data));
        } finally { Arrays.fill(buffer,(byte)0); if(data!=null) Arrays.fill(data,(byte)0); }
    }
    static void save(Context context,int slot,InputStream stream) throws Exception {
        Config c;
        try { c=parse(stream); }
        catch(Exception failure) { throw reject(slot,"PARSE_OR_SIZE_REJECTED"); }
        checkedCanonical(c,slot,true);
        // Check other slots before writing; an existing duplicate can be repaired
        // by replacing either conflicting slot with a distinct configuration.
        SecureTunnelProfileStore.Profile[] existing=load(context);
        String pair=identity(c);
        for(int i=0;i<existing.length;i++)if(i!=slot&&existing[i]!=null){
            Config other=parse(new ByteArrayInputStream(existing[i].configuration.getBytes(StandardCharsets.UTF_8)));
            if(pair.equals(identity(other)))throw reject(slot,"DUPLICATE_PEER_IDENTITY_WITH_"+IDS[i]);
        }
        try { new SecureTunnelProfileStore(context).save(new SecureTunnelProfileStore.Profile(SLOTS[slot],c.toWgQuickString())); }
        catch(Exception failure) { throw reject(slot,"ENCRYPTED_SAVE_FAILED"); }
    }
    private static String identity(Config c){
        if(c.getPeers().size()!=1)throw new IllegalArgumentException();
        return c.getInterface().getKeyPair().getPublicKey().toBase64()+":"+c.getPeers().get(0).getPublicKey().toBase64();
    }
    // Read-only, fixed labels and booleans only; no keys, addresses or hashes.
    static String audit(Context context,String homeScope){
        try{
            SecureTunnelProfileStore.Profile[] slots=load(context);
            String[] identities=new String[3];
            StringBuilder out=new StringBuilder();
            for(int i=0;i<3;i++){
                if(i>0)out.append("\n");
                out.append(SLOTS[i]).append(": ");
                if(slots[i]==null){out.append("missing");continue;}
                try{
                    Config c=parse(new ByteArrayInputStream(slots[i].configuration.getBytes(StandardCharsets.UTF_8)));
                    String canonical=checkedCanonical(c,i,true);
                    identities[i]=identity(c);
                    out.append("parsed; peer format valid");
                    String local=null;
                    for(String line:c.toWgQuickString().split("\\n"))if(line.startsWith("Address = ")){
                        for(String item:line.substring("Address = ".length()).split(",")){
                            String ip=item.trim().split("/",-1)[0];
                            if(ip.contains(":"))continue;
                            if(local!=null)throw new IllegalArgumentException();
                            MultiTunnelIpv4Rewriter.parseIpv4(ip);local=ip;
                        }
                    }
                    if(local==null){out.append("; IPv4 missing");continue;}
                    if(i==2&&(homeScope==null||homeScope.isEmpty())){out.append("; Home confirmation required");continue;}
                    if(RootlessNativeBridge.validatePeerProfile(canonical)==9){out.append("; native scope check deferred until secure endpoint resolution");continue;}
                    int status=RootlessNativeBridge.validateRouteScope(IDS[i],canonical,local,i==2?homeScope:"");
                    out.append("; native scope ").append(status==1?"valid":"refused (code "+status+")");
                }catch(Exception|LinkageError e){out.append("validation refused");}
            }
            for(int i=0;i<3;i++)for(int j=0;j<i;j++)
                if(identities[i]!=null&&identities[i].equals(identities[j]))
                    out.append("\nDuplicate identity: ").append(SLOTS[j]).append(" / ").append(SLOTS[i]);
            return out.toString();
        }catch(Exception|LinkageError e){return "Profile inventory unavailable";}
    }
    static SecureTunnelProfileStore.Profile[] load(Context context) throws Exception {
        SecureTunnelProfileStore.Profile[] slots=new SecureTunnelProfileStore.Profile[3];
        for(SecureTunnelProfileStore.Profile p:new SecureTunnelProfileStore(context).load())
            for(int i=0;i<3;i++) if(SLOTS[i].equalsIgnoreCase(p.name)){
                if(slots[i]!=null)throw reject(i,"DUPLICATE_SLOT_NAME");
                slots[i]=p;
            }
        return slots;
    }
    static byte[] archivePayload(Context context)throws Exception{
        SecureTunnelProfileStore.Profile[] slots=load(context);
        int schema=NativeProfileArchive.payloadSchema(slots[0]!=null,slots[1]!=null,slots[2]!=null);
        org.json.JSONArray profiles=new org.json.JSONArray();
        for(int i=0;i<slots.length;i++)if(slots[i]!=null){
            profiles.put(new org.json.JSONObject().put("slot",IDS[i]).put("configuration",slots[i].configuration));
        }
        byte[] payload=new org.json.JSONObject().put("schema",schema).put("profiles",profiles).toString().getBytes(StandardCharsets.UTF_8);
        if(payload.length>NativeProfileArchive.MAX_CLEAR){Arrays.fill(payload,(byte)0);throw new IllegalArgumentException();}
        return payload;
    }
    static void restoreArchive(Context context,byte[] payload,java.util.function.BooleanSupplier allowed)throws Exception{
        if(payload==null||payload.length>NativeProfileArchive.MAX_CLEAR||!allowed.getAsBoolean())throw new IllegalArgumentException();
        org.json.JSONObject doc=new org.json.JSONObject(new String(payload,StandardCharsets.UTF_8));
        if(doc.length()!=2||!(doc.get("schema") instanceof Integer) )throw new IllegalArgumentException();
        int schema=doc.getInt("schema");
        if(schema!=1&&schema!=2)throw new IllegalArgumentException();
        org.json.JSONArray items=doc.getJSONArray("profiles");
        if(items.length()<1||items.length()>3)throw new IllegalArgumentException();
        SecureTunnelProfileStore.Profile[] slots=new SecureTunnelProfileStore.Profile[3];
        Set<String> pairs=new HashSet<>();
        for(int i=0;i<items.length();i++){
            org.json.JSONObject item=items.getJSONObject(i);
            if(item.length()!=2||!(item.get("slot") instanceof String)||!(item.get("configuration") instanceof String))throw new IllegalArgumentException();
            int slot=Arrays.asList(IDS).indexOf(item.getString("slot"));
            if(slot<0||slots[slot]!=null)throw new IllegalArgumentException();
            byte[] data=item.getString("configuration").getBytes(StandardCharsets.UTF_8);
            Config config;try{config=parse(new ByteArrayInputStream(data));}finally{Arrays.fill(data,(byte)0);}
            checkedCanonical(config,slot,true);
            String pair=config.getInterface().getKeyPair().getPublicKey().toBase64()+":"+config.getPeers().get(0).getPublicKey().toBase64();
            if(!pairs.add(pair))throw new IllegalArgumentException();
            slots[slot]=new SecureTunnelProfileStore.Profile(SLOTS[slot],config.toWgQuickString());
        }
        if(!NativeProfileArchive.validPayloadSchema(schema,slots[0]!=null,slots[1]!=null,slots[2]!=null)||!allowed.getAsBoolean())throw new IllegalArgumentException();
        // All profile parsing and identity validation precede the single encrypted store write.
        new SecureTunnelProfileStore(context).replaceNamedProfiles(Arrays.asList(SLOTS),Arrays.asList(slots));
    }
    private static String checkedCanonical(Config c,int slot,boolean allowHostname) {
        if(c.getPeers().size()!=1) throw reject(slot,"REQUIRES_ONE_PEER");
        String stripped;
        try { stripped=RootIsolatedWireGuardSetconfCodec.stripCanonicalQuick(c.toWgQuickString()); }
        catch(IllegalArgumentException failure) { throw reject(slot,"CANONICAL_FIELDS_REJECTED"); }
        if(!RootlessNativeBridge.available()) throw reject(slot,"NATIVE_LIBRARY_UNAVAILABLE");
        int code=RootlessNativeBridge.validatePeerProfile(stripped);
        if(code!=1 && !(allowHostname && code==9)) throw reject(slot,nativeReason(code));
        return stripped;
    }
    static String nativeReason(int code) {
        switch(code) {
            case 2: return "NATIVE_FORMAT_REJECTED";
            case 3: return "PRIVATE_KEY_FORMAT_REJECTED";
            case 4: return "PUBLIC_KEY_FORMAT_REJECTED";
            case 5: return "SELF_PEER_IDENTITY_REJECTED";
            case 6: return "ALLOWED_IPS_REJECTED";
            case 7: return "PORT_OR_KEEPALIVE_REJECTED";
            case 8: return "PRESHARED_KEY_FORMAT_REJECTED";
            case 9: return "HOSTNAME_REQUIRES_NUMERIC_IP";
            case 10: return "ENDPOINT_ADDRESS_OR_PORT_REJECTED";
            default: return "NATIVE_PROFILE_REJECTED";
        }
    }
    // Explicit, temporary numeric override applies only to hostname endpoints.
    // Original port and all peer keys remain unchanged; resolution is supplied explicitly.
    private static String applyOverride(String canonical,String override,int slot) {
        int code=RootlessNativeBridge.validatePeerProfile(canonical);
        if(code==1) return canonical;
        if(code!=9) throw reject(slot,nativeReason(code));
        String ip=override==null?"":override.trim();
        if(ip.isEmpty()) throw reject(slot,"HOSTNAME_REQUIRES_NUMERIC_IP");
        if(ip.length()>64 || !ip.matches("[0-9a-fA-F:.]+") || (!ip.contains(".") && !ip.contains(":")))
            throw reject(slot,"NUMERIC_OVERRIDE_REJECTED");
        String[] lines=canonical.split("\\n",-1);
        int found=0;
        for(int i=0;i<lines.length;i++) if(lines[i].startsWith("Endpoint = ")) {
            String original=lines[i].substring("Endpoint = ".length());
            int colon=original.lastIndexOf(':');
            if(colon<1) throw reject(slot,"ENDPOINT_ADDRESS_OR_PORT_REJECTED");
            lines[i]="Endpoint = "+(ip.contains(":")?"["+ip+"]":ip)+original.substring(colon);
            found++;
        }
        String result=String.join("\n",lines);
        if(found!=1 || RootlessNativeBridge.validatePeerProfile(result)!=1)
            throw reject(slot,"NUMERIC_OVERRIDE_REJECTED");
        return result;
    }
    static void requireHomeRoute(String config,String cidr){
        if(!NativeHomeRoutes.covers(config,cidr))throw reject(2,"HOME_CIDR_NOT_COVERED");
    }
    static void requireSavedHomeRoute(Context context,String cidr)throws Exception{
        SecureTunnelProfileStore.Profile profile;
        try{profile=load(context)[2];}catch(Exception e){throw new Rejected("ENCRYPTED_STORE_UNAVAILABLE");}
        if(profile==null)throw reject(2,"PROFILE_MISSING");
        requireHomeRoute(profile.configuration,cidr);
    }
    static java.util.Set<Integer> requireSavedHomeDns(Context context,String scope,String selected)throws Exception{
        if(selected==null||selected.isEmpty())return java.util.Collections.emptySet();
        SecureTunnelProfileStore.Profile profile;
        try{profile=load(context)[2];}catch(Exception e){throw new Rejected("ENCRYPTED_STORE_UNAVAILABLE");}
        if(profile==null)throw reject(2,"PROFILE_MISSING");
        try{return NativeHomeRoutes.authorizedDns(profile.configuration,scope,selected);}
        catch(IllegalArgumentException e){throw reject(2,"HOME_DNS_NOT_AUTHORIZED");}
    }
    // Shared read-only preflight for the editable and saved connection intents.
    // No endpoint resolution, native socket creation or configuration writes.
    static void validateOffline(Context context,android.content.Intent config)throws Exception{
        boolean home=config.getBooleanExtra("home",false),single=config.getBooleanExtra("singleExit",false);
        String scope=config.getStringExtra("homeCidr"),dns=config.getStringExtra("homeDnsHosts");
        if(scope==null)scope="";
        if(dns==null)dns="";
        String[] checked=prepare(context,home,config.getStringArrayExtra("overrides"),new String[3],null,true,single,scope,dns);
        try{if(home)requireHomeRoute(checked[2],scope);}finally{Arrays.fill(checked,null);}
    }
    static String[] prepare(Context context,boolean home,String[] overrides) throws Exception {
        return prepare(context,home,overrides,null);
    }
    static String[] prepare(Context context,boolean home,String[] overrides,String[] localAddresses) throws Exception {
        return prepare(context,home,overrides,localAddresses,null,true);
    }
    static String[] prepare(Context context,boolean home,String[] overrides,String[] localAddresses,NativeEndpointBootstrap resolver,boolean offline) throws Exception {
        return prepare(context,home,overrides,localAddresses,resolver,offline,false);
    }
    static String[] prepare(Context context,boolean home,String[] overrides,String[] localAddresses,NativeEndpointBootstrap resolver,boolean offline,boolean single) throws Exception {
        return prepare(context,home,overrides,localAddresses,resolver,offline,single,"","");
    }
    static String[] prepare(Context context,boolean home,String[] overrides,String[] localAddresses,NativeEndpointBootstrap resolver,boolean offline,boolean single,String homeScope,String homeDns) throws Exception {
        SecureTunnelProfileStore.Profile[] slots;
        try { slots=load(context); }
        catch(Exception failure) { throw new Rejected("ENCRYPTED_STORE_UNAVAILABLE"); }
        if(!home&&!homeDns.isEmpty())throw new Rejected("HOME_DNS_NOT_AUTHORIZED");
        int count=NativeRoutingSafety.peerCount(single,home,false);
        String[] configs=new String[count];
        java.util.Map<String,Integer> pairs=new java.util.HashMap<>();
        for(int i=0;i<count;i++) {
            if(slots[i]==null) throw reject(i,"PROFILE_MISSING");
            byte[] data=slots[i].configuration.getBytes(StandardCharsets.UTF_8);
            Config c;
            try { c=parse(new ByteArrayInputStream(data)); }
            catch(Exception failure) { throw reject(i,"STORED_PROFILE_PARSE_REJECTED"); }
            finally {Arrays.fill(data,(byte)0);}
            if(localAddresses!=null) {
                String address=null;
                for(String line:c.toWgQuickString().split("\\n")) if(line.startsWith("Address = ")) {
                    for(String part:line.substring("Address = ".length()).split(",")) {
                        String ip=part.trim().split("/",-1)[0];
                        if(ip.contains(":")) continue;
                        if(address!=null) throw reject(i,"MULTIPLE_IPV4_ADDRESSES");
                        try {MultiTunnelIpv4Rewriter.parseIpv4(ip);} catch(IllegalArgumentException invalid){throw reject(i,"IPV4_ADDRESS_REJECTED");}
                        address=ip;
                    }
                }
                if(address==null) throw reject(i,"IPV4_ADDRESS_MISSING");
                localAddresses[i]=address;
            }
            if(i==2&&!homeDns.isEmpty()){
                try{NativeHomeRoutes.authorizedDns(c.toWgQuickString(),homeScope,homeDns);}
                catch(IllegalArgumentException e){throw reject(i,"HOME_DNS_NOT_AUTHORIZED");}
            }
            String canonical=checkedCanonical(c,i,true);
            String override=overrides!=null&&i<overrides.length?overrides[i]:null;
            if(RootlessNativeBridge.validatePeerProfile(canonical)==9 && (override==null||override.trim().isEmpty())) {
                if(offline) configs[i]=canonical;
                else {
                    if(resolver==null) throw reject(i,"SECURE_BOOTSTRAP_UNAVAILABLE");
                    try {
                        String host=null;
                        for(String line:canonical.split("\\n")) if(line.startsWith("Endpoint = ")) {
                            String endpoint=line.substring("Endpoint = ".length());
                            host=endpoint.substring(0,endpoint.lastIndexOf(':'));
                        }
                        override=resolver.resolve(host,i);
                        configs[i]=applyOverride(canonical,override,i);
                    } catch(NativeEndpointBootstrap.Failure failure) {
                        throw reject(i,"SECURE_BOOTSTRAP_FAILED/"+failure.code);
                    } catch(Rejected failure) {
                        throw reject(i,"RESOLVED_ENDPOINT_REJECTED");
                    } catch(Exception failure) { throw reject(i,"SECURE_BOOTSTRAP_FAILED/PROFILE_VALIDATION"); }
                }
            } else configs[i]=applyOverride(canonical,override,i);
            String pair=identity(c);
            Integer prior=pairs.putIfAbsent(pair,i);
            if(prior!=null) throw reject(i,"DUPLICATE_PEER_IDENTITY_WITH_"+IDS[prior]);
        }
        return configs;
    }
}
