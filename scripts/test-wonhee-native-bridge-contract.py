#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
bridge = (root / "native/cmd/wonhee-jni/jni_bridge.c").read_text()
go = (root / "native/cmd/wonhee-jni/main.go").read_text()
java = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/RootlessNativeBridge.java").read_text()
manifest = (root / "app/src/debug/AndroidManifest.xml").read_text()
gradle = (root / "app/build.gradle").read_text()

assert 'GetMethodID(env, cls, "protect", "(I)Z")' in bridge
assert 'CallBooleanMethod(env, g_service, method, (jint)fd)' in bridge
assert 'wn_protect_socket(C.int(fd)) == 1' in go
assert 'dualwg.NewProtectedSession' in go and 'session.Start()' in go
config = (root / "native/smoke_config.go").read_text()
assert 'dualwg.NewEphemeralSmokeConfigForAllowedIP' in go
assert 'crypto/ecdh' in config and 'private_key=%x' in config and 'public_key=%x' in config
assert 'endpoint=' not in config and 'encoding/base64' not in go
assert 'C.int64_t' in go and 'return -4' in go and 'return -5' in go
assert 'System.loadLibrary("wonhee_native")' in java
assert 'foregroundServiceType="specialUse|location"' in manifest
assert 'PROPERTY_SPECIAL_USE_FGS_SUBTYPE' in manifest
assert 'RootlessNativeTransportService' not in manifest
assert manifest.count('<action android:name="android.net.VpnService" />') == 1
assert 'tools:node="remove"' in manifest
assert 'versionCode.set(214)' in gradle
assert "applicationIdSuffix '.rootlab01562triple1native160'" in gradle
assert "versionName.set('0.35.0-customer-experience-preview')" in gradle
assert "mergeDebugJniLibFolders" in gradle and "buildWonheeNativeAndroidArm64" in gradle

assert 'WNCreatePacketTestSession' in go and 'WNInjectPacket' in go and 'WNPacketStats' in go
assert 'session.Tun.Inject(packet)' in go and 'session.Tun.Stats()' in go
assert 'nativeCreatePacketTestSession' in bridge and 'nativeInjectPacket' in bridge
assert 'nativePacketStats' in bridge and 'nativeInjectPacket' in java
assert 'NewEphemeralSmokeConfigForAllowedIP' in go
assert '198.18.1.0/24' in config and '0.0.0.0/0' in config
assert 'atomic.Uint64' in (root / "native/packet_tun.go").read_text()
assert 'Injected:' in (root / "native/packet_tun.go").read_text()


profiles = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativePeerProfiles.java").read_text()
assert 'WNCreatePeerSession' in go and 'WNPeerStats' in go and 'entry.handshakeOnly' in go
assert 'RootlessNativeTunPumpService' not in manifest
assert 'SecureTunnelProfileStore' in profiles and 'validatePeerProfile' in profiles

assert 'PROFILE_MISSING' in profiles and 'DUPLICATE_PEER_IDENTITY_WITH_' in profiles
assert 'NATIVE_PROFILE_REJECTED' in profiles and 'ENCRYPTED_STORE_UNAVAILABLE' in profiles

assert 'PeerProfileStatus' in go and 'nativeValidatePeerProfile' in bridge
assert 'HOSTNAME_REQUIRES_NUMERIC_IP' in profiles and 'applyOverride' in profiles
assert 'getAllByName' not in profiles and 'getByName' not in profiles

assert 'WNCreateProbeSession' in go and 'WNPollProbePacket' in go and 'entry.probe.OwnedTCP(packet,false,entry.probePorts)' in go
assert 'PeerProbeConfig' in go and 'replace_allowed_ips=true' in (root / 'native/peer_probe.go').read_text()


assert 'MatchUDP(packet,false,entry.udpPort)' in go and 'MatchUDP(packet,true,entry.udpPort)' in go

bootstrap = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeEndpointBootstrap.java").read_text()
assert 'network.bindSocket(raw)' in bootstrap and 'service.protect(raw)' in bootstrap
assert 'setEndpointIdentificationAlgorithm("HTTPS")' in bootstrap and 'tls.startHandshake()' in bootstrap
assert 'getByName' not in bootstrap and 'getAllByName' not in bootstrap
assert 'if(offline) configs[i]=canonical' in profiles and 'resolver.resolve(host,i)' in profiles

assert bootstrap.index('raw.bind(new InetSocketAddress(0))') < bootstrap.index('service.protect(raw)') < bootstrap.index('network.bindSocket(raw)') < bootstrap.index('raw.connect(')
assert 'PROTECT_REFUSED' in bootstrap and 'stage+"/"+category(failure)' in bootstrap
assert 'SECURE_BOOTSTRAP_FAILED/"+failure.code' in profiles
assert 'failure.getMessage()' not in bootstrap

assert 'probePorts [4]uint16' in go and 'entry.probe.OwnedTCP(packet,true,entry.probePorts)' in go
assert 'resolveTransferTarget()' in bootstrap and 'speed.cloudflare.com' in bootstrap

app_routing = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeAppRoutingService.java").read_text()
app_policy = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeAppRoutingPolicy.java").read_text()
native_route = (root / "native/route_scope.go").read_text()
assert 'WNCreateRouteSession' in go and 'WNPollRoutePacket' in go
assert 'entry.routing.Outgoing(packet)' in go and 'entry.routing.IncomingRejection(packet)' in go
assert 'getConnectionOwnerUid' in app_routing and 'builder.addAllowedApplication(app)' in app_routing
assert '.addRoute("0.0.0.0",0)' in app_routing and '.addRoute("::",0)' in app_routing
assert 'ledger.reply(key,i,now)' in app_routing and 'ledger.admit' in app_routing
assert 'NativeAppRoutingService' in manifest and 'NativeAppRoutingService' not in (root / "app/src/main/AndroidManifest.xml").read_text()
assert 'routeMaxFlows=4096' in native_route and 'MAX_FLOWS=4096' in app_policy
assert 'routePublic(remote)' in native_route and 'if(!publicIp(key.remote))return DROP' in app_policy
assert 'captured apps held in TUN until Stop' in app_routing
assert 'allowBypass' not in app_routing and 'Settings.Global.put' not in app_routing

protected_dns = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeProtectedDnsRelay.java").read_text()
assert 'network.bindSocket(raw)' in protected_dns and 'raw.bind(' in protected_dns
assert 'setEndpointIdentificationAlgorithm("HTTPS")' in protected_dns and 'tls.startHandshake()' in protected_dns
assert 'ports.putIfAbsent(port,raw)' in protected_dns and 'relayForSocket(key)' in app_routing
assert 'key.remotePort==53' in app_routing and 'dnsRelay.submit(p)' in app_routing
assert 'RootBlocklistStore.current(getFilesDir())' in app_routing
assert 'controlled-guard-test' in app_routing and 'old.close()' in app_routing

# Only protected routing may be launched from the app drawer.
import xml.etree.ElementTree as ET
ns="{http://schemas.android.com/apk/res/android}"
xml=ET.fromstring(manifest)
launchers=[]
for activity_node in xml.findall("./application/activity"):
    for filt in activity_node.findall("intent-filter"):
        if any(x.get(ns+"name")=="android.intent.action.MAIN" for x in filt.findall("action")) and any(x.get(ns+"name")=="android.intent.category.LAUNCHER" for x in filt.findall("category")):
            launchers.append(activity_node.get(ns+"name"))
assert launchers==[".NativeAppRoutingActivity"], launchers
for name in (".RootlabTwoPeerActivity",".RootlessNativePeerActivity",".RootlabReadinessActivity",".RootlessNativePeerService"):
    assert name not in manifest
assert 'android:name="android.app.Application"' in manifest
assert 'tools:node="remove"' in manifest
assert 'new NativeEgressGuard(' not in app_routing

ui_activity = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeAppRoutingActivity.java").read_text()
assert 'SECTIONS={"Home","Tunnels","Routing","Protection","Activity"}' in ui_activity
assert 'NativeHomeRoutes.fromConfig' in ui_activity and 'NativeAppRoutingService.running()' in ui_activity
assert 'NativeRoutingMetrics.perSecond' in app_routing and 'manager.notify(8402,notification())' in app_routing
assert 'policy classification route=' in app_routing

assert 'NativeDnsPositiveCache' in protected_dns and 'cache.get(query,SystemClock.elapsedRealtime())' in protected_dns
assert 'tlsReuse.incrementAndGet()' in protected_dns and 'tlsRetries.incrementAndGet()' in protected_dns
assert 'idle.size()<4' in protected_dns and 'reaper.shutdownNow()' in protected_dns
assert 'cache.clear();replies.clear()' in protected_dns
assert 'TLS reused=' in app_routing and 'cache hits=' in app_routing

assert '@Override public boolean protect(int fd)' in app_routing
assert 'super.protect(fd)' in app_routing and 'n.bindSocket(copy.getFileDescriptor())' in app_routing
assert 'setUnderlyingNetworks(new Network[]{next})' in app_routing
assert 'MAX_RECOVERY_ATTEMPTS=5' in app_routing and 'NativeRecoveryPlan.delay(attempt)' in app_routing
assert 'sessionConfigs=configs.clone()' in app_routing and 'Arrays.fill(sessionConfigs,null)' in app_routing
assert 'retireDns();if(!closePeers())cleanupFailed=true;ledger.entries.clear()' in app_routing
assert 'if(!recover())throw new IllegalStateException' in app_routing
assert 'CAPTURE LOST' in app_routing and 'controlled-recovery-test' in app_routing
assert 'captureNetwork!=null&&!captureNetwork.equals(n)' in app_routing
assert 'if(found!=null&&captureNetwork==null)captureNetwork=found' in app_routing
assert 'if(!captureIntact())captureLossLatched=true' in app_routing
assert 'if(captureLossLatched)report(lostReason)' in app_routing
assert 'heapReceipt("HOSTS_BEFORE")' in app_routing and 'heapReceipt("HOSTS_AFTER")' in app_routing
assert app_routing.count('builder.establish()')==1
assert 'SUPPORTS_ALWAYS_ON" android:value="true"' in manifest

assert 'registerNetworkCallback(request,physicalCallback)' in app_routing
assert 'registerBestMatchingNetworkCallback' in app_routing and 'unregisterNetworkCallback' in app_routing
assert 'NativeUnderlayPolicy.pick' in app_routing and 'migration.due' in app_routing
assert 'preferred-network-migration' in app_routing and 'physical-underlay-lost' in app_routing
assert 'network migrations=' in app_routing and 'last recovery ms=' in app_routing
assert 'NET_CAPABILITY_NOT_RESTRICTED' in app_routing and 'NET_CAPABILITY_NOT_SUSPENDED' in app_routing
assert 'retry EOF=' in app_routing and 'registered relay ports=' in app_routing

advanced = (root / "native/dns_quic.go").read_text()
tcp_dns = (root / "native/dns_tcp.go").read_text()
dns_jni = (root / "native/cmd/wonhee-jni/dns_jni.go").read_text()
assert 'network.bindSocket(raw)' in protected_dns and 'ParcelFileDescriptor.fromDatagramSocket(raw)' in protected_dns
assert 'quicPorts.putIfAbsent(port,raw)' in protected_dns and 'NativeDnsTransportPolicy.protocol(mode)' in protected_dns
assert 'NativeAdvancedDnsBridge.closeQuic(handle)' in protected_dns and 'NativeAdvancedDnsBridge.closeTcp(tcpHandle)' in protected_dns
assert 'for(QuicConnection q:quicConnections)q.close()' in protected_dns
assert 'quicIdle.pollFirst()' in protected_dns and 'quicIdle.size()<4' in protected_dns
assert 'quicPorts.remove(port,raw)' in protected_dns and 'raw.close()' in protected_dns
assert 'quicConnections.add(c)' in protected_dns and 'if(closed){c.close()' in protected_dns
assert 's.cancel();s.mu.Lock()' in dns_jni and 's.client.Close()' in dns_jni
assert 'net.FilePacketConn(file)' in dns_jni and 'unix.F_DUPFD_CLOEXEC' in dns_jni
assert 'quic.Dial(ctx,boundedPacketConn{c.pc},c.addr' in advanced and 'http3.Transport' in advanced
assert 'quic.DialEarly(ctx,boundedPacketConn{pc},c.addr' in advanced
assert 'unexpected HTTP/3 redial' in advanced and 'unexpected DoQ redial' in advanced
assert 'exchangeDoQStream(ctx,c.doq,q)' in advanced and 'c.httpClient' in advanced
assert 'NewQuicDNSClient(s.ctx' in dns_jni and 's.client.Exchange(' in dns_jni
assert 'RootCAs:roots' in advanced and 'InsecureSkipVerify' not in advanced
assert 'DisablePathMTUDiscovery:true' in advanced and 'q[0],q[1]=0,0' in advanced
assert 'netstack.CreateNetTUN' in tcp_dns and 'network.ListenTCP' in tcp_dns
assert 'tcpDNSPacket(p,false)' in tcp_dns and 'dnsRelay.feedTcp(p)' in app_routing and 'dnsRelay.drainTcpQueries()' in app_routing
assert 'NativeDnsTransportPolicy.supports' in app_routing and 'NativeDnsTransportPolicy.supports' in ui_activity
assert 'validateFull(q,answer)' in protected_dns

# 0.22.1: bounded retry and explicit same-provider alternate endpoint.
assert 'DNSProviderAddress(int(provider),int(mode),int(alternate))' in dns_jni
assert 'remote.IP.Equal(net.ParseIP(s.endpoint.IP))' in dns_jni
assert 'NativeAdvancedDnsBridge.createQuic(provider,mode,alternate,quicRoots)' in protected_dns
assert 'if(k.remote!=ip||k.remotePort!=NativeDnsTransportPolicy.port(mode)' in protected_dns
assert 'freshBackoff.begin' in protected_dns and 'freshBackoff.finish' in protected_dns
assert 'QUIC_IDLE_LIMIT=10000' in protected_dns and 'quicFreshRetries' in protected_dns
assert 'r.testProvider()' in app_routing and 'DNS_TEST' in ui_activity
assert 'dnsAlternate.getSelectedItemPosition()' in ui_activity
assert 'DNS probe attempts=' in app_routing and 'dnsHealth' in ui_activity

assert 'functionalOwns(key)' in app_routing and 'return UNKNOWN_DNS' in app_routing
assert 'network.bindSocket(socket)' in protected_dns and 'NativeAppRoutingPolicy.DNS),53)' in protected_dns
assert 'closeFunctional();functionalWorker.shutdownNow()' in protected_dns
assert 'DNS_FUNCTIONAL_TEST' in ui_activity and 'r.testFunctional()' in app_routing

# 0.23: strict fixed-address HTTPS bootstrap; no resolver fallback.
assert 'InetAddress.getByAddress(resolverIp),port)' in bootstrap and 'port=option%2==0?443:853' in bootstrap
assert 'NativeBootstrapHttp.request' in bootstrap and 'NativeBootstrapHttp.response' in bootstrap
assert 'authenticated-DoH' in bootstrap and 'authenticated-DoT' in bootstrap
assert 'tls.setSoTimeout(timeout())' in bootstrap

# 0.23.1: broad capture only when explicitly opted in; never route unknown owners.
assert 'if(!allApps)builder.addAllowedApplication(getPackageName())' in app_routing
assert 'if(!allApps)for(String app:apps)builder.addAllowedApplication(app)' in app_routing
assert 'if(resolveOwner(uid))return uid' in app_routing and 'common.same(a)' in app_routing
assert 'uid==android.os.Process.myUid()' in app_routing
assert 'NativeAppCategorySuggestions.suggest' in app_routing and 'NativeAppCategorySuggestions.suggest' in ui_activity
assert 'allApps.isChecked()' in ui_activity and 'draft.getBoolean("allApps",!draft.contains("home"))' in ui_activity
assert 'Port flows ' in app_routing and 'portFlows[selector][role]++' in app_routing
assert 'InvalidQuicResponse' in protected_dns and 'if(e instanceof InvalidQuicResponse)ok=true' in protected_dns
assert 'android.permission.QUERY_ALL_PACKAGES' in manifest and 'android.permission.QUERY_ALL_PACKAGES' not in (root / "app/src/main/AndroidManifest.xml").read_text()

# 0.24: bounded retry and hold tests; no provider fallback or bypass.
assert 'NativeRoutingSafety.retryBootstrap' in bootstrap and 'queryOnce(host,type)' in bootstrap
assert 'BOOTSTRAP RETRY' in bootstrap and 'stopped()' in bootstrap
assert 'SHARED_UID_REQUIRES_ALL_MEMBERS_SAME_RULE_OR_ALL_APP_MODE' in app_routing
assert 'SHARED_UID_REQUIRES_ALL_MEMBERS_SAME_RULE_OR_ALL_APP_MODE' in ui_activity
assert 'r.category.getSelectedItemPosition()!=r.suggested' in ui_activity
assert 'NativeRoutingSafety.isolationAllowed(request,count,dnsRole,dnsStrategy!=NativeAppRoutingPolicy.DNS_GLOBAL)' in app_routing
assert app_routing.index('NativeRoutingSafety.held(role,isolationRole,now,isolationUntil)') < app_routing.index('RootlessNativeBridge.injectPacket(handles[role],translated)')
assert 'NativeRoutingSafety.held(i,isolationRole,now,isolationUntil)' in app_routing
assert 'Category flows ' in app_routing and 'ISOLATION_TEST' in ui_activity
assert 'protection unconfirmed' in ui_activity
assert 'Check configuration (offline)' in ui_activity

# Configuration retention contract: same draft namespace and package, autosaved routes and endpoint overrides, bounded route-only backup.
assert 'native_app_route_draft_v1' in ui_activity
assert 'wireDraftAutosave()' in ui_activity and 'autoSave();super.onPause()' in ui_activity
assert 'draft.getString("endpointOverride"+i,"")' in ui_activity and 'e.putString("endpointOverride"+i' in ui_activity
assert 'EXPORT_RULES' in ui_activity and 'IMPORT_RULES' in ui_activity and 'if(routingKey(key))e.remove(key)' in ui_activity
assert '1048576' in ui_activity and 'putRoutingValue(e,k,values.get(k))' in ui_activity

# 0.25.1: strict routing for attributable DNS; explicit policy for unknown owner.
assert 'NativeProtectedDnsRelay[] dnsRelays=new NativeProtectedDnsRelay[2]' in app_routing
assert 'dnsRelays[role]=new NativeProtectedDnsRelay(vpn,dnsProvider,role,dnsMode,dnsAlternate,blocklist)' in app_routing
assert 'policy.dnsExit(key,owners.get(owner),owner==UNKNOWN_DNS,dnsStrategy,dnsRole)' in app_routing
assert 'dnsLedger.admit(key,syn,owner,route,now)' in app_routing and 'dnsLedger.reply(reply,dnsRelay.role,now)' in app_routing
assert 'dnsLedger.entries.clear()' in app_routing
assert 'if(held){dnsIsolationDropped++;continue;}' in app_routing
assert 'NativeRoutingSafety.held(route,isolationRole,now,isolationUntil)' in app_routing
assert 'owner==RELAY_UID?(dnsRelay==null?-1:dnsRelay.role)' in app_routing
assert 'if(found!=null)return null' in app_routing
assert 'dnsStrategy' in ui_activity and 'Strict · deny unattributed DNS' in ui_activity
assert 'isolationUntil' in ui_activity and 'isolationUntil' in app_routing

# 0.26.0: isolated root egress trial, not legacy root guard reactivation.
egress = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeEgressGuard.java").read_text()
egress_plan = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeEgressGuardPlan.java").read_text()
egress_runtime = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeEgressGuardRuntime.java").read_text()
assert 'getBooleanExtra("rootEgressGuard",false)' in app_routing
assert app_routing.index('if(!captured){tun=establishCapture(') < app_routing.index('stage="dns-relay";')
assert 'egressGuard.install(' not in app_routing and 'new NativeEgressGuard(' not in app_routing
assert 'egressGuard.' not in app_routing
assert 'EGRESS_JOURNAL_PENDING_RECOVER_OFFLINE' in app_routing
assert 'rootEgressGuard' in ui_activity and 'Recover owned root guard (offline)' in ui_activity
assert 'runtime.install' not in egress and 'runtime.remove(p)' in egress
assert 'putString(KEY,encoded)' not in egress and 'private NativeEgressGuard(){}' in egress
assert 'static boolean pending(Context c){return prefs(c).contains(KEY);}' in egress
assert 'if(!authorized.getAsBoolean()||!data.equals(prefs(c).getString(KEY,null)))' in egress
assert 'scheduleWithFixedDelay' not in egress
assert 'EGRESS_STRICT_IPV4_NOT_ENABLED' in egress_runtime
assert ' -F ' not in egress_runtime and ' -P ' not in egress_runtime and '-j ACCEPT' not in egress_plan
assert 'RootGuardSafetyGate' not in egress_runtime
assert 'static boolean activationPaused() { return true; }' in (root / "app/src/main/java/com/yooshastan/wonheeproxy/RootGuardSafetyGate.java").read_text()

# 0.26.1: validation loss alone is not a physical failure under the root guard.
assert 'private Network preferredNetwork(){return pickNetwork(false,false);}' in app_routing
assert 'NativeUnderlayPolicy.sessionCandidate(eligibleLink(n),usable(n),standardLockdownProof())' in app_routing
assert 'NET_CAPABILITY_CAPTIVE_PORTAL' in app_routing
assert 'if(!sessionUsable(underlay))reason="physical-underlay-lost"' in app_routing
assert 'else if(!socketProof||(!internetReady()&&(!autoRecovery||!peerReady)))reason="peer-health"' in app_routing
assert 'NativeUnderlayPolicy.retainUnvalidated' in app_routing and 'Network next=recoveryCandidate(attempt)' in app_routing
assert 'FAILED_TRIAL_COOLDOWN_MS' in app_routing and 'UNDERLAY TRIAL — ' in app_routing
assert 'if(!captureIntact()||(persistentSession&&!lockdownActive())||(standardPersistent&&!standardLockdownProof())||!dnsOff()||!sessionUsable(next)||!protectedSockets()' in app_routing
assert 'isolationRole=-1;isolationUntil=0;' not in app_routing[app_routing.index('if(recoveryTest||reason!=null)'):app_routing.index('if(dnsTest.getAndSet(false))')]
assert 'retained "+NativePeerProfiles.SLOTS[isolationRole]+" through recovery; original deadline unchanged' in app_routing
assert 'UNDERLAY PROBE — encrypted DNS through non-held exits; diagnostic only' not in app_routing
assert 'nextValidationProbe' not in app_routing
assert 'if(dnsTest.getAndSet(false))runDnsTests(false,now);' in app_routing
assert 'guardedSession()' not in app_routing
assert 'peerEvidence' in ui_activity and 'validationLosses' in ui_activity
assert 'per-rule counters unavailable' in egress_runtime and 'DNS53=' in egress_runtime

# 0.26.2: pinned guarded recovery and local-only diagnostics.
assert 'recoveryRequested=stage.equals("preferred-network-migration")?requestedMigration:recoveryFrom' in app_routing
assert 'NativeUnderlayPolicy.recoveryTarget(attempt,id(recoveryRequested),id(recoveryFrom),eligible)' in app_routing
assert 'NativeUnderlayPolicy.handshakeBudget(speculative)' in app_routing and 'SystemClock.elapsedRealtime()+budget' in app_routing
assert 'startupProbePending=true' in app_routing and 'if(startupProbePending){startupProbePending=false;runDnsTests(false,now);}' in app_routing
# RC3: preserve single-flight cold startup, with interruptible lock acquisition.
cold_gate=protected_dns.split('private byte[] exchangeQuic(byte[] query)throws Exception{',1)[1].split('private byte[] exchangeQuicInternal',1)[0]
assert 'if(!quicEstablished)' in cold_gate and 'coldQuicGate.tryLock()' in cold_gate
assert 'coldQuicGate.lockInterruptibly()' in cold_gate and 'finally{coldQuicGate.unlock();}' in cold_gate
assert cold_gate.index('coldQuicGate.lockInterruptibly()') < cold_gate.index('exchangeQuicInternal(query)') < cold_gate.index('quicEstablished=true') < cold_gate.index('coldQuicGate.unlock()')
assert 'coldQuicWaits.incrementAndGet()' in cold_gate and 'if(closed)throw new IOException("relay stopped")' in cold_gate
assert 'quicEstablished=true' in protected_dns and 'exchangeQuicInternal(query)' in protected_dns
assert 'peerDetails' in ui_activity and 'Inspect active routing' in ui_activity
assert 'uidEvidence=Collections.unmodifiableMap(result)' in app_routing and 'uidEvidenceAt=0;uidEvidence=Collections.emptyMap()' in app_routing
assert 'NativeAppRoutingService.inspectUid' in ui_activity
assert 'publishUidEvidence(state,now)' in app_routing

# 0.26.3: narrow validation bridge; no direct resolver exception.
validation_policy = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeValidationDnsPolicy.java").read_text()
validation_plan = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeValidationDnsPlan.java").read_text()
assert 'VALIDATION_REQUIRES_ROOT_GUARD_AND_STRICT_DNS' in app_routing and 'VALIDATION_REQUIRES_ROOT_GUARD_AND_STRICT_DNS' in ui_activity
assert 'NETWORK_STACK_UID=1073' in validation_policy and 'new int[]{4}' in validation_plan
assert '-o wlan0 -p ' in validation_plan and '--dport 53 -m owner --uid-owner ' in validation_plan and '-j REDIRECT --to-ports ' in validation_plan
assert '-j ACCEPT' not in validation_plan and '-j ACCEPT' not in egress_plan
assert 'validationBridge' not in app_routing and 'NativeRoutingSafety.held(' in app_routing
assert 'runtime.installValidation(' not in egress and 'runtime.remove(p.validationPlan())' in egress
assert 'runtime.remove(p.validationPlan())' in egress
assert 'validationPort==0?null:new NativeValidationDnsPlan' in egress_plan
assert 'validationCompat' in ui_activity and 'validationStatus' in app_routing

# 0.26.4: partition existing terminal drops, never add a DNS bypass.
assert 'for(int owner:new int[]{1051,1073,0,1000})' in egress_plan
assert 'base.add("-o wlan0 -p "+proto+" --dport 53 -m owner --uid-owner "+owner+" -j DROP")' in egress_plan
assert 'diagnostics=1' in egress_plan and 'runtime.remove(p.validationPlan())' in egress
assert 'DNS53 Wi-Fi owner 1051=' in egress_runtime and 'other/unmatched=' in egress_runtime
assert 'append("NAT IPv").append(f).append(" redirect UDP=")' in egress_runtime and 'IPv6 redirect not installed' in egress_runtime
assert 'runtime.validationCounters(' not in egress

# 0.26.5: dual-stack opt-in loopback validation, actual observed owner.
assert 'return rootOwner?0:NativeValidationDnsPolicy.NETWORK_STACK_UID' in validation_plan
assert 'dual?new int[]{4,6}:new int[]{4}' in validation_plan
assert 'validationDual=1' in egress_plan and 'validationPlan().owner()' in egress_plan
assert 'family==4?"127.0.0.1":"::1"' in egress_plan

# 0.26.6: missing IPv6 NAT is not fatal to the base VPN.
assert 'validationRoot=1' in egress_plan and 'rootOnly||dual' in egress_plan
assert 'static boolean validationDualAvailable' not in egress
assert 'NativeEgressGuard.validationDualAvailable(this)' not in app_routing
assert 'new NativeValidationDnsBridge(' not in app_routing
assert 'report(stats(blockedReason))' in app_routing

# 0.26.7: no resolver dependency on current physical network type.
assert 'validationWifi' not in app_routing
assert 'validationRelayAllowed(' not in app_routing
assert 'validationBridge.setRelay(' not in app_routing
assert 'dnsGeneration++;startupProbePending=true;' in app_routing
assert 'migrationSettle(false,androidValidated,targetWifi,usable(candidate))' in app_routing

# 0.27.0: separate strict-IP crash-survival trial, narrow mode unchanged.
assert 'getBooleanExtra("strictIpGuard",false)' in app_routing
assert 'draft.getBoolean("strictIpGuard",false)' in ui_activity
assert 'STRICT_IP_REQUIRES_GUARD_NO_BRIDGE_NO_DISCOVERY' in ui_activity and 'STRICT_IP_REQUIRES_GUARD_NO_BRIDGE_NO_DISCOVERY' in app_routing
assert 'void install(' not in egress
assert 'runtime.installStrict(' not in egress
assert 'void installStrict(NativeEgressGuardPlan p)' in egress_runtime
assert 'p.mode!=NativeEgressGuardPlan.STRICT_IP||p.localDiscovery||p.validationPort!=0' in egress_runtime
assert 'String offlineState(OwnedPlan p)' in egress_runtime and 'if(!any)return "Absent"' in egress_runtime
assert 'static String inspectOffline(Context c)' in egress and 'Inspect owned guard (offline)' in ui_activity
assert 'NativeEgressGuard.rootDisconnectSwitchesOff(this)' not in app_routing

# 0.27.1: exclusive protection modes, retained journal and boot evidence.
assert 'protectionMode=spinner(root,rootExperiments()?PROTECTION_MODES:new String[]{PROTECTION_MODES[0]},rootExperiments()?previousMode:PROTECT_OFF)' in ui_activity
assert 'return protection()==PROTECT_STRICT' in ui_activity and 'return protection()==PROTECT_WIFI' in ui_activity
assert 'return protection()==PROTECT_DNS||protection()==PROTECT_WIFI' in ui_activity
assert 'if(!discoveryAllowed())rootLocalDiscovery.setChecked(false)' in ui_activity
assert 'draft.getBoolean("validationCompat",false)?PROTECT_WIFI' in ui_activity
assert 'Wi-Fi recovery mode requires Strict DNS under Protection.' in ui_activity
# Offline retained guard is still a distinct blocked state; it is not a clean stop.
assert 'if(!busy&&NativeEgressGuard.pending(this))headline.setText' in ui_activity
assert 'VPN stopped · firewall cleanup needed' in ui_activity
assert 'Finishing disconnect…' in ui_activity
assert 'startButton.setEnabled(!busy&&!rootRecoveryBusy&&!archiveBusy&&!disconnectInProgress&&!NativeEgressGuard.pending(this))' in ui_activity
assert 'rootRecoverButton=button(root,"Recover owned root guard (offline)",this::finishDisconnect)' in ui_activity
assert 'Settings.Global.BOOT_COUNT' in egress and '.putInt(BOOT,' not in egress
assert '.remove(KEY).remove(BOOT).putString(RECEIPT,receipt)' in egress
assert 'Intentional disconnect: retained owned rules absent' in egress
assert 'terminal DROP packets=' in egress_runtime and 'p.mode==NativeEgressGuardPlan.STRICT_IP' in egress_runtime
assert 'counters=runtime.counters(p);runtime.verify(p)' in egress

# 0.27.2: report every peer at initial timeout; preserve peer evidence.
assert 'evidence.append(NativePeerProfiles.SLOTS[i])' in app_routing
assert 'evidence.append("unverified")' in app_routing
assert 'evidence.append("verified (")' in app_routing
assert 'peerEvidence=evidence.toString()' in app_routing
assert '"PEER_HANDSHAKE_TIMEOUT".equals(why)?"; peers: "+peerEvidence' in app_routing
assert app_routing.index('if(ready())break;', app_routing.index('stage="handshakes";')) < app_routing.index('if(!captured){tun=establishCapture(')
assert 'return missing==null;' in app_routing
assert 'Overrides are numeric addresses for hostname profiles only.' in ui_activity
assert 'Re-import a numeric endpoint profile to change its address.' in ui_activity
assert 'state.equals("FAILED")&&report.contains("PEER_HANDSHAKE_TIMEOUT")' in ui_activity

# 0.27.3: require both Internet peers and deny unverified Home traffic.
assert 'if(internetReady())break; // Home stays captured' in app_routing
assert 'boolean peerReady=socketProof&&NativeRoutingSafety.anyInternetReady(count,peerAge)' in app_routing
assert app_routing.index('roleReady(role)') < app_routing.index('RootlessNativeBridge.injectPacket(handles[role],translated)')
assert app_routing.index('roleReady(i)') < app_routing.index('ledger.reply(key,i,now)')
assert 'if(homeUnavailable())ledger.entries.entrySet().removeIf' in app_routing
assert 'Partially connected · Home blocked' in ui_activity
assert 'ACTIVE — PARTIAL; Home traffic blocked' in app_routing

# 0.27.4 diagnostics must preserve packet and protection gates.
assert 'nativeReplyDrop[i]++' in app_routing and 'javaReplyDrop[i]++' in app_routing and 'rewriteReplyDrop[i]++' in app_routing
assert 'System.arraycopy(outgoing,0,generationOut,0,3)' in app_routing
assert 'SocketFailureCode()' in dns_jni and 'dnsSocketErrorCode' in advanced
assert 'last classified socket failure=' in app_routing

# 0.27.4.1: preserve redacted native refusal codes rather than swallowing them.
assert "nativeStartupReason(h)" in app_routing and "IPV4_SOCKET_PROTECT_REFUSED" in app_routing and "IPV6_SOCKET_PROTECT_REFUSED" in app_routing
assert "StartupFailureCode()" in go and "return C.int64_t(-20-code)" in go

# 0.27.5: validate selected route before sockets, repeat on immutable snapshot.
assert "NativePeerProfiles.requireSavedHomeRoute(this,cidr)" in ui_activity
assert "NativePeerProfiles.requireSavedHomeRoute(this,homeCidr)" in app_routing
assert app_routing.index("NativePeerProfiles.requireHomeRoute(configs[2],homeCidr)") < app_routing.index("sessionConfigs=configs.clone()")
assert "r.retryUnhealthyProbe(now)" in app_routing and "freshBackoff.waiting(now)" in protected_dns

# Scoped restart preserves other native handles, DNS relays and ledgers.
assert "ROLE_RECOVERY_TEST" in app_routing and "ROLE_RECOVERY_TEST" in ui_activity
assert "expectedProtected+=2" in app_routing and "p[0]==expectedProtected&&p[1]==0" in app_routing
assert "ledger.entries.entrySet().removeIf(e->e.getValue().role==role)" in app_routing
assert "dnsLedger.entries.entrySet().removeIf(e->e.getValue().role==role)" in app_routing
assert "NativeRoutingSafety.anyInternetReady(count,peerAge)" in app_routing

# Optional Home cannot consume the full physical migration trial; both public exits still gate initial/full recovery.
assert "if(ready()||internetReady())break;" in app_routing
assert "homeGraceUntil=homeUnavailable()?SystemClock.elapsedRealtime()+60000L:0" in app_routing
assert "internetReady()&&!roleRetry[0].pending&&!roleRetry[1].pending" in app_routing
assert "NativeUnderlayPolicy.healthLabel" in app_routing

# 0.29 Batch F: current kernel proof, read-only order recheck and bounded forwarding hold.
assert 'NativeGuardProof' not in egress
assert "EGRESS_CHANGED_DURING_AUDIT" in egress_runtime and "ownedView(listing(p,f),chain,tag)" in egress_runtime
assert 'NativeGuardProof.waitExpired' not in app_routing
assert 'if(standardPersistent&&!standardLockdownProof())' in app_routing
assert 'root-egress-proof-timeout' not in app_routing

assert 'repairAfwallDisplacement(' not in egress
assert "Collections.singletonList(\"-A OUTPUT -j afwall\")" in egress_runtime
assert " -w 3 --noflush" in egress_runtime and "EGRESS_REPAIR_FOREIGN_PREDECESSOR" in egress_runtime

assert "runtime.requireRebootAbsence(p)" in egress and "NativeGuardLifecycle.laterBoot(" in egress
assert "Check previous guard after reboot" in ui_activity and "NativeEgressGuard.acknowledgeReboot(this)" in ui_activity
assert 'revoked=true;qualificationEvent("ANDROID_REVOKED");requestStop()' in app_routing and "CAPTURE LOST — Android revoked VPN" in app_routing

assert "confirmedHomeCidr_v1" in ui_activity and "homeCidr.setSaveEnabled(false)" in ui_activity
assert "NativeHomeRoutes.restoreSelection(" in ui_activity and "confirmHomeSelection()" in ui_activity
assert "NativePeerProfiles.requireSavedHomeRoute(this,selected)" in ui_activity

# F4/F5: only Android lockdown may restore a validated strict snapshot.
lockdown = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeLockdownSnapshot.java").read_text()
assert "isAlwaysOn()&&isLockdownEnabled()" in app_routing
assert "NativeLockdownSnapshot.restore(this)" in app_routing
assert "NativeGuardLifecycle.keepSticky(started.get(),persistentSession,stopping,explicitStop,revoked)?START_STICKY:START_NOT_STICKY" in app_routing
assert "NativeEgressGuard.reconcileUnderLockdown(this)" not in app_routing
assert "if(persistentSession&&!lockdownActive())return false;" in app_routing
assert "NativeLockdownSnapshot.save(this,config)" in ui_activity
assert "profileFingerprint" in lockdown and "MessageDigest.isEqual" in lockdown
assert '&&standard(intent);' in lockdown and "getSharedPreferences" in lockdown
assert 'if(!eligible(intent))throw new NativePeerProfiles.Rejected("EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD")' in lockdown
assert 'p.uid!=android.os.Process.myUid()' in egress and 'runtime.remove(p)' in egress

# F5 fallback: boot request is not permission to connect. Actual lockdown
# flags and the saved strict snapshot are still checked in the VPN service.
boot = (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeLockdownBootReceiver.java").read_text()
assert 'android:name=".NativeLockdownBootReceiver" android:exported="false"' in manifest
assert 'Intent.ACTION_BOOT_COMPLETED.equals' in boot and 'isUserUnlocked()' in boot
assert 'NativeLockdownSnapshot.present(context)' in boot and 'NativeAppRoutingService.BOOT_RECOVERY' in boot
assert 'BOOT_RECOVERY.equals(action)' in app_routing and 'LOCKDOWN_NOT_CONFIRMED_AFTER_CAPTURE' in app_routing
assert 'NativeBootAudit.record(this,manualRetry?"manualOutcome":"outcome"' in app_routing and 'NativeBootAudit.summary(this)' in ui_activity

# Android 16's VPN owner query requires a running interface. Persistent startup
# holds full capture first, then validates both flags before bootstrap or cleanup.
assert 'persistentSession=systemStart||userRetry||lockdownActive()' in app_routing
assert app_routing.index('stage="lockdown-held-capture"') < app_routing.index('if(!startupCaptureIntact())throw new NativePeerProfiles.Rejected("LOCKDOWN_NOT_CONFIRMED_AFTER_CAPTURE")') < app_routing.index('stage="bootstrap";')
assert 'return persistentSession?captureIntact()&&lockdownActive():noVpn();' in app_routing
assert 'if(captured)discardCaptured();' in app_routing
assert 'persistentSession&&!startupCaptureIntact()' in app_routing
assert 'Retry saved lockdown connection' in ui_activity

# F4: non-terminal diagnostic actions retain the existing service policy;
# manual retry is not automatic boot evidence.
for action in ("DNS_FUNCTIONAL_TEST","DNS_TEST","ROLE_RECOVERY_TEST","RECOVERY_TEST","ISOLATION_TEST","GUARD_TEST"):
    line=next(x for x in app_routing.splitlines() if ("if("+action+".equals(action))") in x)
    assert "return restartPolicy();" in line and "START_NOT_STICKY" not in line
assert 'explicitStop=true;qualificationEvent("STOP_AUTHORIZED");requestStop();if(!started.get())stopSelf();return START_NOT_STICKY;' in app_routing
assert "MANUAL_LOCKDOWN_RETRY" in app_routing and "setAction(NativeAppRoutingService.MANUAL_LOCKDOWN_RETRY)" in ui_activity
audit=(root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeBootAudit.java").read_text()
assert 'if(key.equals("manual"))edit.remove("manualOutcome")' in audit
assert 'if(key.equals("automatic"))edit.remove("outcome")' in audit

# Unjournaled filter remnants must not be hidden by a fresh random token.
assert 'NativeEgressGuard.requireCleanFilterBeforeBootstrap(this)' not in app_routing
assert app_routing.index('if(NativeEgressGuard.pending(this))throw') < app_routing.index('stage="bootstrap";')
assert 'requireCleanFilterBeforeBootstrap' not in egress
assert 'rootInspectButton.setEnabled(!busy&&!rootRecoveryBusy)' in ui_activity

# G1 recovery alarm: no exact alarm, root command, settings mutation or new
# forwarding authority. Only verified persistent sessions arm the monitor.
monitor=(root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeRecoveryMonitor.java").read_text()
assert 'android:name=".NativeRecoveryMonitor" android:exported="false"' in manifest
assert 'setAndAllowWhileIdle' in monitor and 'setExact' not in monitor
assert 'NativeGuardLifecycle.monitorMayRequest(' in monitor
assert 'NativeRecoveryMonitor.verifiedActive(this)' in app_routing
assert 'MONITOR_RECOVERY.equals(action)' in app_routing
assert 'NativeRecoveryMonitor.disarm(this,"Android revoked VPN")' in app_routing
assert 'NativeRecoveryMonitor.disable(this);NativeLockdownSnapshot.forget(this)' in ui_activity
assert 'attempts+1' in monitor and 'VpnService.prepare(context)' in monitor

# Guided persistent protection accepts only the Standard snapshot and denies retained journals.
assert 'this::guidePersistentProtection' in ui_activity and 'this::retryPersistentConnection' in ui_activity
assert 'NativeEgressGuard.requireCleanFilterBeforeBootstrap(this)' not in ui_activity
assert 'guidedSelection=true' in ui_activity and 'if(guidedSelection)return' in ui_activity
assert 'allApps.setChecked(true)' in ui_activity and 'protectionMode.setSelection(PROTECT_OFF)' in ui_activity
assert 'protectionMode.setSelection(PROTECT_STRICT)' not in ui_activity
assert 'NativeLockdownSnapshot.save(this,config)' in ui_activity and 'NativeRecoveryMonitor.enable(this)' in ui_activity
assert 'EGRESS_JOURNAL_READBACK_FAILED' not in egress and 'runtime.installStrict(' not in egress

# G3/G4: bounded restart only for verified guarded transient holds.
assert 'always_on_vpn_app' in monitor and 'c.getPackageName().equals' in monitor
assert 'lastTickElapsed' in monitor and 'lastServiceOutcome' in monitor and 'nextTickElapsed' in monitor
assert 'reserveBlockedRestart' in monitor and 'n>=2' in monitor
assert 'NativeGuardLifecycle.blockedRestartAllowed(' not in app_routing
assert 'NativeRecoveryMonitor.reserveBlockedRestart(' not in app_routing
assert 'egressGuard.retain()' not in app_routing

# H1/H2: explicit maintenance and local health report. No network authority.
assert 'android:label="Wonhee VPN Preview"' in manifest
assert 'if(rootExperiments())prepareForUpdate();else prepareStockUpdate();' in ui_activity and 'NativeRecoveryMonitor.disable(this)' in ui_activity
assert 'NativeEgressGuard.rootMaintenanceSwitchesOff(this)' in ui_activity
assert 'NativeEgressGuard.verifyUpdateFirewallClean(this);' in ui_activity and 'NativeEgressGuard.recoverForDisconnect(this,' in ui_activity
assert 'static void verifyUpdateFirewallClean' in egress and 'new String[]{"iptables-save","ip6tables-save"}' in egress
assert 'EXPORT_DIAGNOSTICS' in ui_activity and 'out.write(healthReport().getBytes' in ui_activity
assert 'No tunnel keys, endpoints, raw packet data, app inventory or raw status included.' in ui_activity
assert 'this::chooseEverydayVpn' in ui_activity and 'protectionMode.setSelection(PROTECT_OFF)' in ui_activity

# Wi-Fi validation evidence is diagnostic, not a firewall exception.
assert 'c.getOwnerUid()!=android.os.Process.myUid()' in app_routing
assert 'c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?"Validated":"Not validated"' in app_routing
assert 'eligibleLink(underlay)&&!usable(underlay)&&"Validated".equals(vpnValidation)' in app_routing
assert '.putBoolean("wifiValidationMismatch",wifiValidationMismatch)' in app_routing
assert 'active&&prefs.getBoolean("wifiValidationMismatch",false)' in ui_activity
assert 'live&&"ACTIVE".equals(state)&&p.getBoolean("wifiValidationMismatch",false)' in ui_activity
assert 'strictIp&&(!rootGuard||validationCompat||intent.getBooleanExtra("rootLocalDiscovery",false))' in app_routing

# Batch H consolidated presentation and explicit draft-only migration.
assert 'private LinearLayout fold(' in ui_activity and 'child.setVisibility(View.GONE)' in ui_activity
assert 'bulkAssign(filter.getText().toString())' in ui_activity and 'Apply to "+matching.size()+" apps?' in ui_activity
assert 'put("schema",2).put("settings",values)' in ui_activity
assert 'private boolean settingsRestoreAllowed()' in ui_activity and 'if(!settingsRestoreAllowed()||!e.commit())' in ui_activity
assert 'if(settingsKey(entry.getKey()))' in ui_activity and 'return routingKey(k)||Arrays.asList(SETTINGS_BOOL).contains(k)||Arrays.asList(SETTINGS_INT).contains(k)' in ui_activity
assert 'NativePeerProfiles.requireSavedHomeRoute(this,cidr);e.putString(CONFIRMED_HOME,cidr)' in ui_activity
assert 'healthReport()));' in ui_activity
# Profile transfer requires authenticated decryption before validation and one encrypted store write.
assert 'NativeProfileArchive.open(packet,pass)' in ui_activity and 'NativePeerProfiles.restoreArchive(this,clear' in ui_activity
assert ui_activity.index('clear=NativeProfileArchive.open(packet,pass)') < ui_activity.index('NativePeerProfiles.restoreArchive(this,clear')
assert 'FLAG_SECURE' in ui_activity and 'IME_FLAG_NO_PERSONALIZED_LEARNING' in ui_activity
assert 'replaceNamedProfiles(Arrays.asList(SLOTS),Arrays.asList(slots))' in profiles

# User-initiated fixed-host protected HTTPS evidence, never Android validation or a bypass.
assert 'WEB_TEST.equals(action)' in app_routing and 'NativeAppRoutingService.WEB_TEST' in ui_activity
assert 'NativeProtectedWebProbe.tuple(key.remote,key.localPort,key.remotePort,key.proto,w.ip,w.port)' in protected_dns
assert 'network.bindSocket(raw)' in protected_dns and 'registerWeb(raw,target,epoch)' in protected_dns
assert 'NativeProtectedWebProbe.require204(tls.getInputStream())' in protected_dns
assert 'if(Build.VERSION.SDK_INT<30)return "Unknown"' in app_routing
assert 'epoch==webEpoch' in protected_dns and 'relay.testWeb(' not in app_routing

# Issue #101: separate Standard snapshot, no root journal reconciliation or privileged setup.
assert 'schemaMatches(schema,mode(intent))' in lockdown
assert 'if(standardPersistent&&NativeEgressGuard.pending(this))throw' in app_routing
assert 'if(persistentSession&&!standardPersistent&&NativeEgressGuard.pending(this))' not in app_routing
assert 'if(standardPersistent&&!standardLockdownProof())return false;' in app_routing
assert 'saveGuidedPersistentProtection();' in ui_activity
assert 'standardMonitorAllowed(' in app_routing

# Explicit single-peer scope. Unavailable assigned exits cannot be silently remapped, including managed DNS.
assert 'NativeRoutingSafety.peerCount(single,home,rootGuard)' in app_routing
assert 'Math.min(2,count)' in app_routing
assert 'activeRole(role,count)?role:DROP' in app_policy
assert 'schema==3' in lockdown and 'intent.putExtra("singleExit",single)' in lockdown
assert 'protectedUnderlayTrials()' in app_routing

# Home scope is separate from imported peer permissions, enforced in both languages.
assert 'NativeAppRoutingPolicy.forHomeRanges(home?homeCidr:null' in app_routing
assert 'NativeHomeRoutes.normalize(homeCidr).split(",")' in app_routing
assert 'Configure your home network' in ui_activity and 'NativeHomeRoutes.dnsHostSuggestions' in ui_activity
assert 'homeCovered[i]' in native_route and 'for _,p:=range s.home' in native_route

# Guided topology keeps internal legacy flags but exposes one explicit choice.
assert 'this::chooseTopology' in ui_activity and 'this::guidedConnection' in ui_activity
assert 'NativeRoutingSafety.setupProblem' in ui_activity and 'HOME_CONFIRMATION_REQUIRED' in ui_activity
assert 'this::connectFromDashboard' in ui_activity and 'failureGuidance(report)' in ui_activity
assert 'Confirming networks does not enable Home' in ui_activity

# Guided preview status is a local receipt, not inferred from imported profiles.
assert 'putInt("activePeerCount"' in app_routing and 'putInt("readyPeerMask",readyMask)' in app_routing
assert 'prefs.getInt("readyPeerMask",0)' in ui_activity and 'homeCidr.setKeyListener(null)' in ui_activity
assert 'if(!setupProblem().isEmpty()){guidedConnection();return;}' in ui_activity

# Intentional stop wakes the worker without interrupting final cleanup; unexpected loss retains the guard.
assert 'if(worker!=null&&!teardownStarted)worker.interrupt()' in app_routing
assert 'synchronized(stopSignalLock){teardownStarted=true;Thread.interrupted();}' in app_routing
assert 'runtime.requireRebootAbsence(p)' in egress and 'EGRESS_JOURNAL_MISMATCH' in egress
assert 'this::finishDisconnect' in ui_activity and 'this::disconnectFromDashboard' in ui_activity

assert 'key.remotePort==53&&key.fixedDns()' in app_routing
assert 'policy.homeDnsExit(key,owners.get(owner),homeDnsHosts)' in app_routing
assert 'NativePeerProfiles.requireSavedHomeDns(this,homeCidr,homeDns)' in app_routing
assert 'homeDnsHosts' in lockdown and 'confirmedHomeDnsHosts_v1' in ui_activity

# Hidden Settings.Secure reads are diagnostic only; draft selection is not a shutdown authorization.
assert 'NativeGuardLifecycle.switchState(' in ui_activity
assert 'private boolean updateSwitchesOff()' not in ui_activity
assert 'boolean allowed=pending?NativeEgressGuard.rootDisconnectSwitchesOff(this):"OFF".equals(live)' in ui_activity
assert 'NativeAppRoutingService.running()||!NativeRecoveryMonitor.pausedForDisconnect(this)||!NativeEgressGuard.rootMaintenanceSwitchesOff(this)' in ui_activity
assert 'NativeRecoveryMonitor.pauseForDisconnect(this)' in ui_activity
assert 'continueDisconnect(false)' in ui_activity and 'recoverForDisconnect(this,' in ui_activity
assert 'pausedForDisconnect(context)' in monitor and 'pausedForDisconnect(this)' in app_routing
assert 'resumeAfterExplicitConnect(this)' in ui_activity

assert 'NativeAppRoutingService.disconnectState()' in ui_activity
assert 'pending?NativeEgressGuard.rootDisconnectSwitchesOff(this)' in ui_activity
assert 'settings --user 0 get secure always_on_vpn_app' in egress
assert 'NativeGuardLifecycle.rootSwitchesOff' in egress
assert 'recoverForDisconnect(this,()->!NativeAppRoutingService.running()' in ui_activity

# Shutdown and rooted maintenance use independent live/privileged evidence.
assert 'NativeAppRoutingService.liveLockdownProof()' in monitor
assert 'static boolean rootMaintenanceSwitchesOff(Context c)' in egress
assert 'return pending(c)&&rootMaintenanceSwitchesOff(c)' in egress
assert 'Recovery suspension not persisted' in ui_activity
assert 'this::finishDisconnect' in ui_activity
assert 'no running service or guard journal. Android switches and stock device state must be checked by workstation installer.' in ui_activity

# Draft-only Standard selection does not infer Android VPN state or remove guard rules.
standard_draft=ui_activity.split("private boolean canStageStandard(){",1)[1].split("private void prepareStockUpdate(){",1)[0]
assert '!NativeAppRoutingService.running()&&!rootRecoveryBusy&&!disconnectInProgress' in standard_draft
assert '!archiveBusy&&!NativeEgressGuard.pending(this)' in standard_draft
standard_only=standard_draft.split('private void chooseEverydayVpn(){',1)[1]
assert 'private void chooseEnhancedVpn()' not in ui_activity
assert standard_only.count('if(!canStageStandard())')==2
assert 'protectionMode.setSelection(index+PROTECT_DNS)' not in ui_activity
assert 'private boolean rootExperiments(){return false;}' in ui_activity
assert 'if(guard||strict||bridge||discovery)throw new NativePeerProfiles.Rejected("EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD")' in ui_activity
assert 'saveGuidedPersistentProtection(boolean enhanced)' not in ui_activity
assert 'NativeRecoveryMonitor.pauseForDisconnect(this)' in standard_draft
assert 'protectionMode.setSelection(PROTECT_OFF)' in standard_draft
assert 'updateSwitchesOff' not in standard_draft and 'Settings.Secure' not in standard_draft
assert 'NativeEgressGuard.recover' not in standard_draft and 'startService(' not in standard_draft
assert 'NativeLockdownSnapshot.forget' not in standard_draft and 'NativeLockdownSnapshot.save' not in standard_draft

# Local LAN is a separate, explicit, bounded, session-only captured-flow path.
lan_relay=(root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanRelay.java").read_text()
lan_link=(root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanLink.java").read_text()
lan_native=(root / "native/local_lan.go").read_text()
assert 'builder.excludeRoute(' not in app_routing and '.allowBypass(' not in app_routing
assert 'LAN_MANUAL_STANDARD_ONLY' in app_routing and 'LAN_SCOPE_REFUSED' in app_routing
assert 'if(persistentSession||rootGuard||isAlwaysOn()||isLockdownEnabled()||!intent.getBooleanExtra("allApps",false))' in app_routing
draft_gate=ui_activity.split('private boolean manualLanDraftEligible(){',1)[1].split('}',1)[0]
assert 'return !rootGuardSelected()&&allApps.isChecked();' in draft_gate
assert 'Settings.Secure' not in draft_gate and 'switchesOff' not in draft_gate
assert 'manualLanAllowed()' not in ui_activity
assert 'if(!rememberedLan)throw new NativePeerProfiles.Rejected("LAN_MANUAL_STANDARD_ONLY");' in app_routing
assert 'lanRanges=null;' in app_routing
assert '!isAlwaysOn()&&!isLockdownEnabled()&&captureIntact()' in app_routing
assert 'localLanLive(n)||!super.protect(fd)' in app_routing and 'n.bindSocket(copy.getFileDescriptor());return localLanLive(n)' in app_routing
assert 'if(lan!=null&&NativeAppRoutingPolicy.privateIp(key.remote)&&!policy.homeContains(key.remote))' in app_routing
assert 'continue; // never fall through to an Internet exit or Home' in app_routing
assert 'retireLocalLan();' in app_routing and 'relay.linkChanged(n,true)' in app_routing
assert 'native' in (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanBridge.java").read_text()
assert 'private static final int LIMIT=96' in lan_relay and 'NativeLocalLanPolicy.permits' in lan_relay
assert 'service.protectLocal(fd.getFd(),link.network)' in lan_relay and 'f.key.equals(NativeAppRoutingPolicy.key(b,true))' in lan_relay
assert 'route.hasGateway()' in lan_link and 'NetworkCapabilities.NET_CAPABILITY_VALIDATED' in lan_link
assert 'net.Dial(' not in lan_native and 'DialContext' not in lan_native
assert 'return src==0x0afd0001&&dst==f.ip&&sp==f.lp&&dp==f.rp' in lan_native
assert 'intent.hasExtra("localLanRanges")' in lockdown
assert 'startForegroundService(config);if(!rememberLan)clearLanApproval();' in ui_activity
assert 'saved_lan_ranges_v1' in ui_activity and 'putStringSet(SAVED_LAN_RANGES,saved)' in ui_activity
trusted_lan=(root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeTrustedLan.java").read_text()
assert 'WifiInfo.SECURITY_TYPE_PSK' in trusted_lan and 'WifiInfo.SECURITY_TYPE_SAE' in trusted_lan
assert 'getNetworkId()<0' in trusted_lan and '02:00:00:00:00:00' in trusted_lan
assert 'FLAG_INCLUDE_LOCATION_INFO' in trusted_lan and 'link.network.equals(n)' in trusted_lan
assert 'ready.await(750,TimeUnit.MILLISECONDS)' in trusted_lan and 'unregisterNetworkCallback(callback)' in trusted_lan
assert 'getConnectionInfo(' not in trusted_lan and 'getIpAddress(' not in trusted_lan
assert 'if(lm==null||!lm.isLocationEnabled())' in trusted_lan
assert 'identityStatus.setText(reason+' in ui_activity
assert 'link.same(NativeLocalLanLink.unique(cm))' in trusted_lan
assert 'putString(SALT,salt).putString(ID,id).putString(RANGE,range)' in trusted_lan
assert ui_activity.count('restoreTrustedLanForManualConnect();')==1
assert 'restoreTrustedLanForManualConnect();Intent config=makeIntent()' in ui_activity
assert 'if(rememberedLan&&lanLink!=null)' in app_routing
assert app_routing.count('NativeTrustedLan.refusal(this,lanLink,lanRanges)')==2
assert 'lanReceipt("Not enabled · service preflight: "+refusal)' in app_routing
assert 'lanReceipt("Not enabled · post-capture: "+refusal)' in app_routing
assert 'config.putExtra("localLanRestoreReason",lanRestoreReason)' in ui_activity
assert 'p.getString("localLanStatus","Not reported")' in ui_activity
assert 'Wonhee VPN 0.34.5 · local health report' not in ui_activity
assert 'localLanSummary' in app_routing and 'localLanSummary' in ui_activity
assert 'LAN TRUST — selected underlay differs; continuing without LAN' in app_routing
assert 'LAN TRUST — scope refused; continuing without LAN' in app_routing
assert 'return replies==null?Collections.emptyList():replies' in lan_relay
assert 'ACCESS_BACKGROUND_LOCATION' not in manifest
assert 'if(!NativeTrustedLan.forget(this))' in ui_activity
assert 'unregisterNetworkCallback(lanObserver)' in ui_activity
assert 'onLost(android.net.Network n)' in ui_activity and 'revokeLanOnChange(this)' in ui_activity
assert 'NativeLocalLanLink.unique(cm)' in ui_activity and 'lanObserver==null' in ui_activity
assert 'onDestroy(){clearLanApproval();super.onDestroy();}' in ui_activity
assert 'rootExperiments()?protectionMode.getSelectedItemPosition():PROTECT_OFF' in ui_activity
assert 'EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD' in app_routing
assert app_routing.index('EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD') < app_routing.index('stage="bootstrap";')
assert 'ApplicationInfo.FLAG_DEBUGGABLE' not in app_routing

# Shutdown must signal before heavy cleanup and not depend on capture visibility.
disconnect=app_routing.split('static String disconnectState(){',1)[1].split('static boolean liveLockdownProof()',1)[0]
assert 's.isAlwaysOn()||s.isLockdownEnabled()' in disconnect and 'captureIntact()' not in disconnect
stop=app_routing.split('private void requestStop(){',1)[1].split('@Override public void onRevoke()',1)[0]
assert 'stopping=true;' in stop and 'worker.interrupt()' in stop and 'retireLocalLan()' not in stop
assert 'STOP CLEANUP — LAN and DNS retired' in app_routing and 'STOP CLEANUP — TUN descriptor released' in app_routing
assert 'if(n==-2||n==-3||n==-4)' in lan_relay and 'capacityDenied' in lan_relay
assert 'if(!current())return Collections.emptyList();' in lan_relay
assert 'Reclaimable()bool' in lan_native

assert 'key.proto==6&&!syn?lan.tcpOwner(key,now):-1' in app_routing
assert 'if(owner<0&&(syn||key.proto==17))' in app_routing
assert 'scheduleWithFixedDelay(this::refreshProof,0,30,TimeUnit.MILLISECONDS)' in lan_relay
assert 'MAX_AGE_MS=100' in (root / "app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanProof.java").read_text()
assert 'proof.invalidate();' in lan_relay and 'proof.expired(now)' in lan_relay
assert 'if(!openingAllowed(f,app,generation)||!service.protectLocal' in lan_relay
assert 'long generation=openingProof();' in lan_relay
assert 'localLan.startVerifier()' in app_routing
assert 'relay.capabilitiesChanged(n,c)' in app_routing and 'relay.propertiesChanged(n,p)' in app_routing
assert 'if(n<=-100)' in lan_relay and 'TakeQueueDrops()' in lan_native
current=lan_relay.split('private boolean current(){',1)[1].split('private long openingProof()',1)[0]
assert 'verifyLink()' not in current and 'live.getAsBoolean()' not in current and 'proof.valid(now)' in current
assert 'if(!lan.replyAllowed())break;' in app_routing

assert 'if len(lanFlows)>=96{return -1}' in (root / 'native/cmd/wonhee-jni/dns_jni.go').read_text()
assert 'peakFlows=Math.max(peakFlows,flows.size())' in lan_relay

lan_shared=(root / 'native/local_lan_shared.go').read_text()
assert 'session uint64;ip uint32;port uint16' in lan_shared
assert 'duplicate LAN tuple' in lan_shared and 'g.used[lp/64]&mask!=0' in lan_shared
assert 'f.matches(p,true)' in lan_shared and 'remote.IP.Equal(net.IPv4(10,253,0,1))' in lan_shared
assert 'net.Dial(' not in lan_shared and 'DialContext' not in lan_shared
assert 'NativeLocalLanBridge.create(nativeSession,fd.getFd(),' in lan_relay

assert 'DrainPackets(' in lan_native and 'len>n-offset' in lan_relay
assert 'roleWork&&sessionUsable(underlay)&&protectedSockets()' in app_routing
assert 'lastPacketWork>=50?8:2' in app_routing

# Bounded per-flow idle polling; outbound traffic immediately re-arms polling.
assert 'MAX_EMPTY_POLL_DELAY_MS=32' in lan_relay
assert 'PENDING_CONNECT_MS=6000' in lan_relay and 'new ArrayBlockingQueue<>(LIMIT-8)' in lan_relay
assert 'NativeLocalLanTcpReset.forSyn(first,k)' in lan_relay
assert 'if(f.connectFailure||now-f.created>=PENDING_CONNECT_MS)' in lan_relay
assert 'if(f.connectReset!=null){if(replies==null)replies=new ArrayList<>();replies.add(f.connectReset);connectResets++;}' in lan_relay
assert 'it.remove();retire(f);' in lan_relay
assert 'now<f.nextPoll' in lan_relay and 'f.nextPoll=0;f.emptyPollDelay=0' in lan_relay
assert 'f.nextPoll=now+f.emptyPollDelay' in lan_relay

# Route validation uses the same native parser before peer creation.
assert 'stage="route-scope-preflight"' in app_routing
assert app_routing.index('stage="route-scope-preflight"') < app_routing.index('stage="native-registration"')
assert "RootlessNativeBridge.validateRouteScope(" in app_routing

# Profile import and audit safety contracts (source-level, not device persistence proof).
assert profiles.index('if(pair.equals(identity(other)))') < profiles.index('new SecureTunnelProfileStore(context).save(')
assert 'DUPLICATE_SLOT_NAME' in profiles
assert 'Verify saved profiles' in ui_activity and 'NativePeerProfiles.audit(this,' in ui_activity
assert 'SETUP REFUSED' in ui_activity and 'Select Enhanced Mode' not in ui_activity

# Shared offline validation must not silently replace the persistent snapshot.
assert 'NativePeerProfiles.validateOffline(this,config)' in ui_activity
assert 'NativePeerProfiles.validateOffline(this,saved)' in ui_activity
assert ui_activity.count('button(root,"Verify saved profiles",this::showProfileAudit)')==2
assert 'START SOURCE=' in app_routing
assert 'if(persistentSession){' in app_routing and 'chosen=NativeLockdownSnapshot.restore(this)' in app_routing

# Explicit retry must refuse before capture if OS lockdown is absent.
startup=app_routing.split('private void run(Intent intent){',1)[1]
assert startup.index('if(manualRetry&&!lockdownActive())') < startup.index('tun=establishCapture(')
# Initial persistent capture now waits in its own held-capture helper.
initial_capture=app_routing.split('private boolean awaitInitialLockdownCapture()',1)[1].split('private ParcelFileDescriptor establishCapture(',1)[0]
assert 'discardCaptured();' in initial_capture
assert 'publishMetrics("STARTING");Thread.sleep(100);' in initial_capture
assert initial_capture.index('discardCaptured();') < initial_capture.index('observeVpnNetwork(false)')
assert 'while(!stopping&&!revoked&&SystemClock.elapsedRealtime()<until)' in initial_capture
assert 'lockdownActive()&&VpnService.prepare(this)==null' in initial_capture
assert initial_capture.index('candidate.equals(observeVpnNetwork(false))') < initial_capture.index('captureNetwork=candidate;')
assert 'return startupCaptureIntact();' in initial_capture
assert startup.index('tun=establishCapture(') < startup.index('boolean initialProof=awaitInitialLockdownCapture();') < startup.index('stage="bootstrap";')
assert 'if(!initialProof)throw new NativePeerProfiles.Rejected("LOCKDOWN_NOT_CONFIRMED_AFTER_CAPTURE");' in startup
assert 'publishMetrics("STARTING");Thread.sleep(500);underlay=initialNetwork();' in startup
assert 'LOCKDOWN_SWITCHES_NOT_ENABLED' in ui_activity

# Customer dashboard must not infer peer verification from the draft.
assert 'int ready=active?prefs.getInt("readyPeerMask",0):0' in ui_activity
assert 'int total=active?prefs.getInt("activePeerCount",0):0' in ui_activity
assert 'shell.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));shell.addView(nav);' in ui_activity
assert 'styleInputs(shell);setContentView(shell);wireDraftAutosave();' in ui_activity
assert 'this::connectFromDashboard' in ui_activity and 'this::disconnectFromDashboard' in ui_activity
assert 'NativeAppRoutingService.running()||disconnectInProgress||rootRecoveryBusy||archiveBusy||approvedLan!=null' not in ui_activity
assert 'shell.setForceDarkAllowed(false)' in ui_activity
assert 'if(notice!=null&&"Starting…".contentEquals(notice.getText()))' in ui_activity
assert 'if(active)notice.setText("");' in ui_activity
assert ui_activity.index('tunnelOverview=label(dashboard,') < ui_activity.index('underlayStatus=label(dashboard,')
assert 'Advanced connection diagnostics' in ui_activity and 'Developer connection tests' not in ui_activity
assert 'appearance_v1' in ui_activity and 'PRIMARY_TEXT' in ui_activity
assert 'How LAN approval works' in ui_activity and 'No local DNS, discovery or IPv6.' in ui_activity
assert 'two guarded transient-hold restarts per boot' not in ui_activity
assert 'DNS routing explained' in ui_activity and 'Strict drops unattributed requests' in ui_activity
assert 'navIcon(i,i==next?PRIMARY_TEXT:INK)' in ui_activity
assert 'badge.setVisibility(active&&i<total?View.VISIBLE:View.GONE)' in ui_activity
assert 'heldRole==i&&holdSeconds>0?"Held"' in ui_activity
# Appearance is independent of VPN and LAN authorization state. In-place repaint
# must preserve current views, selected tab, spinner choices and live approvals.
appearance=ui_activity.split('private void chooseAppearance(){',1)[1].split('private static final String[] SECTIONS=',1)[0]
assert 'putInt("appearance_v1",i).commit())refreshAppearance()' in appearance
for forbidden in ('recreate(', 'autoSave(', 'clearLanApproval(', 'startForegroundService(', 'NativeAppRoutingService.running()', 'approvedLan=', 'setSelection(', 'setAdapter(', 'showPage('):
    assert forbidden not in appearance, forbidden
assert 'recolorAppearance(appearanceShell' in appearance and 'styleInputs(appearanceShell)' in appearance
assert 'i==page?ACCENT:SURFACE' in appearance and 'i==page?PRIMARY_TEXT:INK' in appearance
assert 'getSelectedView()' in appearance and '!(view instanceof CompoundButton)' in appearance
palette=ui_activity.split('private void applyAppearance(){',1)[1].split('private void chooseAppearance(){',1)[0]
# Stable existing preference IDs; only new palettes appended. All themes free.
assert 'APPEARANCES={"Follow system","Soft light","Midnight lavender","Peach Bloom","Pearl Mint","Starlight"}' in ui_activity
assert 'i>=0&&i<APPEARANCES.length?i:0' in ui_activity
assert 'boolean dark=appearance==2||appearance==5' in palette
assert 'case 2:BG=0xff18141f' in palette and 'default:BG=0xfffbf7ff' in palette
import re
colors=re.findall(r'(?:case [2345]|default):BG=0xff([0-9a-f]{6});INK=0xff([0-9a-f]{6});ACCENT=0xff([0-9a-f]{6});SURFACE=0xff([0-9a-f]{6});PINK=0xff([0-9a-f]{6});MUTED=0xff([0-9a-f]{6});CARD=0xff([0-9a-f]{6});PRIMARY_TEXT=0xff([0-9a-f]{6});break;',palette)
assert len(colors)==5
def palette_luminance(rgb):
    components=[int(rgb[i:i+2],16)/255 for i in (0,2,4)]
    linear=[v/12.92 if v<=0.04045 else ((v+0.055)/1.055)**2.4 for v in components]
    return sum(a*b for a,b in zip(linear,(0.2126,0.7152,0.0722)))
def palette_contrast(a,b):
    x,y=sorted((palette_luminance(a),palette_luminance(b)))
    return (y+0.05)/(x+0.05)
for bg,ink,accent,surface,pink,muted,card,primary in colors:
    assert len({surface,pink,card})==3, 'ambiguous repaint surface'
    for background in (bg,surface,pink,card):
        for foreground in (ink,muted):
            assert palette_contrast(background,foreground)>=4.5,(background,foreground)
    assert palette_contrast(accent,primary)>=4.5


# RC3.1: proof deadline miss retires all old sockets without retaining stale trust.
assert 'if(proof.expired(now)){holdExpiredProof(now);return false;}' in lan_relay
assert 'if(!proof.expireAndInvalidate(now))return;' in lan_relay
assert 'for(Flow f:flows.values())retire(f);flows.clear();' in lan_relay
assert 'if(lost)close("approved Wi-Fi lost");' in lan_relay
assert 'current()&&proof.sameGeneration(generation)' in lan_relay
assert 'getPackageManager().getPackageInfo(getPackageName(),0).versionName' in ui_activity

# December 2 qualification markers: correlate lifecycle edges, never imply capture proof.
assert 'qualificationEvent("TUN_ESTABLISHED_PERSISTENT")' in app_routing
assert 'qualificationEvent("TUN_ESTABLISHED_MANUAL")' in app_routing
assert app_routing.index('qualificationEvent("RECOVERY_HOLD_BEGIN")') < app_routing.index('qualificationEvent("RECOVERY_FORWARDING_RESUMED")')
assert 'qualificationEvent("TUN_RELEASE_BEGIN");try{tun.close();qualificationEvent("TUN_RELEASE_RETURNED");}' in app_routing
assert 'qualificationEvent("ANDROID_REVOKED")' in app_routing
assert 'QUAL_LIFECYCLE event=' in app_routing and 'SystemClock.elapsedRealtimeNanos()' in app_routing
assert 'QUAL_BOOTSTRAP event=' in bootstrap and 'query(host,1,slot)' in bootstrap and 'query("speed.cloudflare.com",1,3)' in bootstrap
assert 'qualificationEvent("ATTEMPT_BEGIN",purpose,type,attempt)' in bootstrap
assert 'qualificationEvent("ATTEMPT_FAILED",purpose,type,attempt)' in bootstrap
assert 'emptyPolls++;f.emptyPollDelay=' in lan_relay and 'if(n>0)nonemptyPolls++' in lan_relay
assert 'if(now<f.nextPoll){backoffSkips++;continue;}' in lan_relay
assert 'replies.add(f.connectReset)' in lan_relay # preserve RC3 terminal reset delivery

# All classified rejects remain drops; unknown native error remains fatal.
assert 'case dualwg.RouteReplyInvalidOrOutOfScope:return -4' in go
assert 'case dualwg.RouteReplyUnowned:return -5' in go
assert 'case dualwg.RouteReplyExpired:return -6' in go
assert 'if(n==-4||n==-5||n==-6){foreignReply++;nativeReplyDrop[i]++;' in app_routing
assert 'nativeInvalidReplyDrop[i]++' in app_routing and 'nativeUnownedReplyDrop[i]++' in app_routing and 'nativeExpiredReplyDrop[i]++' in app_routing

# RC5.3: uncertain observation holds and retires sockets, but does not stop retry.
assert 'if(!acceptObservation(verifyLink()))return;' in lan_relay
assert 'if(!acceptObservation(verifyLink()))return -1;' in lan_relay
assert 'if(observed==Observation.UNCERTAIN){holdUncertainProof();return false;}' in lan_relay
assert 'if(observed==Observation.RETIRE){close(' in lan_relay
hold=lan_relay.split('private synchronized void holdUncertainProof(){',1)[1].split('private boolean acceptObservation',1)[0]
assert 'proof.hold();' in hold and 'retire(f);flows.clear();' in hold and 'shutdown' not in hold
assert 'if(lost)close("approved Wi-Fi lost");' in lan_relay
assert 'if(!NativeLocalLanLink.validCapabilities(caps))close(' in lan_relay
assert 'return isAlwaysOn()||isLockdownEnabled();' in app_routing

# RC5.4: only an explicit remembered manual session may reauthorize after recovery.
assert 'config.putExtra("localLanAutoRestore",true)' in ui_activity
assert '!intent.hasExtra("localLanAutoRestore")' in lockdown
assert 'if(lanSavedToken.isEmpty()||persistentSession||stopping||revoked||captureLossLatched)return;' in app_routing
assert 'NativeTrustedLan.Match match=NativeTrustedLan.check(this,link);' in app_routing
assert 'lanEpoch!=lanAttemptEpoch' in app_routing
restore=app_routing.split('private void restoreRememberedLan(long now)',1)[1].split('private boolean localLanFast',1)[0]
assert restore.count('NativeLanRestoreTiming.fresh(result.began,SystemClock.elapsedRealtime())')==2
assert restore.index('lanEpoch!=lanAttemptEpoch') < restore.index('localLan=new NativeLocalLanRelay')
assert 'lanNextCheck=0;lanReceipt("Waiting · Wi-Fi recognition changed before activation")' in restore
assert 'NativeLanRestoreTiming.due(now,lanNextCheck,lanLastAttempt)' in restore
assert 'if(result.link==null){lanReceipt("Waiting · "+result.reason);return;}' in restore
assert 'NativeLanRestoreTiming.NORMAL_RECHECK_MS' in restore
assert '!localLanLive(approved)||!result.link.same(NativeLocalLanLink.read(cm(),approved))' in restore.replace('\n','').replace(' ','') or ('!localLanLive(approved)' in restore and '!result.link.same(NativeLocalLanLink.read(cm(),approved))' in restore)
assert 'new NativeLocalLanPolicy.Scope(candidate.getNetworkHandle(),1,match.range,link.ranges,sessionHomeCidr)' in app_routing
assert 'restoreRememberedLan(now);' in app_routing
assert 'new java.util.concurrent.FutureTask<>(()->inspectRememberedLan(candidate,token))' in app_routing
assert 'FOREGROUND_SERVICE_LOCATION' in manifest and 'ACCESS_BACKGROUND_LOCATION' not in manifest
assert 'status.setText(formatActivity(report))' not in ui_activity
assert 'View detailed counters' in ui_activity and 'Developer diagnostics' in ui_activity

# Initial persistent capture is held and unpinned until lockdown settles.
assert 'if(persistentSession&&captureNetwork==null)return null;' in app_routing
assert 'boolean initialProof=awaitInitialLockdownCapture();' in app_routing
assert 'candidate.equals(observeVpnNetwork(false))' in app_routing
assert 'NativeInitialCaptureGate gate=new NativeInitialCaptureGate();' in app_routing
assert app_routing.index('boolean initialProof=awaitInitialLockdownCapture();') < app_routing.index('stage="bootstrap";')

# Pinned VPN loss observer supplements, never replaces proof polling.
capture_observer=app_routing.split('private synchronized void observedCaptureLoss(Network n)',1)[1].split('private void watchNetworks()',1)[0]
assert 'captureNetwork==null||!captureNetwork.equals(n))return;' in capture_observer
assert capture_observer.index('captureLossLatched=true;') < capture_observer.index('networkDirty.set(true);')
assert 'qualificationEvent("CAPTURE_CALLBACK_LOST")' in capture_observer
capture_watch=app_routing.split('private void watchNetworks()',1)[1].split('NetworkRequest request=',1)[0]
assert capture_watch.index('if(Build.VERSION.SDK_INT>=30)') < capture_watch.index('.clearCapabilities()') < capture_watch.index('cm().registerNetworkCallback(vpnRequest,captureCallback)')
assert '.addTransportType(NetworkCapabilities.TRANSPORT_VPN)' in capture_watch
assert 'Android 10; existing proof polling retained' in capture_watch
assert 'onLost(Network n){observedCaptureLoss(n);}' in app_routing
assert 'cm().unregisterNetworkCallback(captureCallback)' in app_routing
assert 'if(captureLossLatched||revoked||stopping)return false;' in app_routing
assert 'if(now>=nextHealth||networkDirty.getAndSet(false))' in app_routing
assert 'if(!captureIntact()){captureLossLatched=true;' in app_routing

# Reject unsupported input before allocating an owned packet; preserve bounded parser.
packet_pump=app_routing.split('private boolean pump(long now)',1)[1].split('private boolean closePeers()',1)[0]
assert packet_pump.index('NativeAppRoutingPolicy.key(buffer,n,false)') < packet_pump.index('if(key==null){unsupported++') < packet_pump.index('byte[] p=Arrays.copyOf(buffer,n);')
