# Wonhee historical research archive — Batch M

## Preservation contract

The last intact pre-cleanup RC3.1 source is [56d8ab3](https://github.com/yooshastan/Wonhee-Proxy/commit/56d8ab3e4b4825ed8017b840187087126b10eb01), build 220, retained at [archive/pre-production-cleanup-rc31](https://github.com/yooshastan/Wonhee-Proxy/tree/archive/pre-production-cleanup-rc31). The branch is a historical source reference, not a supported app or a signed binary archive. Do not force-push, erase Git history, publish old APKs, or commit raw captures, keys, credentials or device identifiers. Keep the maintainer's exact signed build 220 APK and signing receipt offline. The older RC2-based December 2 work remains in closed PR #113; its reconciled successor is PR #114.

## Findings and source references

| Research track | Outcome and engineering lesson | Historical source |
| --- | --- | --- |
| Root kernel multi-tunnel routing and egress guards | Kernel/control-plane experiments established useful isolation and rollback concepts, but root guard activation and Wi-Fi/recovery failure reports prevent treating them as reliable customer defaults. Preserve the reports, not a runtime dependency. | [Root guard issue #41](https://github.com/yooshastan/Wonhee-Proxy/issues/41), [root routing issue #89](https://github.com/yooshastan/Wonhee-Proxy/issues/89) |
| Rootless multi-tunnel | One Android VpnService with multiple independent upstream WireGuard peers is the product direction. Native routing and flow ownership are not dead code just because their names or source paths contain lab/debug. | [Rootless requirement #101](https://github.com/yooshastan/Wonhee-Proxy/issues/101), [RC3.1 source](https://github.com/yooshastan/Wonhee-Proxy/tree/56d8ab3e4b4825ed8017b840187087126b10eb01) |
| Root/Enhanced recovery | Existing Standard code still reads retained owned-firewall journals and refuses ambiguous transitions. Removal must not strand prior rooted installations, clear rules indiscriminately, or treat a pending journal as clean. | Historical NativeEgressGuard, NativeGuardLifecycle, NativeLockdownSnapshot, NativeAppRoutingService and NativeAppRoutingActivity at RC3.1 |
| Optional YS Core | Descriptor-copy and protocol codec staging did not establish a qualified live integration. Keep independent and optional; no Core or KPM prerequisite. | [Wonhee PR #105](https://github.com/yooshastan/Wonhee-Proxy/pull/105) |
| LAN approvals | Explicit intent and live link proof are separate; never persist a stale Android network handle as trust. | [Issue #107](https://github.com/yooshastan/Wonhee-Proxy/issues/107), [RC3 qualification](../RC3_LAN_SECURITY_QUALIFICATION.md) |
| Packet qualification | RC3.1 retains 30 ms proof scheduling, 100 ms expiry, retirement of old sockets and fresh same-link proof after a transient miss; 32 ms polling cap and bounded TCP pending reset behavior. December 2 observed transition traffic remains a release blocker. | [December 2 qualification](../DEC02_PACKET_QUALIFICATION.md), [PR #114](https://github.com/yooshastan/Wonhee-Proxy/pull/114) |
| Research telemetry | Owner discontinued persistent research collection. Preserve local aggregate diagnostics; no collector or upload prerequisite. No claims about packaged telemetry absence until APK inspection. | RC2 publication dossier and maintainer directive |

Historical physical-device outcomes in the existing dossiers are owner-reported, not independent packet-security verification. Preserve original Batch A–I roadmap and development history; do not reinterpret failed experiments as accepted production behavior.

## Cleanup inventory and ordering

1. Production candidate currently compiles src/debug/java, resources and assets. Legacy main manifest contributes components. Create a dependency inventory before changing source sets.
2. RootlabApplication is a no-op Application subclass; its name is historical, not evidence of active root functionality. Normalize only after manifest and test review.
3. NativeAppRoutingActivity has direct references to RootlessNativePeerActivity, RootlabReadinessActivity and RootlabTwoPeerActivity, Enhanced controls, and owned-journal recovery. Remove lab-only navigation and root activation paths separately from old-device migration handling.
4. NativeAppRoutingService references NativeEgressGuard for pending-journal refusal, root activation, validation compatibility, cleanup, recovery and status. Standard's refusal path must remain until a proven migration policy replaces it. Audit NativeRecoveryMonitor, NativeLockdownSnapshot, boot receiver and guard lifecycle callers. Do not remove entire guard dependency by name.
5. Main manifest declares RootDualKernelActivity, RootMultiKernelActivity, legacy VPN and routing activities, legacy jobs/receivers/services and quick-settings tile. Inspect actual merged manifest; remove dormant components from production, then prove no references before deleting classes.
6. Audit JNI exports, native probe paths and dependencies separately. Retain all active WireGuard, per-app routing, encrypted DNS, Home, LAN, native flow isolation and Standard Android lockdown logic. Tests for retired experiments belong in history; replacement tests must cover production safety, not simply delete failing assertions.
7. Normalize production build only after source closure: package ID/signing continuity, monotonically increasing candidate version, non-debuggable artifact, ARM64 payload, existing settings/profile format compatibility. No obsolete assembleRelease publication.
8. Inspect exact APK DEX, manifest, assets and native exports for residual root/lab/research functionality. Run Android/native/packaging CI, migration fixtures and one coordinated two-device session. Preserve RC3.1 rollback artifact; no publication with unresolved transition traffic.

## Release gate

No deletion based solely on class name, hidden UI, or apparent inaccessibility. No automatic execution of privileged migration on stock devices. An old owned-firewall journal must be either safely resolved through a separately retained historical recovery path with explicit user action or fail closed with precise recovery instructions. No broad iptables flush, SELinux changes, KPM, mandatory root, telemetry or new networking architecture. This is an inventory and preservation record; code deletion and APK absence are not yet verified.

## Batch M retirement milestone

The shared activity and service now retire Enhanced startup in all build variants, including debug. New root flags are rejected before endpoint bootstrap; the service no longer constructs/installs NativeEgressGuard or the root-only validation bridge, and never automatically reconciles an old firewall journal. Legacy Enhanced settings imports and saved startup snapshots are refused, not silently downgraded; existing stored data remains intact until the owner explicitly saves Standard. Retained owned-firewall journals still block connection and may be inspected or recovered through existing explicit offline cleanup with verified shutdown. No automatic root request for a clean Standard installation. Keep historical root guard and rollback tests until remaining migration dependencies are isolated. These changes require fresh CI and actual migration qualification; do not claim all root code has been physically removed.

The 60c274f packaging run compiled successfully and verified absence of 140 additional common-source DEX classes, but rejected the retained generated root-only DNS executable. The corrective main asset source-set separation must pass the unchanged APK asset absence audit before qualification. No changed build 220 artifact is published.

## Migration-only guard boundary

The Standard VPN service no longer contains the active guard object, validation listener lifecycle, root proof wait, root-protected web test execution or guarded transient restart loop. Standard Android lockdown proof, protected socket checks, bounded recovery, held capture on failures, routing isolation and monotonic lifecycle evidence remain required. The historical NativeEgressGuard class is now a static migration-only boundary: its existing preference names and journal codec are preserved, and it may inspect an old owned plan, acknowledge verified later-boot absence or perform explicitly authorized offline cleanup. It cannot install rules, create a journal, run an auditor or automatically reconcile on startup. The original activation implementation and tests remain recoverable from archive/pre-production-cleanup-rc31. The plan/runtime codec still contains historical capabilities required for inspection/removal; this milestone does not prove absence of every root-related method from DEX. Verify CI, old-journal migration on a controlled rooted device, and fresh Standard operation before considering further removal.

## Physically retired sources

NativeValidationDnsBridge.java and NativeGuardProof.java, and the historical NativeGuardProofTest.java fixture, are removed from the active source tree. Their original implementation and fixture are retained at the pinned RC3.1 archive commit 56d8ab3e4b4825ed8017b840187087126b10eb01. Historical root proof scheduling and loopback listener assertions are retired with them; Standard lockdown, LAN proof, DNS transport and exact-owned journal recovery tests remain. NativeValidationDnsPlan and NativeValidationDnsPolicy are retained for historical journal decoding and exact rule recovery; these are not the removed listener. The larger legacy source inventory still needs a separately validated retirement of its build/test consumers.

## Standalone lab source retirement

All 20 retired standalone debug-lab Java classes are removed from the active tree. The original root experiments and the synthetic TUN classifier fixture and source-only preview contract remain at the pinned RC3.1 archive. Debug and candidate manifests now share the Standard component boundary; the debug package suffix is intentionally retained for side-by-side installs. The native bridge and active app-routing, DNS, LAN, profile, and lockdown tests are retained. Legacy main-source classes and their build consumers remain for the next isolated retirement step. This change requires exact-head Android and production packaging CI.
