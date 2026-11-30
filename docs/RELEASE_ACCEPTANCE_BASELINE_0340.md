# Release acceptance baseline — 0.34.0 (208)

Accepted candidate: d06269a23b02aa1eec7d0463c36d5d5347779909, PR #104.
Android CI 46348492488 and native CI 46348492557 passed. Device acceptance reported 2026-11-29.

## Device acceptance
All nine user-reported checks passed: configuration preservation, startup, initial LAN loading, subsequent navigation, uninterrupted Navidrome playback, simultaneous exits, encrypted DNS/filtering, manual IP checks, ordinary networking after shutdown.

Observed diagnostics: three verified peers, 75.7 MB Home received, LAN peak 68/96, zero capacity denials, zero native queue drops, zero recovery attempts, 286996 polls / 18667 reply packets, CPU samples 51.6/37.5/22.5%, RSS 402–407 MB. Nine connect failures, two foreign reply drops and four DNS ownership rejections merit review. Root guard not active. Manual IP checks are not independent leak certification; CPU samples are not controlled battery benchmarks.

## Historical evidence
Earlier development established multi-tunnel routing, encrypted DNS transports, filtering, root egress guard and rollback, profile archive and recovery contracts. Preserve evidence; rerun applicable automated regressions rather than treating historical results as current release certification.

## Release direction
Standard/rootless is the primary product. Enhanced/root is optional and must not block Standard release unless shared security is affected. YS Core is optional, authenticated local observation; no mandatory privileged dependency. Commercial entitlement architecture stays inactive; no mandatory telemetry or sale of individual activity.

## Next gates
- ASUS broad AllowedIPs import workflow: accept valid profile, separate explicitly confirmed covered private destinations from peer permissions; never infer LAN subnet from tunnel interface.
- Read-only ADB acceptance capture first, then controlled instrumentation for startup/stop, test apps, transitions and independent leak evidence. Unknowns are SKIP, not PASS.
- Verify on stock non-rooted device and rooted device using Standard; validate Enhanced separately.
- Customer onboarding, UI, release signing, privacy/licensing and distribution.
- No public beta claim until current release gates pass.
