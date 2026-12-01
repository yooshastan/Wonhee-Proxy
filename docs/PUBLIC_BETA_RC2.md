# Wonhee VPN 0.36.0 RC2 — Batch L publication dossier

Status: **physical device acceptance complete; not yet approved for public distribution**.

## Frozen candidate

- Source: `437ed6089d8a2cc4b5479add32fb259887975a63`, versionName `0.36.0-rc2`, versionCode 218, application ID `com.yooshastan.wonheeproxy`.
- [Packaging CI and unsigned qualification artifact](https://github.com/yooshastan/Wonhee-Proxy/actions/runs/46719972177); artifact `wonhee-0.36.0-rc2-unsigned-qualification`, ID 15524928564, archive digest `sha256:a6479ef600f5218b5a12397e59b6b39b2f86c333b9c48650f7bf0257f96e85ca`. Archive digest is not the signed APK digest. Artifact expires December 15, 2026.
- [Android CI](https://github.com/yooshastan/Wonhee-Proxy/actions/runs/46719982454) and [native CI](https://github.com/yooshastan/Wonhee-Proxy/actions/runs/46719982352) succeeded. The Android CI debug artifact is NOT the public candidate.
- Owner reported December 1, 2026: Samsung A36 and Pixel 8a, 11/11 each (22/22 total), including saved LAN intent, reconnect, restart, changed-Wi-Fi reapproval, revocation, Standard-only interface, three tunnels, playback and persistent protection. This is owner-reported device evidence, not an independent security audit. Do not request the same acceptance checklist again unless an APK change or a specific evidence gap requires it.
- Preserve the exact locally signed build 218 APK, signed APK SHA-256 and signing receipt. Do not rebuild, re-sign, rename its internal package ID or bump the version on the strength of acceptance. The debug package suffix is not the production identity. Retain the existing production key; verify signer continuity locally.
- Ordinary `assembleRelease` still targets 0.15.61/108. Both legacy signed-release workflow jobs are disabled in this promotion branch. Do not enable them or distribute an unsigned qualification artifact. Promotion changes documentation and CI safeguards only.

## Store and website copy — draft

**Name:** Wonhee VPN

**Short description:** Multiple WireGuard tunnels, app routing and private home access.

**Description:** Wonhee VPN is an independent Android VPN client for your own WireGuard profiles. Connect through one or two internet exits and optionally access a private home network for compatible self-hosted services. Organize application and protocol routing, configure supported encrypted DNS transports, and use optional domain filtering. The public interface uses Standard Mode without root. Android Always-on VPN and Block connections without VPN can be configured in Android settings. Local network access requires explicit approval; remembered intent is subject to revalidation.

You need valid WireGuard profiles from a compatible provider or your own infrastructure. Wonhee does not supply VPN servers or a subscription. This public beta is not a guarantee of anonymity, universally intercepted DNS, or leak-free operation. Captured IPv6 is blocked rather than routed through IPv6 tunnels in the preview; app-owned encrypted DNS is not universally intercepted. The native build is ARM64 only; declared minimum Android 8.0 (API 26), tested on two Android 16 devices. Other combinations are not yet qualified.

**Release notes:** Rootless Standard-only public experience; modern five-tab navigation; independent internet exits and optional Home tunnel; app and protocol routing; supported encrypted DNS and filtering; saved local network intent with reapproval boundaries; Android persistent protection and recovery options.

**Screenshots:** Actual build 218 screens (Home, Tunnels, Routing, Protection, Activity), with demonstration profiles. Redact keys, endpoints, personal app inventory, IP addresses and identifiers. Use a square, high-quality app icon. No fabricated UI.

## Gates before publication

- [x] Targeted dual-device RC2 acceptance reported.
- [x] Exact-head Android/native CI verified successful.
- [x] Identify production package and unsigned qualification artifact; isolate obsolete release jobs.
- [ ] On maintainer workstation verify the exact previously installed signed APK: SHA-256, signer digest against established production key, APK package/version, non-debuggable status, ABI and merged manifest. Record evidence without secrets.
- [ ] Independent controlled traffic/no-fallback evidence (including DNS and IPv6 scope, loss/recovery). Do not represent counters or UI as proof; preserve known limitations. Do not repeat the full device matrix.
- [ ] Audit packaged permissions and reachable components; QUERY_ALL_PACKAGES is declared in the RC manifest and needs a documented necessity review for local routing. Verify no research/telemetry collection or exposed root/lab entry points, review dependencies and distribution notices. No unverified data-handling promises.
- [ ] Confirm actual privacy behavior, publish reviewed privacy policy, setup instructions, support contact and known limitations on official website. Verify rights to all distributed components.
- [ ] Verify mergeability and exact promotion-head CI. Preserve main history and original Batch A–I roadmap; no optional Core/research PR merges. Compare promotion to frozen candidate and require only docs/CI differences; account for main-only roadmap commits on merge.
- [ ] Add real screenshots and metadata in Uptodown Developer Console, then owner approves exact signed APK submission. See [publication instructions](https://support.uptodown.com/hc/en-us/articles/360053260491-How-to-publish-an-app-on-Uptodown) and [publication criteria](https://support.uptodown.com/hc/en-us/articles/360052792972-Uptodown-s-app-publication-criteria).

No new feature development, package migration, KPM, YS Core, telemetry rollout, or monetization work is a release prerequisite. If a gate exposes an actual APK defect, isolate the fix and qualify affected paths before replacing the frozen candidate.

## After publication

Use 0.36.x for customer-reported regressions and compatibility; publish guides for self-hosted and provider-owned profiles. Promote real multi-exit + Home workflows, not generic anonymity claims. Use store statistics and voluntary support reports rather than adding telemetry. Keep Pro/Connect plans separate until demonstrated demand.
