# Wonhee VPN 0.36.0 RC1 — publication dossier

Status: **release candidate; not yet approved for publication**.

## Immutable acceptance baseline
- Source: `e8d6e59114fd16b6ddebdd794c8fd0935697b2ea`, build 217, Android application ID `com.yooshastan.wonheeproxy`.
- [Packaging CI](https://github.com/yooshastan/Wonhee-Proxy/actions/runs/46702699348), [Android CI](https://github.com/yooshastan/Wonhee-Proxy/actions/runs/46702715701), [native CI](https://github.com/yooshastan/Wonhee-Proxy/actions/runs/46702715631): passed.
- Locally signed with the original production key; keep the exact signed APK and its SIGNED-SHA256SUMS and SIGNING-RECEIPT.txt on the maintainer workstation.
- [Owner device acceptance](https://github.com/yooshastan/Wonhee-Proxy/pull/108#issuecomment-7321111718): Samsung A36 and Pixel 8a Standard Mode, 24 PASS, 0 FAIL, 2 NOT VERIFIED (attached LAN). Fresh production installs with explicit backup/restore; no old official in-place migration established.
- Canonical release candidate is the pinned, signed `releaseCandidate` artifact, not the historical `assembleRelease` variant. Do not rebuild, resign, renumber, or publish a different APK on the strength of this acceptance.

## Store listing draft

**Name:** Wonhee VPN

**Short description:** Bring your own WireGuard profiles. Route apps through independent VPN exits and reach your private home network.

**Description:** Wonhee VPN is an independent Android VPN client for your own WireGuard configurations. Connect with one internet exit, separate traffic between two exits, or add a private Home connection for compatible self-hosted services. Organize app and protocol routing, choose supported encrypted DNS transports, and optionally block domains using local filtering. Standard Mode works without root. Android Always-on VPN and Block connections without VPN can be configured separately. Optional Enhanced controls require root and are experimental; they are not a requirement for normal use.

Wonhee is not a VPN provider: it does not supply VPN servers, subscriptions, or anonymous access by itself. You need valid WireGuard profiles from your provider or your own infrastructure. Captured IPv6 is blocked in this preview rather than routed through IPv6 tunnels; application-owned encrypted DNS is not universally intercepted. Local network access is explicit, limited, and per connection; do not advertise it as verified until the targeted check passes.

**Compatibility:** Android 8.0+ is the declared minimum SDK; the current native packaging is ARM64 only. Physical acceptance to date is limited to the two Android 16 test devices. Do not imply that all Android versions or devices have been tested.

**Release notes:** Modern five-tab interface; Standard rootless operation; one or two internet exits and optional private Home tunnel; category and per-app routing; supported encrypted DNS and domain filtering; portable encrypted profile archives; Android lockdown setup and connection recovery.

## Store assets
Use actual RC1 screenshots of Home, Tunnels, Routing, Protection and Activity. Use demonstration profiles, omit server addresses, usernames, private keys, app inventory and identifiers. No claims of guaranteed anonymity, universal leak prevention, audited security or unlimited service.

## Final approval gates
- [ ] Direct attached-LAN validation or accurately disclose/disable unverified feature; issue #107 persistence is not a new release requirement.
- [ ] Independent controlled egress/no-fallback checks, including DNS/IPv6 scope and interruption; distinguish app counters from destination receipts. No universal leak-free claim.
- [ ] Enhanced remains explicitly experimental unless independently qualified; avoid claiming compatibility across root managers or kernels.
- [ ] Review actual app permissions, privacy behavior, support/contact and published privacy policy against release source. No telemetry or data collection claims beyond verified implementation.
- [ ] Check merge conflicts and retain historical Batch A–I roadmap and history; no force push. Verify no application or native source differences from accepted baseline on promotion branch.
- [ ] Owner confirms exact signed APK checksum and approves store submission.

No YS Core, YS Hardening, KPM, telemetry integration, or monetization system is required. No extra UI redesign or version cycle.
