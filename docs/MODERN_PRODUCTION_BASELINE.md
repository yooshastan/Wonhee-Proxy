# Modern production baseline — release engineering policy (2026-12-02)

RC4.3/224 (b195ca929074f71e3c821bda718a3383293fd9cd) remains the frozen LAN compatibility candidate; all four original workflows passed. This independent branch is a migration/qualification track, not a distribution build. No signing or publication.

## Requirements
- Use supported modern Android APIs on production networking paths. API-gated compatibility implementations must have explicit justification and tests. Do not treat deprecated as necessarily insecure; review actual reachability and behavior.
- Prefer current stable security-patched dependencies and tools. Experimental previews may run in separate CI, never silently replace the public candidate. Pin versions and checksums, preserve source/module provenance, scan dependencies and final native binaries, require review of findings; never claim scanner success proves security.
- Preserve rootless Standard-only, three independent peer roles, encrypted DNS and filtering, strict scope/ownership, Android lockdown, five themes, settings, signing identity. No telemetry, KPM, root dependency, or user network data in CI.
- Do not raise target/min SDK merely for version numbers. Android 17 / API 37 introduces ACCESS_LOCAL_NETWORK for target 37; implement and test runtime permission grant/denial/revocation for direct LAN and any local endpoint bootstrap before promotion. Test on API 35/36/37; current physical devices are API 36. Investigate target 36 compatibility in parallel. Android Play target requirement is not assumed to be an Uptodown policy.
- Current production pins: compile 36, target 35, AGP 8.12.2, Gradle 8.13, NDK 27.2.12479018, build Go 1.23.5, quic-go 0.50.0. Go 1.23 is outside upstream support. quic-go 0.50.0 is in the published affected range of GHSA-47m2-4cr7-mhcw (client crash); actual reachability/exploitability in Wonhee not established. Block publication pending dependency remediation and verification.
- Phase 1: Go 1.27.4, quic-go 0.66.0, keep existing WireGuard pin unless a reviewed change is needed. Run isolated module resolution, native race/protocol tests, ARM64 cross compile and govulncheck v1.10.0. Review generated module patch, adapt QUIC APIs if needed, scan actual Android JNI binary with its real toolchain (host source scan is not sufficient). No automatic dependency commits or signing.
- Phase 2: migrate AGP 9.5 stable series / compatible Gradle and SDK 37 / NDK r30 on separate commits; verify JNI exports, 16 KiB pages, min API compatibility, Android lint and packaging. Confirm exact patch versions and hashes before use. Review obsolete API inventory with production compilation/lint, document necessary compatibility exceptions. Add regression preventing reintroduction of primary WifiManager.getConnectionInfo in trusted LAN. 
- Phase 3: merge reviewed changes into a uniquely versioned successor, full CI and signed physical qualification: remembered LAN (both phones), A/B/Home, DNS failure/QUIC authentication, capture-loss/lockdown and physical egress, memory/polling comparison. API 37 emulator/device permission behavior and Android 16 physical tests. Do not repeat generic capture sessions.
- Keep RC4.3 available for a focused LAN test; no public APK until dependency and security gates resolved.

## Upstream references
- https://go.dev/doc/devel/release
- https://pkg.go.dev/github.com/quic-go/quic-go@v0.66.0
- https://github.com/quic-go/quic-go/security/advisories/GHSA-47m2-4cr7-mhcw
- https://developer.android.com/privacy-and-security/local-network-permission
- https://developer.android.com/build/releases/agp-9-5-0-release-notes
- https://developer.android.com/ndk/downloads

### Native migration iteration 2
The first probe resolved Go 1.27.4 and quic-go 0.66.0, but compilation failed on removed quic.Connection/EarlyConnection types. Migrate the three production references to *quic.Conn (same protected PacketConn, endpoint, TLS 1.3, explicit HTTP/3 handshake wait, timeout, cancellation and no redial). Baseline scan now uses an isolated original-source worktree and prepares module checksums before scanning. Record resolved module files for review. This branch is intentionally not a normal APK candidate until module pins/checksums and all normal build workflows are reconciled.
