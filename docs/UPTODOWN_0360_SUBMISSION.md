# Wonhee VPN — Uptodown submission dossier (draft; NOT approved)
 
Candidate: build 231, versionName 0.36.0, com.yooshastan.wonheeproxy. Internal label RC6. Android 10+ (API 29), ARM64 only, target API 35. Keep exact signed qualified APK, SHA-256, original certificate, source commit and build provenance. The store listing is a draft; publication is blocked pending physical and independent security evidence.

## Proposed store copy

**Name:** Wonhee VPN

**Short description:** A rootless Android WireGuard client with flexible app routing and multiple tunnels.

**Description:** Wonhee VPN lets you import your own compatible WireGuard profiles and choose how Android application traffic is routed. Configure two Internet exit tunnels and an optional Home tunnel for private services. Set app and protocol routing preferences, use supported encrypted DNS options and optional local domain blocking, and manage approved local Wi-Fi access. Standard mode does not require root. Android's Always-on VPN and Block connections without VPN settings provide optional operating-system protection. You supply your own WireGuard server configurations; Wonhee is not a bundled VPN subscription or a provider of exit servers.

**Release notes (proposed, subject to validation):** Improvements to VPN startup, recovery when a physical network is temporarily unavailable, capture-loss detection, remembered Wi-Fi verification, and packet-processing allocations. Simplified connection and routing status.

## Scope and privacy disclosures for owner review

- App routing uses Android VPN access and package visibility to configure application rules. Optional precise location permission supports recognition of explicitly remembered secured Wi-Fi; it is not a location tracking feature. No background location permission. Direct approved LAN traffic does not traverse the Internet exit tunnels.
- Imported profiles can contain sensitive private keys. Do not include profiles, endpoints, local identifiers, packet captures or unredacted diagnostics in screenshots or public issue reports. Review actual production storage, backup and diagnostic behavior against the published privacy notice.
- Encrypted DNS applies to supported managed DNS flows, not all application-owned encrypted DNS. Captured IPv6 is blocked rather than tunneled in this version. Android system exemptions, rooted activity, and intervals without effective OS lockdown are outside any blanket protection claim. No promises of anonymity, universal leak prevention or battery gains.
- No paid subscription or advertising claims until the actual packaged behavior is verified. No experimental KPM, Core or research telemetry features in release scope.

## Submission checklist

- [ ] All four exact-head CI checks passed, unsigned production artifact verified.
- [ ] Sign locally with the original certificate; preserve signed SHA-256 and receipt.
- [ ] Independent per-device security verification and final functional acceptance tied to signed SHA-256. Review capture transition evidence and unresolved UID exemptions.
- [ ] Matched resource measurements and owner review; do not substitute CI for runtime evidence.
- [ ] Verify dependency notices/licenses, permissions and packaged assets.
- [ ] Verify developer/support and privacy-policy URLs are live and accurately describe this version. Owner supplies the confirmed contact URL.
- [ ] Capture current genuine Home, Tunnels, Routing, Protection and Activity screenshots with private details redacted; no legacy build screenshots or mockups.
- [ ] Upload only the exact accepted signed APK via the Uptodown Developers Console, with screenshots, accurate description and release notes. Submit for review only after owner approval. Uptodown decides publication.
 
References: https://support.uptodown.com/hc/en-us/articles/360053260491-How-to-publish-an-app-on-Uptodown ; https://support.uptodown.com/hc/en-us/articles/360052792972-Uptodown-s-app-publication-criteria
