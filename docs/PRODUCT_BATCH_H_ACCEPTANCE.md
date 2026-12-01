# Product Batch H — 0.32.0 acceptance gates

Authoritative batch letters remain unchanged (see PRODUCT_BATCH_ROADMAP_A_I.md).
Do not deliver diagnostic-only APKs. Use the consolidated branch and a single device
checklist; only request an intermediate device experiment when a release blocker
cannot be proved by source inspection or CI. This checklist is not a passing receipt.

## H1–H2: customer presentation and trustworthy status
- Clean home dashboard: clear Connect/Disconnect state; disabled actions explain lockdown.
- Separate physical Wi-Fi and VPN validation; do not imply all traffic is protected from Android's VPN validation.
- Traffic rates, tracker counter and Home/Exit A/Exit B health reflect current, not stale, evidence.
- Export and clipboard health reports contain only allowlisted fields, not peer endpoints, credentials, raw app inventory or packet payload.
- Simulated loss, stale heartbeat and retained guard visibly differ from connected.

## H3: setup and routing
- Existing A/B/Home profiles and default Exit A survive in-place update; no automatic reset or new routing authority.
- Import A, B and optional Home; Home route must be covered by the profile.
- Select default exit, category and protocol override; explicit blocks and authorized Home semantics remain unchanged.
- Search and bulk assignment require explicit confirmation and preserve unrelated settings.
- App preference expansion is independent of limited-capture selection; duplicate/shared UID restrictions still enforced.
- Advanced endpoint, firewall, DNS and developer tests are discoverable but not in the daily workflow.

## H4: settings and credential migration
- Legacy routing backup still imports; schema-2 preferences round trip and malformed/oversize/unknown or incompatible values are refused before write.
- Restore cannot mutate live VPN, Android lockdown settings or guard journals; existing saved persistent startup needs explicit review/resave.
- Encrypted profile transfer: known archive restores across devices with a strong passphrase, corrupt/wrong-passphrase/truncated file rejected before any profile write; duplicate peer identities refused, optional Home removal explicit, unrelated profile order preserved.
- Android Keystore remains the at-rest storage; never persist plaintext archive or passphrase, no credential logging. Portable archive confidentiality depends on passphrase quality.
- HOSTS snapshot export/import reproduces the canonical checksum, prior snapshot stays recoverable, no live relay or guard mutation.
- Test interrupted document picker, canceled password dialog, configuration change, process death and storage failure.

## H5: simplicity, visual consistency and accessibility
- Restrained lilac/plum/soft-pink K-pop-inspired identity; readable text and clear hierarchy.
- Pixel 8a and Samsung A36: 360 dp width and large-font settings, no clipped navigation or buttons, dialogs scroll if necessary.
- Light/dark system settings: verify text/input/spinner/disabled states and focus/contrast on real devices.
- Screen reader names for tabs and expandable controls; 48 dp touch targets; no color-only security status.
- Home, Tunnels, Routing, Protection and Activity reachable without duplicative links or long daily scroll.

## Regression gate from Product Batch F/G: strict Wi-Fi
Physical Wi-Fi loses VALIDATED with strict guard + native lockdown. Observed root-owned WLAN DNS drops and successful encrypted peer traffic over Wi-Fi. Existing bridge is DNS-only and prohibited in strict mode. **Unresolved; diagnostics do not fix this.**
- Prove genuine DNS and HTTP/HTTPS NetworkMonitor checks through an approved protected path, not a fabricated 204 or disabled checks.
- No direct arbitrary DNS/HTTP(S), UID-wide bypass, plaintext resolver fallback, or weaker lockdown. Preserve exact-owned firewall cleanup and AFWall/YS Hardening compatibility.
- Verify dual-stack behavior, current underlay, actual Wi-Fi validation and system default; if Exit A is held/down, validation must not claim success.
- Independent packet capture under startup, peer failure, crash, Stop, and Wi-Fi/cellular migration; preserve existing security and recovery guarantees.
- If stock Android lockdown cannot support the desired validation semantics without a privileged route change, document that architectural constraint rather than conceal it. Obtain explicit design approval before relaxing protection.

## Delivery gate
Latest commit CI (Android, native, archive/backup tests) green; install using existing dev identity with strict version check and exact-owned update preparation. Device acceptance is not inferred from CI. Batch I handles production signer, public distribution, long-duration recovery and independent leak validation. Do not call a debug preview a customer-ready release.

### Protected HTTPS reachability (not physical validation)
- Explicit user action, fixed host and path, configured encrypted DNS route only; exact own-UID TCP tuple inside VPN, no protect() or underlay fallback. Verify 204 with authenticated TLS; refusal on redirects, malformed responses, wrong tuple, held role and expired evidence.
- Confirm a successful check while Android Wi-Fi is unvalidated and both public exits are usable; stop/hold/migrate and confirm old success is cleared. In Global DNS mode test only the configured DNS exit, not both. This is additional evidence, not an OS Wi-Fi warning fix.
