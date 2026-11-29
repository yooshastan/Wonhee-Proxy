# Enhanced Wi-Fi validation — gated development
## Evidence and baseline
Pixel 0.33.4: physical Wi-Fi remained attached, network 136 lost Android VALIDATED, system default switched to LTE 137, Wonhee kept its Wi-Fi underlay and zero migrations, root-owned WLAN DNS drops in both families. One exact-owned shutdown succeeded. Samsung Standard unaffected. PR #102 audit comment 7264425794. This is a validation failure, not proof of Wi-Fi radio failure. Same-Pixel Standard comparison still outstanding.

## Architectural constraint
NetworkMonitor uses DNS and HTTP(S) on the physical network object. The existing fixed-host protected HTTPS diagnostic is not a response to that probe. The existing DNS-only bridge is incompatible with Strict IP and cannot by itself complete physical validation. See AOSP NetworkStack NetworkMonitor.java (https://android.googlesource.com/platform/packages/modules/NetworkStack/+/18ce8bc/src/com/android/server/connectivity/NetworkMonitor.java).
Never synthesize a 204 or mark Wi-Fi validated, disable checks, add broad root/NetworkStack direct egress, change the global captive portal URLs, or silently weaken Strict IP. Preserve user routing, AFWall+/YS and exact guard journal lifecycle.

## Offline stage: destination admission
ValidationProbeAdmission is compiled only by the standalone test, not the APK. It models short-lived destination leases from exact canonical authenticated Exit A A-record answers; public IPv4, exact host, original probe UID, destination/port, session generation and physical network identity. Deny on missing capture/strict proof, held/unready Exit A, stopping, expiry, malformed answer or changed session. DNS-only validation names do not grant web admission. No aliases/AAAA/additional records yet; those are explicit limitations. This is not a socket identity or authentication implementation, a kernel authorization, or proof that NetworkMonitor accepts redirected replies.

## Next transport gate
1. Confirm real on-device probe UID, original destination, HTTP paths/TLS hostnames, DNS answer shapes, network marks and loopback routing while preserving existing protection. Do not log user traffic, URLs outside probes, or credentials.
2. Design exact-owned local redirection with independently proven kernel origin, original destination and short-lived lease, no application-accessible generic proxy. DNS root owner does not grant web access. Bind admission to current verified Exit A generation; never bind upstream socket to physical network or call protect(). Use actual TLS from NetworkMonitor end-to-end, not interception certificates; if host or origin cannot be established, deny. HTTP must be restricted to exact validation request and actual upstream response, no synthetic success. Shared IPs cannot alone authorize traffic. Prove port lifecycle, bounds, replies, migration invalidation, ownership and teardown before integration.
3. Prove genuine Android validation through protected path, with cellular disabled as a controlled test, then normal migration, Exit A hold/failure, disconnect and reboot; independent packet evidence for zero unauthorized direct DNS/HTTP(S), preserved strict guard and both devices. IPv6 probe transport still needs an end-to-end design; do not grant an IPv6 exception.
4. Consider supported Android/ROM limitation if genuine physical validation cannot be preserved without weakening privacy; obtain explicit design approval for any different tradeoff.

No runtime change, no version bump, no diagnostic APK requested. Prior 0.33.4 CI green does not prove this gate or device acceptance.
