# RC3 LAN reliability and security qualification — publication HOLD

Owner-provided December 1 diagnostic evidence: 84,648 packets in approximately six minutes; 1,057 VPN-side TCP flows to router 8443; 47 physical connect refusals to 443; some client retries ~64 s without a failure response; 602 physical-side resets on 8443 mostly after both FINs; 74 cumulative LAN connect failures; 14,611 link proofs, ~78 s measured aggregate elapsed time; 474,420 batch polls, 26,825 received LAN packets, six native queue drops; QUIC DNS contention; reported external IPv6 and conventional DNS associated with Android Cell Broadcast Service. Both internet exits remained operational. These are owner-supplied findings, not independently reprocessed captures.

## Implementation scope

- Frozen RC2 production package and signer; RC3 candidate 0.36.0-rc3 build 219 (proposed next monotonically increasing version). No public UI change, root/Core/KPM addition, telemetry or policy expansion.
- RC2 source removed a failed physical connection without replying to captured SYN. RC3 stages an exact reversed IPv4 TCP RST+ACK (including checksums and sequence length) only for admitted initial SYN failures before virtual activation. Existing pump and current LAN proof/policy checks gate delivery. Pending admission expires after six seconds including worker queue; bounded executor; client reset cancels pending flow. Protected/bind failures do not grant a route or trigger fallback. Queue pressure may still drop packets, including a reply when TUN write returns EAGAIN; do not claim guaranteed delivery.
- Empty polls back off up to 32 ms instead of 8 ms; inbound client traffic resets the delay. Periodic identity verification interval 40 ms instead of 30 ms; unchanged 100 ms maximum proof age, full independent socket opening verification, callbacks and fail-closed invalidation. Measure impact rather than assume speedup. No durable trust expansion.
- Explicitly classify half-close errors; test real TCP half-close with response after client FIN. Post-FIN RST cause is not established. Retain native reclaim grace and queue bounds.
- QUIC cold-start gate remains single-flight; interruptible waiting on teardown and aggregate contention metrics. No new provider, resolver, direct fallback or relaxed certificate validation. This is instrumentation and cancellation improvement, not proof that all contention is eliminated.
- Local acceptance JSON reports only numeric counters and statuses. No addresses, domain names, keys, raw packets, or remote collection.
- Existing capture setup installs both IPv4/IPv6 defaults; captured IPv6 is dropped, not tunnelled; captured conventional DNS restricted to encrypted relay path or specifically approved Home DNS. Selected-app mode is not all-app mode. Android OS exceptions or traffic outside the VPN capture cannot be classified from app counters alone. Do not infer exemption from package label.

## One targeted device session per phone (Samsung A36 + Pixel 8a)

Use the exact locally signed build 219 only after exact-head native, Android and production packaging CI succeed. Preserve RC2 config with normal in-place update. Record a session ID/time, mode, approvals and workload; do not share raw secrets. Use an independent physical underlay capture (e.g. controlled access point/router capture) plus controlled destination receipts; PCAPdroid VPN-only capture is not independent physical evidence and may conflict with VpnService.

| Gate | Required evidence |
| --- | --- |
| RC2 functionality | Both exits and Home simultaneously; Moka/Navidrome and Ultgram/browser use; preserved config, UI, save/revoke/reconnect LAN and changed network reapproval; persistent protection separately with LAN disabled as required |
| LAN refused | Deliberate closed private TCP port, 20 trials; each client receives terminal failure promptly, target <= 1 s after confirmed physical refusal; no 64 s SYN retry tail, correlate exact tuples |
| LAN timeout | Deliberate dropped SYN on own controlled LAN, no reply until bounded timeout; client terminal failure target <= 7 s from first admitted SYN including queue; no late socket activation |
| TCP shutdown | Compare same workload against RC2; client/server initiated FIN, both directions data, response after half-close, no truncation; classify late RST by sequence/ACK and endpoint; no unexpected resets before FIN or live-flow failure |
| LAN efficiency | Comparable workload and duration, report empty/total polls per packet, proof checks/sec and measured time, throughput/latency, CPU/PSS and queue drops; provisional goal >=30% fewer polls/packet, >=15% fewer proof checks/sec; no material throughput or latency regression and zero queue drops in normal workload |
| QUIC DNS | Cold and warm concurrent queries, DoQ/DoH3 where supported; measure waits, latency, retry, overflow; no deadlock, unbounded shutdown or plaintext fallback; distinguish startup serialization from repeated contention |
| IPv4 isolation | Independently identify Exit A/B destination receipts; failure injection of each exit; no direct/cross-exit fallback; Home bounded |
| IPv6 isolation | Captured test-app IPv6 blocked, not forwarded; verify independently on physical capture with IPv6 enabled; distinguish WireGuard outer transport and actual application payload |
| DNS isolation | Known test app sends UDP/TCP 53 and configured encrypted resolver queries; observe authorized resolver/Home exceptions and failure behavior; no protected-app direct DNS. Application-owned encrypted DNS not universally intercepted; report accurately |
| System traffic | Correlate attributed UID/package, selected vs all-app mode, VPN capture scope, underlying network, destination and timestamps with independent capture. Reproduce Cell Broadcast Service observation; classify as verified OS exception only with evidence, otherwise unresolved blocker. Never disable emergency alerts or add blanket bypass |
| Cleanup | Normal disconnect, reconnect, network changes, recovery, Android lockdown and teardown; no stale protection or unexpected physical traffic |

Record PASS/FAIL/NOT VERIFIED with observed numbers. Any unexplained protected-app egress, failed terminal response, or material regression blocks publication. The efficiency targets are proposed measurable goals, not measured RC3 results.

## Packaging and release gates

- Exact-head PR Android/native CI and dedicated production-identity unsigned qualification workflow.
- Local signer continuity and non-debuggable production APK identity via scripts/wonhee-sign-rc3-local.sh. No signed release artifact from legacy assembleRelease; never upload unsigned build.
- Actual device and independent capture acceptance, permission/privacy/licensing review and owner release approval. No merge for publication or Uptodown submission until these pass.

## RC3.1 corrective qualification (build 220)

Build 219 failed owner LAN acceptance: 0/0 forwarded packets, 20 proof-held denials, one physical connect failure and one queued reset; LAN suspended. The actual suspension reason was not recorded. A source-level defect is that a proof scheduling miss permanently closes the relay. Restore the 30 ms verifier schedule and preserve the 100 ms maximum proof age. On expiry retire every socket and invalidate its generation, hold traffic, and allow only a later full verification of the same continuously approved link to admit new connections. Actual link/capability loss or protection failure still permanently revokes the session. Report reason and expiry counters locally. Correct visible version using installed package metadata. No changes to routes, approval persistence or root dependencies. This is a corrective hypothesis, not proof of the device's actual failure cause. Repeat targeted LAN and security acceptance before publication.
