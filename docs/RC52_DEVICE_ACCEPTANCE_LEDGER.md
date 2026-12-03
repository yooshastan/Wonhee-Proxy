# RC5.2 build 227 — physical acceptance ledger (2026-12-03)

Frozen candidate: 4f56b4d49ba231dd230ce07917925b6bb08ba9b7; package com.yooshastan.wonheeproxy, version 0.36.0-rc5.2 / 227. Packaging run 47045199673, Android 47045215601, native 47045215528, evidence 47045215560 all reported success. This evidence-only branch must not replace the candidate signing head or trigger a new APK requirement.

## Owner-reported results

| Check | Pixel 8a | Samsung A36 |
|---|---|---|
| LAN immediately after Connect | PASS | PASS |
| Disconnect/reconnect without approval | PASS | PASS |
| Close/reopen application | FAIL | FAIL |
| Unrecognized Wi-Fi does not inherit approval | PASS | PASS |
| Triple tunnel | PASS | PASS |
| Moka/Navidrome | PASS | PASS |
| Android lockdown prevents direct LAN | PASS | PASS |

12/14 reported; app restart remains open. Subsequent logs show bidirectional LAN packets on both phones, zero reported bind/protect/connect/timeout/native/feed failures. Pixel 6361/7242, suspended "approved Wi-Fi lost"; Samsung 2889/2890 active, latest manual start and relay creation at 23:56:10–12. Pixel start receipt absent in provided excerpt. No proof Samsung latest connection followed Activity destruction; do not override reported failure. Wi-Fi loss callback intentionally retires LAN; no automatic restoration on migration. Exact reason Android reported loss not established. Samsung eight native queue drops and 92/96 peak flow count; Pixel 61/96. Empty poll ratios 47222/51832 and 9596/10419; not matched measurements or evidence of CPU/energy regression.

## Next targeted evidence

Use scripts/wonhee-rc52-lan-restart.sh on both connected phones. Disconnect with both Android VPN switches off, verify a stable secured Wi-Fi, remove the Activity from recents while stopped, reopen, explicitly Connect without reapproval. No force-stop while active, no permission changes, no switching networks. Attempt a known direct numeric LAN address previously verified reachable with VPN off, not a Home-tunnel address. Capture fresh start and LAN receipts after the attempt; record actual user-observed result separately. If Wi-Fi changes/loss occurs, classify that trial as inconclusive for restart persistence; retry only that trial. If saved approval cannot be restored, collect the fresh local health report. Do not change relay security or build another APK without a reproducible defect.

## Publication decision

Not yet approved. Preserve the exact signed APK. Remaining gates from docs/DEC02_PACKET_QUALIFICATION.md: independently attributed protected egress, lifecycle/capture loss, DNS bootstrap and failure boundaries, peer isolation, carrier attribution, matched performance/resource comparison or reviewed rationale for measurement limitations, and remaining affected behavior/appearance checks. Prior owner-reported functional passes should not be repeated without a specific gap. The restart helper records local evidence only; it does not prove egress or substitute for the full qualification matrix. No telemetry, root requirements, publication or new runtime changes.
