# Wonhee immutable Product Batch A–I roadmap

This is the **product delivery sequence**. Older developer diagnostics
that happened to be labeled "Batch C", "Batch D" or "Batch E" are evidence
tools, not replacements for the corresponding product features.

| Product batch | Scope | Current position |
| --- | --- | --- |
| A | Root kernel WireGuard multi-tunnel session | Implemented; ongoing device regression |
| B | Home split routes + independent Internet tunnel selection | Implemented; rollback ownership verified |
| C | Identity-verified reconnect and user-controlled recovery | Opt-in implementation; separate background safeguards |
| D | Root-bound DoH/DoQ/DoH3 and explicit system DNS-port interception | 0.15.4 alpha; Android interception and rollback observed; broader leak/reboot tests remain |
| E | Optional local DNS tracker blocklist and allowlist | 0.15.5 alpha; device tests pending |
| F | Fail-closed **all-traffic** kill-switch prototype | Not implemented |
| G | Background policy monitoring/recovery automation | Not implemented |
| H | Integrated privacy/control UI and simplified guided prompts | Not implemented (existing guided UI is incremental groundwork) |
| I | Beta stabilization, compatibility, packaging and security validation | Not implemented |

**Post-I backlog:** Moka's simultaneous-root-tunnel/Navidrome compatibility
regression, unless the user explicitly changes this ordering.

All product batches are gated by safe, device-verified behavior; CI-only
compilation does not establish network security or leak freedom. Components
remain opt-in until protection, rollback and compatibility are demonstrated.

## 2027 commercial architecture overlay (non-disruptive)
Original A–I sequence and acceptance gates above are retained. The historical position column is a baseline, not a claim of current completion. See [rootless foundation](ROOTLESS_STANDARD_ENHANCED_FOUNDATION.md), [0.33.0 device acceptance](PRODUCT_BATCH_I_0330_DEVICE_ACCEPTANCE.md), and [commercial architecture](COMMERCIAL_ARCHITECTURE_2027.md).

| Batch | Architectural addition, not a new delivery gate for earlier batches |
| --- | --- |
| A–B | Native and root capabilities independent of licensing; user-supplied profiles, multi-exit and routing remain local and free. No commercial code dependency. |
| C | Baseline recovery stays free. Define a future optional scheduler/automation port that cannot mutate safety rules or override fail-closed behavior. |
| D–E | Encrypted DNS and baseline filtering remain free. Synthetic fixtures and controlled benchmark methodology only; no DNS, traffic or ad-behavior export. |
| F | Security invariants: no entitlement/consent checks in protection, packet, routing, DNS, egress or recovery decisions; no commercial failure may relax policy. |
| G | Preserve recovery monitor independently. Optional jobs must have bounded resource budgets, cancellation, no protected socket authority, no new startup work. |
| H | Document independent settings for operating mode, software plan, local benchmarks, optional future research; do not show misleading inactive toggles or upsell security. |
| I | Preserve existing rootless/Enhanced regression gates and public beta preparation; parallel standalone contract checks, license and permission review. No new production dependencies, telemetry, licensing calls, accounts or provisioning. |

Post-I commercial phases, after baseline release readiness (retain existing Moka backlog priority): C1 local synthetic benchmarks; C2 optional Pro software entitlements; C3 independently approved privacy-preserving research/YS Intelligence; C4 optional managed Connect; C5 Studio Pass. C1–C5 are commercial phase labels, not replacements for Product Batch C. No fixed launch dates or payment pricing until validated. Research and Connect each require independent approval and formal legal/store review; no commercial activation via a remote switch in this phase.
