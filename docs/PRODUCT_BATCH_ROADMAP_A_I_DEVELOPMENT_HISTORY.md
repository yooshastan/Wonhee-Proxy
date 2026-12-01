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

## Home configuration interoperability correction (B/H/I)
Retain original sequence and existing regression gates. Home profile import accepts broad router AllowedIPs without equating them to effective Internet routes. Confirm bounded private networks in the shared interface; Java and native WireGuard scopes must independently enforce every selected range, with no direct/cross-exit fallback. Preserve encrypted canonical imported profiles. Stage 1: multiple IPv4 ranges and guided confirmation, no new DNS bypass. Stage 2: explicitly scoped Home DNS policy and full IPv6 forwarding/ULA and approved private-network support after dual-stack design; no IPv6 pass-through while unfinished. Device acceptance with unmodified router exports, persistence, A/B independence and physical leak evidence before customer beta. Free in both modes.

## Guided connection setup correction (H/I)
Separate profile import, explicit topology selection, Home confirmation and connection. One mutually exclusive topology selector with readiness checks and actionable refusal messages, including direct visibility of runtime failure reasons. Preserve legacy draft values and require explicit correction of incompatible combinations. No silent fallback, protection downgrade or auto-activation. Shared Standard/Enhanced UI; physical Samsung and Pixel acceptance required.

## Standard-first local network and consolidated polish (I)
See [consolidated 0.33.5 target](PRODUCT_BATCH_I_0335_CONSOLIDATED.md). Optional direct LAN is separate from remote Home; retain original security and product gates. Local display labels and admission groundwork are not evidence of completed LAN forwarding. No diagnostic-only APK.
