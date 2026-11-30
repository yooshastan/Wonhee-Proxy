# YS Core integration — shared SDK boundary

Contract owner: [YS Core draft revision 3](https://github.com/yooshastan/YS-Core/blob/aa0d6efa8cc785f6e5f8f089d353895edcbc1373/api/integration-070-draft.md). Review only; not an approved production wire ABI.

Keep the existing six-slot IPv4/IPv6 fixture corpus as the Wonhee-specific capability-2 payload, not the universal envelope. Common authentication, negotiation, authorization, session/generation, expiry and error handling belong in the reusable SDK. Only Wonhee is enabled initially. Ultgram and Moka are future independent clients, never granted Wonhee tunnel internals. Cross-app correlation denied in 0.7.0. No packet-critical IPC, routing/DNS/policy changes, mandatory root or KPM dependency. Preserve existing dual-family bind invariant. No change to 0.35.0 customer-experience development; integration targets 0.35.1 after approval and exact-head validation. Existing shape fixtures unchanged. Evidence dimensions are independent; observation is not routing or egress proof.

References: https://github.com/yooshastan/YS-Core/issues/5 ; https://github.com/yooshastan/YS-Core/issues/6 ; https://github.com/yooshastan/yooshastan-ultmessenger/issues/73 ; https://github.com/yooshastan/MokaMusicPlayer/issues/28 .

YS Hardening is a future systemless consumer; companion APK and enrolled module profiles are review-only, disabled and unenrolled. Core observes without changing firewall ownership or granting root-based trust. No new 0.7.0 capability, test requirement or dependency; Wonhee adapter and vectors unchanged. See https://github.com/yooshastan/YS-Hardening/issues/5 .
