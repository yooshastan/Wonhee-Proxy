# YS Core integration — shared SDK boundary

Contract owner: [YS Core draft revision 2](https://github.com/yooshastan/YS-Core/blob/3944cf0aa0eb808939fd675af927b47eb84ae6e6/api/integration-070-draft.md). Review only; not an approved production wire ABI.

Keep the existing six-slot IPv4/IPv6 fixture corpus as the Wonhee-specific capability-2 payload, not the universal envelope. Common authentication, negotiation, authorization, session/generation, expiry and error handling belong in the reusable SDK. Only Wonhee is enabled initially. Ultgram and Moka are future independent clients, never granted Wonhee tunnel internals. Cross-app correlation denied in 0.7.0. No packet-critical IPC, routing/DNS/policy changes, mandatory root or KPM dependency. Preserve existing dual-family bind invariant. No change to 0.35.0 customer-experience development; integration targets 0.35.1 after approval and exact-head validation. Existing shape fixtures unchanged. Evidence dimensions are independent; observation is not routing or egress proof.

References: https://github.com/yooshastan/YS-Core/issues/5 ; https://github.com/yooshastan/YS-Core/issues/6 ; https://github.com/yooshastan/yooshastan-ultmessenger/issues/73 ; https://github.com/yooshastan/MokaMusicPlayer/issues/28 .
