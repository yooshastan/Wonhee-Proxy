# RC5.5 startup race investigation — not a release candidate

Baseline: RC5.5/230, c8323cf1e390d6f4e525adb2f2204d834c3c8d86. Frozen production branch remains unchanged.

On both tested Android devices, the OS initiated Always-on service startup before lockdown was enabled. It replaced the VPN network agent during the initial held-capture phase. Pixel then failed protected bootstrap; Samsung timed out verifying lockdown. The existing service can pin the first agent through captureIntact() before both flags settle. The observed ordering is consistent with a startup race, not proof of the sole cause of either failure.

Experimental change: retain full held capture, discard packets, withhold bootstrap and forwarding while observing a unique eligible VPN network and both flags for 2 seconds. Any absent agent, changed handle, denied authorization or observation gap resets initial settling. Only the startup worker pins; diagnostic reads cannot pin early. Recheck the candidate and authorization before pinning. No replacement of a pinned handle, relaxed ownership, socket protection bypass or claim of continuous capture. The 2-second settling interval is a proposed bounded engineering guard, not a guarantee of Android behavior. After pinning retain existing fail-closed behavior.

JVM fixtures replay relative event order for both devices and cover permission loss, missing/replaced agent, timing gaps and clock regression. These are model tests, not device or packet verification. No APK should be distributed from this branch.

Outstanding: Pixel LAN failure during mixed hotspot/home test (same-home restored relay had no demonstrated data transfer), Samsung underlay retry exhaustion, independent traffic attribution, permission-denial and lockdown testing, resource measurements. Separate home LAN from controlled hotspot runs. No raw user logs, identifiers, or packet captures in repository.
