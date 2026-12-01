# 0.33.0 rootless preview — device acceptance
One development APK, versionCode 197. Not a signed official/public beta. Use the same permanent development signer. Verify CI for this exact commit before download. Never uninstall, downgrade, clear data, skip safety gates or use a new signing key.

## Preparation
- Samsung A36: genuinely stock, never rooted; explicit serial; ordinary Android user 0. No Shizuku. Use stock installer. On fresh install import Exit A; optional B/Home later. Disable competing VPN and Android Private DNS for this preview; record prior settings and restore after test.
- Pixel 8a: existing dev identity. Use prior installed version's Prepare for update; disable Android lockdown and Always-on, stop and verify both firewall families. Use rooted installer even for Standard. If blocked, capture complete REFUSED message; do not bypass.
- Test with separate WireGuard client identities or alternate devices sequentially. Same client key simultaneously on different devices can cause WireGuard roaming and misleading results. Do not share private keys in diagnostics.

## Acceptance sequence
1. Samsung first installation, consent, Standard / single Exit A; Home off, default and global DNS Exit A, all-app capture. Verify browsing and encrypted DNS. Check public IP, DNS, IPv6 (must be blocked), nonselected/unknown traffic; stop and confirm normal network.
2. Standard dual with distinct A/B profiles; assign browsers to each, confirm distinct expected exit identities, protocol override wins and explicit block wins. Failed B must not use A. Home optional, authorized private subnet only. Verify application traffic and DNS under each policy. Test HOSTS, DNS transports DoH/DoT/DoQ separately.
3. Samsung Android lockdown: save persistent configuration, use Android VPN settings to enable Always-on and Block connections without VPN. Verify normal reachability, then stop/retry, peer failure, Wi-Fi to cellular and back, reboot and overnight recovery. Record blocked interval and leaks independently. Ordinary VPN without OS lockdown cannot guarantee no traffic after service exit.
4. Pixel Standard without root grant, then Enhanced dual/triple with existing exact root audit. Verify AFWall+ and YS Hardening coexistence, guard proof, stop/recovery, independent routing, RCS/Wi-Fi calling as appropriate. Strict physical validation issue remains open.
5. Export local health report and redacted service logs, record device/model, mode, tunnel count, DNS, expected and observed exits. No keys, credentials or raw traffic.
6. Restore original settings only after safe stop; never turn off lockdown during a leak test. Test stock update receipt on a subsequent version, not reinstall/downgrade.

## Known limitations
IPv6 captured and dropped, native engine debug arm64/API 29+, selected-app scope not system-wide, optional root modes experimental, stock properties not hardware attestation, no production migration, device results pending. No release claim from CI alone.
