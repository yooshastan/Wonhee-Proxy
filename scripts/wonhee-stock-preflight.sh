#!/usr/bin/env bash
# Sourced by the pinned development installer. No root calls or device mutation.
stock_audit(){
    local boot lock flash owner lockdown services packages journal
    [[ "$(shell 'id -u')" == 2000 ]] || fail "Ordinary ADB shell required."
    [[ "$(shell 'am get-current-user')" == 0 ]] || fail "Stock installer requires Android user 0."
    [[ "$(shell 'getprop ro.build.type')" == user && "$(shell 'getprop ro.debuggable')" == 0 ]] || fail "Production Android build required."
    boot="$(shell 'getprop ro.boot.verifiedbootstate')" || fail "Verified boot indicator unavailable."
    lock="$(shell 'getprop ro.boot.vbmeta.device_state')" || fail "Bootloader indicator unavailable."
    flash="$(shell 'getprop ro.boot.flash.locked')" || fail "Flash lock indicator unavailable."
    [[ "$boot" == green && ( "$lock" == locked || -z "$lock" ) && ( "$flash" == 1 || -z "$flash" ) && ( "$lock" == locked || "$flash" == 1 ) ]] || fail "Stock locked verified boot not indicated."
    owner="$(shell 'settings --user 0 get secure always_on_vpn_app')" || fail "Cannot read Always-on."
    lockdown="$(shell 'settings --user 0 get secure always_on_vpn_lockdown')" || fail "Cannot read lockdown."
    [[ "$owner" == null && ( "$lockdown" == null || "$lockdown" == 0 ) ]] || fail "Disable Android lockdown and Always-on, then stop VPN."
    services="$(shell "dumpsys activity services $pkg")" || fail "Cannot inspect services."
    grep -Fq '(nothing)' <<< "$services" || fail "Lab service not confirmed stopped."
    if $fresh; then
        packages="$(shell 'pm list packages -u --user 0')" || fail "Cannot inspect retained package state."
        if grep -Fxq "package:$pkg" <<< "$packages"; then fail "Retained package state; fresh install refused."; fi
    else
        # A debug package can inspect its own private directory without root.
        # Refuse even a clean guard receipt: stock is only for never-rooted devices.
        journal="$(shell "run-as $pkg sh -c 'if [ -e shared_prefs/native_egress_guard_v1.xml ] || [ -e shared_prefs/native_egress_guard_v1.xml.bak ]; then echo retained; else echo absent; fi'")" || fail "Cannot inspect app-owned guard journal."
        [[ "$journal" == absent ]] || fail "Retained guard history or unreadable journal; use rooted audit."
    fi
    [[ "$(inventory)" == "$installed_uid" ]] || fail "Installed UID changed during preflight."
}
