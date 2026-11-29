#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/wonhee-stock-preflight.sh"
pkg=com.yooshastan.wonheeproxy.rootlab01562triple1native160
fresh=false; installed_uid=uid:10123
fail(){ echo "$*"; exit 1; }
inventory(){ echo "${MOCK_UID:-$installed_uid}"; }
shell(){
    case "$1" in
        'id -u') echo "${MOCK_SHELL:-2000}" ;;
        'am get-current-user') echo "${MOCK_USER:-0}" ;;
        'getprop ro.build.type') echo user ;;
        'getprop ro.debuggable') echo "${MOCK_DEBUG:-0}" ;;
        'getprop ro.boot.verifiedbootstate') echo "${MOCK_BOOT:-green}" ;;
        'getprop ro.boot.vbmeta.device_state') echo "${MOCK_LOCK-locked}" ;;
        'getprop ro.boot.flash.locked') echo "${MOCK_FLASH-1}" ;;
        'settings --user 0 get secure always_on_vpn_app') echo "${MOCK_OWNER:-null}" ;;
        'settings --user 0 get secure always_on_vpn_lockdown') echo "${MOCK_LOCKDOWN:-0}" ;;
        "dumpsys activity services $pkg") echo "${MOCK_SERVICE:-(nothing)}" ;;
        "run-as $pkg sh -c "*)
            [[ "${MOCK_JOURNAL:-absent}" != unreadable ]] || return 1
            echo "${MOCK_JOURNAL:-absent}" ;;
        'pm list packages -u --user 0') echo "${MOCK_PACKAGE:-}" ;;
        *) echo "Unexpected device command: $1" >&2; return 1 ;;
    esac
}
refused(){
    local expected="$1" report; shift
    if report=$( ( export "$@"; stock_audit ) 2>&1); then echo "UNSAFE: accepted $*"; exit 1; fi
    grep -Fq "$expected" <<< "$report" || { echo "$report"; exit 1; }
}
stock_audit
(MOCK_LOCK=; MOCK_FLASH=1; stock_audit)
(MOCK_LOCKDOWN=null; stock_audit)
refused 'Ordinary ADB' MOCK_SHELL=0
refused 'user 0' MOCK_USER=10
refused 'Production Android' MOCK_DEBUG=1
refused 'Stock locked' MOCK_BOOT=orange
refused 'Stock locked' MOCK_LOCK=unlocked
refused 'Stock locked' MOCK_FLASH=0
refused 'Stock locked' MOCK_LOCK= MOCK_FLASH=
refused 'Disable Android' MOCK_OWNER=other.vpn
refused 'Disable Android' MOCK_LOCKDOWN=1
refused 'not confirmed stopped' MOCK_SERVICE=running
refused 'Retained guard history' MOCK_JOURNAL=retained
refused 'Cannot inspect app-owned' MOCK_JOURNAL=unreadable
refused 'UID changed' MOCK_UID=uid:10456
fresh=true; installed_uid=
stock_audit
refused 'Retained package state' MOCK_PACKAGE="package:$pkg"
echo "Stock installer audit checks PASS (mock only)"
