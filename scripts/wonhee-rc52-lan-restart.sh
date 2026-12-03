#!/usr/bin/env bash
# Read-only device evidence (except local log collection); no install, stop,
# settings changes, network changes or approval changes.
set -euo pipefail
umask 077
PKG=com.yooshastan.wonheeproxy
OUT="${1:-$HOME/Wonhee-Dev/rc52-restart-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT"
mapfile -t devices < <(adb devices | awk '$2=="device"{print $1}')
[[ ${#devices[@]} -gt 0 ]] || { echo "No authorized ADB devices"; exit 1; }
pids=()
cleanup(){ for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
for serial in "${devices[@]}"; do
    model=$(adb -s "$serial" shell getprop ro.product.model | tr -d '\r')
    case "$model" in "Pixel 8a"|"SM-A366U1") ;; *) echo "Unexpected model: $model"; exit 1;; esac
    name="${model// /_}"
    dir="$OUT/$name"
    mkdir -p "$dir"
    meta=$(adb -s "$serial" shell dumpsys package "$PKG" | tr -d '\r')
    grep -E 'versionName=|versionCode=' <<< "$meta" > "$dir/version.txt"
    grep -Eq 'versionCode=227([[:space:]]|$)' "$dir/version.txt" || { echo "$model: wrong build"; exit 1; }
    grep -Eq 'versionName=0\.36\.0-rc5\.2([[:space:]]|$)' "$dir/version.txt" || { echo "$model: wrong version"; exit 1; }
    printf 'host=%s\n' "$(date -Ins)" > "$dir/start.txt"
    adb -s "$serial" shell date '+device=%Y-%m-%dT%H:%M:%S%z' >> "$dir/start.txt"
    # Keep only relevant redacted lines, not general network logs.
    adb -s "$serial" logcat -v threadtime -T 1 -s WonheeAppRouting:I '*:S' |
        grep --line-buffered -E 'START SOURCE=|LAN START|LAN TRUST|Local LAN=|QUAL_LIFECYCLE' > "$dir/lan.txt" &
    pids+=("$!")
done
echo "Capture started. Both phones: stop Wonhee with lockdown off; keep Wi-Fi unchanged."
echo "Remove Wonhee from recents, reopen, Connect without approval, and try a known local numeric IPv4 address."
echo "Do not force-stop an active VPN or change Wi-Fi. Export health report if access fails."
read -r -p "Press Enter when both devices have completed the test: " _
for serial in "${devices[@]}"; do
    model=$(adb -s "$serial" shell getprop ro.product.model | tr -d '\r')
    name="${model// /_}"
    printf '\n===== %s =====\n' "$model"
    read -r -p "LAN result (PASS/FAIL/INCONCLUSIVE): " result
    case "$result" in PASS|FAIL|INCONCLUSIVE) ;; *) result=INCONCLUSIVE;; esac
    printf '%s\t%s\n' "$(date -Ins)" "$result" > "$OUT/$name/result.txt"
    tail -n 12 "$OUT/$name/lan.txt"
done
echo "Local evidence: $OUT"
