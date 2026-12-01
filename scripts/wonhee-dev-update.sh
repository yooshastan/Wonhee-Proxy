#!/usr/bin/env bash
# Local development APK identity. No production key, secrets upload, uninstall or data clearing.
set -euo pipefail
umask 077
export LC_ALL=C
fail(){ echo "REFUSED: $*" >&2; exit 1; }
pkg=com.yooshastan.wonheeproxy.rootlab01562triple1native160
dir="${XDG_DATA_HOME:-$HOME/.local/share}/yooshastan/wonhee-dev-signing"
store="$dir/wonhee-dev.p12"
pin="$dir/certificate.sha256"
alias=wonhee-dev
mode="${1:-}"
[[ "$mode" =~ ^(init|sign|check|install|install-new|check-standard|install-standard|install-new-standard)$ ]] || fail "Usage: $0 init | sign CANDIDATE OUT | check SIGNED | install SIGNED | install-new SIGNED | check-standard SIGNED | install-standard SIGNED | install-new-standard SIGNED"
standard=false; fresh=false; check_only=false
case "$mode" in
    check-standard) standard=true; check_only=true ;;
    install-standard) standard=true ;;
    install-new-standard) standard=true; fresh=true ;;
    check) check_only=true ;;
    install-new) fresh=true ;;
esac
command -v keytool >/dev/null || fail "Java keytool unavailable."
[[ ! -L "$dir" && ! -L "$store" && ! -L "$pin" ]] || fail "Signing paths must not be symlinks."
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
if [[ "$mode" == init ]]; then
    mkdir -p -m 700 "$dir"
    chmod 700 "$dir"
    if [[ -f "$store" && -f "$pin" ]]; then
        echo "Existing development identity; no replacement. Public pin:"
        cat "$pin"
        exit 0
    fi
    [[ ! -e "$store" && ! -e "$pin" ]] || fail "Incomplete key/pin pair. Recover original backup; do not regenerate."
    [[ -t 0 ]] || fail "Run key creation interactively on a trusted workstation."
    echo "Create separate permanent development key. Enter password only at keytool prompts."
    keytool -genkeypair -storetype PKCS12 -keystore "$store" -alias "$alias" -keyalg RSA -keysize 4096 -validity 10000 -dname "CN=Yooshastan Wonhee Development"
    keytool -exportcert -storetype PKCS12 -keystore "$store" -alias "$alias" -file "$tmp/cert.der"
    sha256sum "$tmp/cert.der" | awk '{print $1}' > "$pin"
    chmod 600 "$store" "$pin"
    echo "Back up the key, public pin and password securely. Public certificate:"
    cat "$pin"
    exit 0
fi
[[ -f "$store" && -f "$pin" ]] || fail "Run init once or recover the original development identity."
expected="$(cat "$pin")"
[[ "$expected" =~ ^[a-f0-9]{64}$ ]] || fail "Invalid public certificate pin."
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
bt=""
while IFS= read -r d; do
    if [[ -x "$d/apksigner" && -x "$d/aapt" ]]; then bt="$d"; break; fi
done < <(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -Vr)
[[ -n "$bt" ]] || fail "Android SDK build-tools with apksigner/aapt required."
fingerprint(){
    local out
    out="$("$bt/apksigner" verify --verbose --print-certs "$1")" || return 1
    [[ "$(grep -cE '^Signer #[0-9]+ certificate SHA-256 digest:' <<< "$out")" == 1 ]] || return 1
    sed -n 's/^Signer #1 certificate SHA-256 digest: //p' <<< "$out" | tr -d ':[:space:]' | tr '[:upper:]' '[:lower:]'
}
meta(){ "$bt/aapt" dump badging "$1" | sed -n '1p'; }
vcode(){ sed -n "s/.*versionCode='\\([0-9][0-9]*\\)'.*/\\1/p" <<< "$1"; }
require_pkg(){ [[ "$1" == "package: name='$pkg' "* ]] || fail "Not the development package: $1"; }
apk="${2:-}"
[[ -s "$apk" ]] || fail "APK missing: $apk"
candidate_meta="$(meta "$apk")" || fail "Unreadable candidate metadata."
require_pkg "$candidate_meta"
new_v="$(vcode "$candidate_meta")"
[[ "$new_v" =~ ^[0-9]+$ ]] || fail "Invalid versionCode."
if [[ "$mode" == sign ]]; then
    out="${3:-}"
    [[ -n "$out" && ! -e "$out" && ! -L "$out" ]] || fail "Choose a new output filename; no overwrite."
    "$bt/apksigner" verify "$apk" || fail "CI candidate signature invalid."
    "$bt/apksigner" sign --ks "$store" --ks-key-alias "$alias" --out "$tmp/signed.apk" "$apk"
    [[ "$(fingerprint "$tmp/signed.apk")" == "$expected" ]] || fail "Development signer differs from original pin."
    [[ "$(meta "$tmp/signed.apk")" == "$candidate_meta" ]] || fail "Package/version changed while signing."
    (set -o noclobber; cat "$tmp/signed.apk" > "$out")
    echo "Signed candidate: $out"; sha256sum "$out"
    exit 0
fi
[[ "$(fingerprint "$apk")" == "$expected" ]] || fail "Candidate not signed by pinned development key. Use sign first."
command -v adb >/dev/null || fail "adb unavailable."
adb_cmd=(adb)
if $standard && [[ -z "${ANDROID_SERIAL:-}" ]]; then fail "Explicit ANDROID_SERIAL required for stock device."; fi
if [[ -n "${ANDROID_SERIAL:-}" ]]; then adb_cmd+=(-s "$ANDROID_SERIAL"); else
    mapfile -t devices < <(adb devices | awk 'NR>1 && $2=="device" {print $1}')
    [[ "${#devices[@]}" == 1 ]] || fail "Require one authorized device or ANDROID_SERIAL."
    adb_cmd+=(-s "${devices[0]}")
fi
[[ "$("${adb_cmd[@]}" get-state)" == device ]] || fail "ADB device unavailable."
shell(){ "${adb_cmd[@]}" shell "$1" | tr -d '\r'; }
root(){ shell "su -c '$1'"; }
inventory(){ shell "pm list packages -U" | awk -v p="package:$pkg" '$1==p {print $2}'; }
installed_uid="$(inventory)" || fail "Package inventory unavailable."
old_v=""
if $fresh; then
    [[ -z "$installed_uid" ]] || fail "Package already installed. No migration/uninstall performed."
else
    [[ "$installed_uid" =~ ^uid:[0-9]+$ ]] || fail "Development package not installed; explicit install-new is required."
    path="$(shell "pm path $pkg" | sed -n 's/^package://p' | grep '/base.apk$' | head -n 1)" || fail "Installed APK unavailable."
    "${adb_cmd[@]}" pull "$path" "$tmp/current.apk" >/dev/null || fail "Cannot inspect installed APK."
    old_cert="$(fingerprint "$tmp/current.apk")" || fail "Cannot verify installed certificate."
    if [[ "$old_cert" != "$expected" ]]; then
        echo "Installed certificate: $old_cert"; echo "Development certificate: $expected"
        fail "Signer mismatch. Recover original key or explicitly plan one-time migration. Never uninstall to bypass."
    fi
    old_meta="$(meta "$tmp/current.apk")"; require_pkg "$old_meta"
    old_v="$(vcode "$old_meta")"
    [[ "$old_v" =~ ^[0-9]+$ ]] && (( 10#$new_v > 10#$old_v )) || fail "Strictly increasing versionCode required."
fi
audit(){
    if $standard; then
        source "$(dirname "$0")/wonhee-stock-preflight.sh"
        stock_audit
        return
    fi
    local a b s fw4 fw6
    [[ "$(root 'id -u')" == 0 ]] || fail "Root inventory unavailable."
    a="$(shell 'settings --user 0 get secure always_on_vpn_app')" || fail "Cannot read Always-on."
    b="$(shell 'settings --user 0 get secure always_on_vpn_lockdown')" || fail "Cannot read lockdown."
    [[ "$a" == null && "$b" == 0 ]] || fail "Disable Android lockdown and Always-on, then stop VPN before update."
    s="$(shell "dumpsys activity services $pkg")" || fail "Cannot inspect services."
    grep -Fq '(nothing)' <<< "$s" || fail "Lab service not confirmed stopped."
    fw4="$(root 'iptables-save')" || fail "IPv4 firewall audit unavailable."
    fw6="$(root 'ip6tables-save')" || fail "IPv6 firewall audit unavailable."
    grep -Fq '*filter' <<< "$fw4" && grep -Fq '*filter' <<< "$fw6" || fail "Incomplete firewall audit."
    if grep -Eq 'WNE[46]_|WNE_|WNV[46]_|WNV_|WN_|WN-MULTI' <<< "$fw4"$'\n'"$fw6"; then fail "Retained Wonhee firewall objects. Inspect/recover before update."; fi
    local journal
    journal="$(root "p=/data/user/0/$pkg/shared_prefs/native_egress_guard_v1.xml; if [ -e \"\$p.bak\" ]; then echo pending; elif [ -f \"\$p\" ]; then grep -q owned_plan \"\$p\"; r=\$?; case \$r in 0) echo pending;; 1) echo clear;; *) echo unreadable;; esac; elif [ -e \"\$p\" ]; then echo unreadable; else echo absent; fi")" || fail "Cannot check guard journal."
    [[ "$journal" == clear || "$journal" == absent ]] || fail "Guard journal pending or unavailable."
    [[ "$(inventory)" == "$installed_uid" ]] || fail "Installed UID changed during preflight."
}
audit
if $standard; then
    echo "PASS: pinned signer, stock boot indicators, stopped app, no known guard journal. Kernel firewall NOT audited."
else
    echo "PASS: pinned signer, candidate version $new_v, installed version ${old_v:-none}, UID ${installed_uid:-none}, stopped and firewall clean."
fi
$check_only && exit 0
[[ -t 0 ]] || fail "Interactive confirmation required."
if $standard; then
    read -r -p 'Confirm device is stock, never rooted and never used Wonhee root protection: type STOCK-INSTALL: ' confirm
    [[ "$confirm" == STOCK-INSTALL ]] || fail "Cancelled."
else
    read -r -p 'Type INSTALL to proceed (no uninstall/data clearing): ' confirm
    [[ "$confirm" == INSTALL ]] || fail "Cancelled."
fi
audit
if $fresh; then "${adb_cmd[@]}" install "$apk" || fail "Install failed; no fallback."
else "${adb_cmd[@]}" install -r "$apk" || fail "In-place update refused; no uninstall attempted."; fi
after="$(inventory)" || fail "Cannot verify post-install UID."
[[ "$after" =~ ^uid:[0-9]+$ ]] || fail "Post-install package UID unavailable."
[[ "$fresh" == true || "$after" == "$installed_uid" ]] || fail "Unexpected UID change; do not start VPN."
path="$(shell "pm path $pkg" | sed -n 's/^package://p' | grep '/base.apk$' | head -n 1)"
"${adb_cmd[@]}" pull "$path" "$tmp/after.apk" >/dev/null || fail "Cannot verify installed output."
[[ "$(fingerprint "$tmp/after.apk")" == "$expected" && "$(vcode "$(meta "$tmp/after.apk")")" == "$new_v" ]] || fail "Post-install identity mismatch."
echo "PASS: installed versionCode $new_v, $after; pinned certificate verified. Review saved configuration before connecting."
if ! $standard; then echo "Recheck AFWall and firewall state before connecting."; fi
