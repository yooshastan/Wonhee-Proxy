#!/usr/bin/env bash
# Download one successful, pinned RC packaging run and sign locally.
# No device modifications, GitHub secret uploads, or publication.
set -euo pipefail
umask 077
fail(){ echo "REFUSED: $*" >&2; exit 1; }
[[ $# == 2 ]] || fail "Usage: $0 RUN_ID EXACT_HEAD_SHA"
run="$1"
head="$2"
[[ "$run" =~ ^[0-9]+$ && "$head" =~ ^[0-9a-f]{40}$ ]] || fail "Invalid run ID or commit"
repo=yooshastan/Wonhee-Proxy
branch=feature/batch-m-production-cleanup
pkg=com.yooshastan.wonheeproxy
version=222
name=0.36.0-rc4.1
artifact=wonhee-0.36.0-rc4.1-unsigned-qualification
expected=db8a1ea62938be4fd37b10c3ea9ce1130f81603984cc775f753fd6f6fed07573
for bin in gh python3 sha256sum keytool; do command -v "$bin" >/dev/null || fail "Missing $bin"; done
actual_head="$(gh api "repos/$repo/git/ref/heads/$branch" --jq '.object.sha')"
[[ "$actual_head" == "$head" ]] || fail "Branch moved; requalify the new head."
gh api "repos/$repo/actions/runs/$run" | python3 -c '
import json, sys
r=json.load(sys.stdin)
if (r.get("head_sha"),r.get("head_branch"),r.get("status"),r.get("conclusion"),r.get("name")) != (sys.argv[1],sys.argv[2],"completed","success","Wonhee production-identity candidate qualification"):
    raise SystemExit("REFUSED: not the successful exact-head packaging run")
' "$head" "$branch"
gh api "repos/$repo/actions/runs?head_sha=$head&per_page=100" | python3 -c '
import json,sys
runs=json.load(sys.stdin)["workflow_runs"]
for name in ("Wonhee Native Dual-WireGuard Session Experiment","Wonhee Android CI · Debug Build and Guarded Release","December 2 evidence schema regression"):
    matches=[r for r in runs if r.get("name")==name and r.get("head_sha")==sys.argv[1]]
    if not matches or max(matches,key=lambda r:r["id"]).get("conclusion")!="success":
        raise SystemExit("REFUSED: missing successful current regression workflow: "+name)
' "$head"
store_root="${XDG_DATA_HOME:-$HOME/.local/share}/yooshastan/wonhee-signing"
store="$store_root/wonhee-release.p12"
alias=wonhee-release
[[ -f "$store" && ! -L "$store" ]] || fail "Original release keystore unavailable; never regenerate."
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
bt="$sdk/build-tools/35.0.0"
for bin in apksigner aapt zipalign; do [[ -x "$bt/$bin" ]] || fail "Missing pinned SDK tool $bt/$bin"; done
out="$(mktemp -d "$PWD/wonhee-rc4.1-XXXXXXXX")"
gh run download "$run" -R "$repo" -n "$artifact" -D "$out"
cd "$out"
apk=wonhee-0.36.0-rc4.1-UNSIGNED.apk
[[ -f "$apk" && -f SHA256SUMS && -f SOURCE_COMMIT ]] || fail "Incomplete artifact"
[[ "$(cat SOURCE_COMMIT)" == "$head" ]] || fail "Source commit mismatch"
[[ "$(sha256sum "$apk")" == "$(cat SHA256SUMS)" ]] || fail "Artifact checksum mismatch"
badging="$("$bt/aapt" dump badging "$apk")"
grep -Fq "package: name='$pkg' versionCode='$version' versionName='$name'" <<< "$badging" || fail "Wrong package/version"
grep -Fq "launchable-activity: name='com.yooshastan.wonheeproxy.NativeAppRoutingActivity'" <<< "$badging" || fail "Wrong launcher"
if grep -q '^application-debuggable' <<< "$badging"; then fail "Debuggable candidate"; fi
"$bt/zipalign" -c -P 16 4 "$apk"
if "$bt/apksigner" verify "$apk" >/dev/null 2>&1; then fail "Unexpected preexisting signature"; fi
echo "Enter original keystore password only at keytool/apksigner prompts."
cert="$(keytool -exportcert -keystore "$store" -storetype PKCS12 -alias "$alias" | sha256sum | cut -d' ' -f1)"
[[ "$cert" == "$expected" ]] || fail "Original release certificate mismatch"
signed=wonhee-0.36.0-rc4.1-SIGNED.apk
"$bt/apksigner" sign --ks "$store" --ks-key-alias "$alias" --v4-signing-enabled false --out "$signed" "$apk"
verify="$("$bt/apksigner" verify --verbose --print-certs "$signed")"
actual="$(sed -n 's/^Signer #1 certificate SHA-256 digest: //p' <<< "$verify")"
[[ "$actual" == "$expected" ]] || fail "Signed candidate certificate mismatch"
"$bt/zipalign" -c -P 16 4 "$signed"
sha256sum "$signed" > SIGNED-SHA256SUMS
printf 'source=%s\nrun=%s\nsigner_sha256=%s\n' "$head" "$run" "$actual" > SIGNING-RECEIPT.txt
echo "Local signed candidate: $PWD/$signed"
echo "Not installed or approved for publication."
