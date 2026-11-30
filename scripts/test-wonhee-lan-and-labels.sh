#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
javac -d "$DIR" \
  app/src/main/java/com/yooshastan/wonheeproxy/AppUseCategories.java \
  app/src/main/java/com/yooshastan/wonheeproxy/MultiTunnelIpv4Rewriter.java \
  app/src/debug/java/com/yooshastan/wonheeproxy/NativeAppRoutingPolicy.java \
  app/src/debug/java/com/yooshastan/wonheeproxy/NativeTunnelLabels.java \
  app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanPolicy.java \
  core-tests/NativeTunnelLabelsTest.java \
  core-tests/NativeLocalLanPolicyTest.java
java -cp "$DIR" com.yooshastan.wonheeproxy.NativeTunnelLabelsTest
java -cp "$DIR" com.yooshastan.wonheeproxy.NativeLocalLanPolicyTest

# Monotonic proof epoch and expiry regression (pure JVM).
PROOF_OUT=$(mktemp -d)
trap 'rm -rf "$PROOF_OUT"' EXIT
javac -d "$PROOF_OUT" app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanProof.java core-tests/NativeLocalLanProofTest.java
java -cp "$PROOF_OUT" com.yooshastan.wonheeproxy.NativeLocalLanProofTest
