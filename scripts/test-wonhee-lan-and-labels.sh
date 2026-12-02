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
javac -d "$DIR" app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanProof.java core-tests/NativeLocalLanProofTest.java
java -cp "$DIR" com.yooshastan.wonheeproxy.NativeLocalLanProofTest

# RC3 local TCP refusal packet, tuple, sequence and checksum regression.
javac -cp "$DIR" -d "$DIR" app/src/debug/java/com/yooshastan/wonheeproxy/NativeLocalLanTcpReset.java core-tests/NativeLocalLanTcpResetTest.java
java -cp "$DIR" com.yooshastan.wonheeproxy.NativeLocalLanTcpResetTest
