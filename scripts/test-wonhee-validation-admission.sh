#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
javac -d "$DIR" \
  app/src/debug/java/com/yooshastan/wonheeproxy/NativeProtectedDnsMessage.java \
  app/src/debug/java/com/yooshastan/wonheeproxy/NativeValidationDnsPolicy.java \
  app/src/debug/java/com/yooshastan/wonheeproxy/NativeProtectedWebProbe.java \
  architecture/validation/ValidationProbeAdmission.java \
  architecture/validation/ValidationProbeAdmissionTest.java \
  architecture/validation/ValidationProbePrefix.java \
  architecture/validation/ValidationProbePrefixTest.java
java -cp "$DIR" com.yooshastan.wonheeproxy.ValidationProbeAdmissionTest
java -cp "$DIR" com.yooshastan.wonheeproxy.ValidationProbePrefixTest
