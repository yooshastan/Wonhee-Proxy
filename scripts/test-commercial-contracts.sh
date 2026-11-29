#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# No commercial dependency in Android or native source/build/manifest.
if grep -R -nE 'studio\.yooshastan\.wonhee\.commercial|CommercialContracts' app native roothelper; then
  echo "Commercial boundary violation" >&2; exit 1
fi
javac -d "$tmp" architecture/commercial/*.java
java -cp "$tmp" studio.yooshastan.wonhee.commercial.CommercialContractsTest
