#!/usr/bin/env bash
# Host CI only: all netfilter and link changes are inside a fresh, isolated
# network namespace. No Android commands, Internet access or persistent rules.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" != "--inside-isolated-lab" ]]; then
    [[ $# == 0 ]] || exit 2
    exec sudo unshare --net -- bash "$0" --inside-isolated-lab
fi
# Refuse the host network namespace even if the internal argument was supplied.
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]] || {
    echo "REFUSED: not in an isolated network namespace" >&2
    exit 1
}
[[ "$(id -u)" == 0 ]]
[[ "$(ip -o link show | wc -l)" == 1 ]]
ip link show lo >/dev/null
ip link set lo up
ip link add wnvtest0 type veth peer name wnvtest1
ip address add 198.18.0.2/24 dev wnvtest0
ip link set wnvtest0 up
ip link set wnvtest1 up
# No default route or connection outside this namespace.
[[ -z "$(ip route show default)" ]]
python3 architecture/validation/kernel_origin_lab.py
