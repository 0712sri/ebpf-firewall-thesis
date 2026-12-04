#!/usr/bin/env bash
# scripts/lamb_inspect.sh — answers to Patrik's "what is on the box" questions, from casual-lamb itself.
# Runs on casual-lamb (sudo). Loads A and then B2 for a moment (no traffic), shows what is active in
# each, then turns everything off again. Ask Jenny first.
#
# Usage: sudo bash scripts/lamb_inspect.sh [rules]        default 10
#
#   1. Which iptables is it?   iptables --version: "(nf_tables)" = iptables rules run on nftables
#                              (checked 4 Dec: iptables v1.8.11 (nf_tables))
#   2. NIC and driver          ethtool -i / -c: driver (e1000e?) and its interrupt setting
#   3. Per config: every netfilter table and chain with its hook (the chains a packet can pass),
#      the TC programs on the test VLAN, and our verify
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
N=${1:-10}

echo "== 1. iptables"
iptables --version
echo
echo "== 2. NIC enp0s25"
ethtool -i enp0s25 | grep -E "^(driver|version|firmware-version|bus-info)"
ethtool -c enp0s25 2>/dev/null | grep -E "^rx-usecs:"
echo
echo "== neighbours the firewall knows (MAC of kitten and gecko on the test VLANs)"
ip neigh show dev enp0s25.3155; ip neigh show dev enp0s25.3154
echo "   (e1000e: rx-usecs 0-4 is a mode, 3 = dynamic conservative interrupt throttling)"

show() {
    echo "-- netfilter: tables, and chains with their hook (base chains are where packets enter)"
    nft list ruleset 2>/dev/null | awk '
        /^table/ {t = $2 " " $3}
        /^[ \t]+chain / {c = $2}
        / hook / {sub(/^[ \t]+/, ""); print "   " t ", chain " c ": " $0}'
    echo "   (chains without a hook are only reached by a jump from a chain above)"
    echo "-- chains of ours: $(iptables -S 2>/dev/null | grep -cE '^-A (FW_FORWARD|FILTER_DROP|ALLOW) ') rules in FW_FORWARD/FILTER_DROP/ALLOW"
    echo "-- TC on enp0s25.3155 ingress: $(tc filter show dev enp0s25.3155 ingress 2>/dev/null | grep -oP 'name \K\S+' | paste -sd, - || true)"
    echo "-- TC on enp0s25.3154 egress : $(tc filter show dev enp0s25.3154 egress 2>/dev/null | grep -oP 'name \K\S+' | paste -sd, - || true)"
}

for cfg in a b2; do
    echo
    echo "== 3. config $cfg, $N rules"
    bash scripts/fw_setup.sh "$cfg" "$N" >/dev/null
    show
    env ALLOW_FOREIGN=1 bash scripts/lamb_env.sh verify "$cfg" | tail -1
done
bash scripts/fw_setup.sh off >/dev/null
echo
env ALLOW_FOREIGN=1 bash scripts/lamb_env.sh verify off | tail -1
