#!/usr/bin/env bash
# scripts/demo.sh — a 2-minute live demo of every experiment, for meetings. Runs on apt-kitten.
#
# Usage: bash scripts/demo.sh
#
# The same scripts as the real measurements, shortened (5 s of traffic per run, 1 run each):
#   RQ3  translate the 10-rule iptables file into eBPF C and show three rules side by side
#   RQ1  per-packet time of A, B0, B1, B2 at the last of 1000 rules (A timed by the netfilter timer)
#   RQ1  throughput: A vs B2 at 120 000 packets/s, 1000 rules, last rule (A loses half, B2 none)
#   real sizes: B2 with IMIX packets (64/594/1518 B mixed)
# then prints one small table. Raw lines: ~/srinika/results/demo_<date>.csv (same columns as results.csv).
# Ask Jenny first: it uses the testbed for about 2 minutes. Everything is switched off at the end.

set -euo pipefail
export HOME=${HOME:-/home/ubuntu}
cd "$(dirname "$0")/.."
CSV=$HOME/srinika/results/demo_$(date +%Y%m%d_%H%M%S).csv
mkdir -p "$(dirname "$CSV")"
step() { echo; echo "=== $* ==="; }
run()  { RESULTS=$CSV bash scripts/fwexp.sh "$@" < /dev/null | { grep -E '^\[pktgen\]|RESULT=' || true; } | sed 's/^/    /'; }

step "RQ3: translate rules/config_a_10.rules (iptables) into eBPF C"
python3 scripts/rule_compiler.py rules/config_a_10.rules /tmp/demo_rules_10.h
for n in 1 3 6; do
    echo "  iptables: $(grep '^-A' rules/config_a_10.rules | grep -v -- '-j FILTER_DROP\|-j ALLOW$\|-A FW_FORWARD -j DROP' | sed -n "${n}p")"
    echo "  eBPF C  : $(grep -o "/\* $n \*/.*" /tmp/demo_rules_10.h | sed 's/ \\$//')"
done

step "RQ1 + RQ2: time per packet, 1000 rules, last rule (port 9900), 30 000 pps, 5 s each"
for c in a b0 b1 b2; do echo "  $c"; TRACE_NFT=1 run "$c" worst 30000 150000 64 1000; done

step "RQ1: throughput at 120 000 pps, 1000 rules, last rule"
for c in a b2; do echo "  $c"; run "$c" worst 120000 600000 64 1000; done

step "Realistic sizes: B2 with IMIX (64/594/1518 B), 20 000 pps, 1000 rules, last rule"
run b2 worst 20000 100000 imix 1000

step "Result"
python3 - "$CSV" <<'EOF'
import csv, sys
name = {"a": "A iptables", "b0": "B0 empty", "b1": "B1 tail calls", "b2": "B2 compressed"}
print(f"  {'config':<14} {'pps':>7} {'size':>5} {'sent':>7} {'forwarded':>9} {'fwd %':>6} {'ns/packet':>9} {'MHz':>5} {'cycles':>7}  timed by")
for r in csv.DictReader(open(sys.argv[1])):
    sent, fwd = int(r["sent"]), int(r["fwd"])
    if r["config"] == "a":
        ns = int(r.get("nft_ns") or 0) / sent if r.get("nft_ns") not in (None, "", "0") else None
        how = "netfilter timer" if ns else "-"
    else:
        ns = float(r["ns_per_pkt"]) if r["ns_per_pkt"] else None
        how = "bpf_stats"
    mhz = int(r["pkt_cpu_mhz"]) if r.get("pkt_cpu_mhz") not in (None, "", "0") else None
    cyc = f"{ns * mhz / 1000:,.0f}" if ns and mhz else "-"
    print(f"  {name[r['config']]:<14} {int(r['pps']):>7,} {r['pkt_size']:>5} {sent:>7,} {fwd:>9,} {100*fwd/sent:>6.1f} "
          f"{(f'{ns:,.0f}' if ns else '-'):>9} {(mhz or '-'):>5} {cyc:>7}  {how}")
EOF
echo
echo "  raw lines: $CSV"
lamb_off=$(ssh -n -o BatchMode=yes ubuntu@casual-lamb.maasint.cl.bth.se "cd ~/srinika/ebpf-firewall-thesis && sudo bash scripts/fw_setup.sh off >/dev/null && echo off" || true)
echo "  casual-lamb: ${lamb_off:-check with fw_setup.sh status}"
echo SUCCESS
