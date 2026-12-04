#!/usr/bin/env bash
# scripts/config_check.sh — do the rules work in every config, and does each config count only in its
# own firewall? Runs on apt-kitten: 4 configs x 4 positions, a short run each (fwexp.sh, all checks on),
# then one table of the counters. About 4 minutes. Ask Jenny first.
#
# Usage: bash scripts/config_check.sh [rules] [packets] [pps]      defaults: 10 20000 10000
#
# Correct result (accept = best/middle/worst, B0 accepts everything):
#   A   accept: fwd = sent, iptables acc = sent, eBPF 0,         FORWARD ~ sent
#   A   miss  : fwd = 0,    iptables drop = sent, eBPF 0,        FORWARD ~ sent (A drops inside FORWARD)
#   B*  accept: fwd = sent, eBPF acc = sent,      iptables 0,    FORWARD ~ sent (passes, no rule of ours)
#   B1/B2 miss: fwd = 0,    eBPF drop = sent,     iptables 0,    FORWARD = 0 (dropped at TC, never in netfilter)
# FORWARD can be a few packets higher than sent: background traffic of other hosts.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
RULES=${1:-10}; COUNT=${2:-20000}; PPS=${3:-10000}
export RESULTS=$HOME/srinika/results/config_check_$(date +%Y%m%d_%H%M%S).csv
export ALLOW_FOREIGN=${ALLOW_FOREIGN:-1}      # the two counting-only rules in FORWARD (Patrik's)

fails=0
for c in a b0 b1 b2; do for p in best middle worst miss; do
    out=$(bash scripts/fwexp.sh "$c" "$p" "$PPS" "$COUNT" 64 "$RULES" 2>&1)
    status=$(grep -E "^(SUCCESS|FAILURE)$" <<<"$out" | tail -1)
    [ "$status" = SUCCESS ] || fails=$((fails + 1))
    printf '%-3s %-6s %-8s %s\n' "$c" "$p" "${status:-?}" "$(grep '^ERROR' <<<"$out" | tr '\n' ' ')"
done; done

echo
python3 - "$RESULTS" <<'PY'
import csv, sys
print(f"{'cfg':3} {'pos':6} {'expect':6} {'sent':>6} {'fwd':>6} | {'eBPF acc':>8} {'drop':>6} | {'iptables acc':>12} {'drop':>6} | {'FORWARD':>7} | check")
for r in csv.DictReader(open(sys.argv[1])):
    print(f"{r['config']:3} {r['position']:6} {r['expected']:6} {r['sent']:>6} {r['fwd']:>6} | {r['accept']:>8} {r['drop']:>6} | "
          f"{r['a_accept']:>12} {r['a_drop']:>6} | {r['nf_fwd']:>7} | {r['check']}")
PY
echo; echo "-> $RESULTS"
if [ "$fails" = 0 ]; then echo SUCCESS; else echo "$fails of 16 runs failed"; echo FAILURE; exit 1; fi
