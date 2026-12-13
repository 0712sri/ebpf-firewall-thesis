#!/usr/bin/env bash
# scripts/perf_icache.sh - Group C: count instruction-cache misses on the packet core
# while a normal processing-time run is going on. Runs on casual-lamb.
#
#   sudo bash scripts/perf_icache.sh <label> [seconds] [cpu]      defaults: 10 s, cpu 3
#
# How to use (only when nobody else is using the testbed):
#   1. start your usual 30 000 pps run for ONE case (e.g. B1, 1000 rules, worst) the normal way;
#   2. once traffic is flowing, run this script on casual-lamb with a label, e.g. b1_1000_worst;
#   3. repeat for B2 (and, if time allows, 100 rules).
# It only READS hardware counters on the packet core; it changes nothing on the host or network.
# perf comes with linux-tools-$(uname -r). Events the CPU does not have show as <not supported>.
set -euo pipefail
LABEL=${1:?label, e.g. b1_1000_worst}
SECS=${2:-10}
CPU=${3:-3}
HOME_DIR=$(getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6)
OUT=$HOME_DIR/srinika/results/perf_${LABEL}_$(date +%Y%m%d_%H%M%S).csv
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
command -v perf >/dev/null || { echo "perf not installed: apt install linux-tools-$(uname -r)"; exit 1; }
mkdir -p "$(dirname "$OUT")"
perf stat -C "$CPU" -x, -o "$OUT" \
  -e cycles,instructions,L1-icache-load-misses,iTLB-load-misses,branch-misses \
  -- sleep "$SECS"
[ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER": "$OUT"
cat "$OUT"; echo "-> $OUT   (send me this file together with the packet count of the run)"
