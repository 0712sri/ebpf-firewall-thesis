#!/usr/bin/env bash
# scripts/bitrate_check.sh - Dec 7, point 1: the rate per sampling interval with DPMI's own
# bitrate tool, to compare with stability_check.py (Table 3.7). Runs on the bastion, where the
# traces and the DPMI tools (capshow, bitrate) are.
#
# STEP 0 - once: run   bitrate --help   and check two things below (and send me the output if unsure):
#   INTERVAL_OPT : the option that sets the sampling interval or rate
#   FILTER       : the same filter options capshow accepts (we use them in trace_steady.py)
#
# Usage:  bash scripts/bitrate_check.sh 40914 40915 40916 40917
# The four delay runs at 2 000 pps, 1000 rules, worst position (A, B0, B1, B2).
# Trace path: the same one trace_delay.py uses, built from the experiment number (no listing).
set -euo pipefail
INTERVAL_OPT=${INTERVAL_OPT:-"--sample-rate"}   # <- CHECK with bitrate --help
FILTER="--ip.src 10.35.5.203 --ip.dst 10.35.4.4"
OUTDIR=${OUTDIR:-$HOME/srinika/results/bitrate_$(date +%Y%m%d_%H%M%S)}
mkdir -p "$OUTDIR"
for exp in "$@"; do
  trace=/mnt/LONTAS/traces/$exp/trace-$exp-1-grizzly.cap
  for iface in d01 d00; do                       # d01 = into the firewall, d00 = out of it
    for iv in 1000 100; do                       # samples per second: 1 ms and 10 ms intervals
      out=$OUTDIR/bitrate_${exp}_${iface}_${iv}.txt
      # if INTERVAL_OPT takes an interval in seconds instead of a rate, use 0.001 and 0.01 here
      bitrate $INTERVAL_OPT "$iv" --iface "$iface" $FILTER "$trace" > "$out"
      echo "$exp $iface 1/$iv s -> $(wc -l < "$out") lines"
    done
  done
done
echo "-> $OUTDIR   (copy the folder to the laptop and run scripts/bitrate_compare.py on it)"
