#!/usr/bin/env bash
# scripts/jit_dump.sh - Group C: the machine code the CPU runs for B1 and B2.
# Runs on casual-lamb, from the repo root:   sudo bash scripts/jit_dump.sh ["sizes"]   default "100 1000"
#
# Each object is only LOADED (bpftool prog loadall: load + verify + JIT), NOT attached to any
# interface: no packet ever sees it, the network is not touched.
# This bpftool has no disassembler, so for every program it saves
#   <name>.bin     the raw x86 machine code (disassembled later on the laptop: jit_analyze.py)
#   <name>.xlated  the BPF instructions after the verifier (text)
# and writes summary.csv with the sizes. Output: ~/srinika/results/jit_<date>/
set -euo pipefail
cd "$(dirname "$0")/.."
SIZES=${1:-"100 1000"}
BPFTOOL=/usr/sbin/bpftool
PIN=/sys/fs/bpf/jit_dump_tmp
HOME_DIR=$(getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6)
OUT=$HOME_DIR/srinika/results/jit_$(date +%Y%m%d_%H%M%S)
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
trap 'rm -rf "$PIN"' EXIT
mkdir -p "$OUT"
echo "config,rules,program,jited_bytes,xlated_insns" | tee "$OUT/summary.csv"
for n in $SIZES; do
  for c in b1 b2; do
    obj=obj/n$n/firewall_$c.bpf.o
    [ -f "$obj" ] || { echo "missing $obj (run make)"; exit 1; }
    rm -rf "$PIN"; $BPFTOOL prog loadall "$obj" "$PIN"
    for p in "$PIN"/*; do
      name=$(basename "$p")
      base="$OUT/${c}_n${n}_${name}"
      $BPFTOOL prog dump jited pinned "$p" file "$base.bin"
      $BPFTOOL prog dump xlated pinned "$p" > "$base.xlated"
      read -r bytes xl < <($BPFTOOL -j prog show pinned "$p" | python3 -c \
        'import json,sys; p=json.load(sys.stdin); print(p.get("bytes_jited",""), p.get("bytes_xlated",0)//8)')
      echo "$c,$n,$name,$bytes,$xl" | tee -a "$OUT/summary.csv"
    done
    rm -rf "$PIN"
  done
done
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$OUT"
echo "-> $OUT"
echo "   copy the whole folder to the laptop and run:  python3 scripts/jit_analyze.py <folder>"
