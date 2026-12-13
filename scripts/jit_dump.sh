#!/usr/bin/env bash
# scripts/jit_dump.sh - Group C: the machine code the CPU runs for B1 and B2.
# Runs on casual-lamb, from the repo root:   sudo bash scripts/jit_dump.sh ["sizes"]   default "100 1000"
#
# Like prog_info.sh, each object is only LOADED (bpftool prog loadall: load + verify + JIT),
# NOT attached to any interface: no packet ever sees it, the network is not touched.
# For every program it saves the JIT output (x86 instructions) and counts:
#   jited_bytes, x86 instructions, conditional jumps (one per rule check), calls,
#   and loads/stores through the stack or the skb control block (the B1 hand-over).
# Output: ~/srinika/results/jit_<date>/  (one .txt per program + summary.csv)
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
echo "config,rules,program,jited_bytes,x86_insns,cond_jumps,calls,cb_or_stack_accesses" | tee "$OUT/summary.csv"
for n in $SIZES; do
  for c in b1 b2; do
    obj=obj/n$n/firewall_$c.bpf.o
    [ -f "$obj" ] || { echo "missing $obj (run make)"; exit 1; }
    rm -rf "$PIN"; $BPFTOOL prog loadall "$obj" "$PIN"
    for p in "$PIN"/*; do
      name=$(basename "$p")
      f="$OUT/${c}_n${n}_${name}.txt"
      $BPFTOOL prog dump jited pinned "$p" > "$f"
      bytes=$($BPFTOOL -j prog show pinned "$p" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("bytes_jited",""))')
      insns=$(grep -cE '^\s*[0-9a-f]+:' "$f" || true)
      jcc=$(grep -cE '\sj(e|ne|a|ae|b|be|g|ge|l|le|z|nz)\s' "$f" || true)
      calls=$(grep -cE '\scall\s' "$f" || true)
      mem=$(grep -cE '0x[0-9a-f]+\(%rbp\)|0x[0-9a-f]+\(%rdi\)' "$f" || true)
      echo "$c,$n,$name,$bytes,$insns,$jcc,$calls,$mem" | tee -a "$OUT/summary.csv"
    done
    rm -rf "$PIN"
  done
done
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$OUT"
echo "-> $OUT   (send me summary.csv; the .txt files only if I ask)"
