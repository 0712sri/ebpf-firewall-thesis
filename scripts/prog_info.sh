#!/usr/bin/env bash
# scripts/prog_info.sh — RQ2 drawbacks: how big B0/B1/B2 are and how long they take to load,
# at every rule-set size. Runs on casual-lamb.
#
# Usage: sudo bash scripts/prog_info.sh [reps] ["rule sizes"]      defaults: 5, "10 100 1000"
#
# For each config and size the object is loaded into the kernel with `bpftool prog loadall`
# (load + verify, NOT attached to any interface: no packet ever sees it, the network is not
# touched), <reps> times, and unloaded again. Per program it records:
#   insns          BPF instructions after loading (xlated bytes / 8)
#   jited_bytes    machine code the CPU runs (compare: L1 instruction cache = 32 KiB per core)
#   verified_insns instructions the verifier had to walk (empty if bpftool does not report it)
#   load_ms        wall time of the whole load of that object (all its programs), mean and sd
# B1 = three programs (one per chain); B2 = one program. A change to one rule means reloading
# the program that holds it: in B1 one chain, in B2 the whole program.
#
# Output: one line per program, also saved as prog_info_<date>.csv in ~/srinika/results/

set -euo pipefail
cd "$(dirname "$0")/.."
REPS=${1:-5}
SIZES=${2:-"10 100 1000"}; SIZES=${SIZES//,/ }
BPFTOOL=/usr/sbin/bpftool
PIN=/sys/fs/bpf/prog_info_tmp
HOME_DIR=$(getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6)     # the caller's home, not root's
OUT=$HOME_DIR/srinika/results/prog_info_$(date +%Y%m%d_%H%M%S).csv
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
cleanup() { rm -rf "$PIN"; }
trap cleanup EXIT

mkdir -p "$(dirname "$OUT")"
echo "config,rules,program,insns,xlated_bytes,jited_bytes,verified_insns,load_ms_mean,load_ms_sd,reps" | tee "$OUT"
for n in $SIZES; do
    for c in b0 b1 b2; do
        obj=obj/n$n/firewall_$c.bpf.o
        [ -f "$obj" ] || { echo "missing $obj (run make)"; exit 1; }
        times=()
        for _ in $(seq 1 "$REPS"); do
            rm -rf "$PIN"
            t0=$(date +%s%N)
            $BPFTOOL prog loadall "$obj" "$PIN"
            t1=$(date +%s%N)
            times+=( $(( (t1 - t0) / 1000 )) )                 # microseconds
        done
        read -r mean sd < <(printf '%s\n' "${times[@]}" | awk '{s+=$1; q+=$1*$1; n++}
            END{m=s/n; v=(n>1)?(q-n*m*m)/(n-1):0; if (v<0) v=0; printf "%.2f %.2f\n", m/1000, sqrt(v)/1000}')
        for p in "$PIN"/*; do
            $BPFTOOL -j prog show pinned "$p" | C=$c N=$n M=$mean S=$sd R=$REPS python3 -c '
import json, os, sys
p = json.load(sys.stdin)
x = p.get("bytes_xlated", 0)
print(",".join(str(v) for v in (os.environ["C"], os.environ["N"], p.get("name"), x // 8, x,
      p.get("bytes_jited", ""), p.get("verified_insns", ""), os.environ["M"], os.environ["S"], os.environ["R"])))'
        done | tee -a "$OUT"
        rm -rf "$PIN"
    done
done
[ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER": "$OUT"
echo "-> $OUT"
