#!/usr/bin/env bash
# scripts/fwexp.sh — ONE experiment run. Runs on apt-kitten (NTAS command).
#
# Usage: bash fwexp.sh <a|b0|b1|b2> <best|middle|worst|miss> [pps] [count] [pkt_size] [rules]
#   e.g. bash fwexp.sh b2 best 30000 300000
#
#   1. sets up the config on casual-lamb       (fw_setup.sh)
#   2. reads the counters                      (fw_stats.sh read)
#   3. sends the traffic from here             (pktgen_sender.sh)
#   4. reads the counters again, prints ONE CSV line (also appended to results)
#   5. always cleans up: config off — even on error / Ctrl+C
#
# NTAS: select streams 010000010201 + 010000010202 to also get the MP captures.

set -euo pipefail
export HOME=${HOME:-/home/ubuntu}          # NTAS may start us without HOME
cd "$(dirname "$0")/.."                     # run from the repo root, wherever we are started from

CFG=${1:?config: a|b0|b1|b2}
POS=${2:?position: best|middle|worst|miss}
PPS=${3:-30000}
COUNT=${4:-300000}
PKT_SIZE=${5:-64}
RULES=${6:-10}                               # rule set size: 10, 100, 1000
TRACE=$([ "${TRACE_NFT:-0}" = 1 ] && echo trace || true)   # TRACE_NFT=1: also time netfilter

LAMB=ubuntu@casual-lamb.maasint.cl.bth.se
REPO=srinika/ebpf-firewall-thesis            # relative to ~ on casual-lamb
RESULTS=${RESULTS:-$HOME/srinika/results/fwexp.csv}   # sweep.sh sets its own file
REP=${REP:-0}                                # set by sweep.sh

case "$POS" in
    best) PORT=80 ;; middle) PORT=5500 ;; worst) PORT=9900 ;; miss) PORT=9999 ;;
    *) echo "position must be best|middle|worst|miss"; exit 1 ;;
esac
case "$CFG" in a|b0|b1|b2) ;; *) echo "config must be a|b0|b1|b2"; exit 1 ;; esac

lamb() { ssh -n -o BatchMode=yes "$LAMB" "cd $REPO && $*"; }   # -n: never read our stdin

FQ=$(mktemp); FQ_PID=
cleanup() { rc=$?; [ -n "$FQ_PID" ] && kill "$FQ_PID" 2>/dev/null; rm -f "$FQ"
            lamb "sudo bash scripts/fw_setup.sh off" >/dev/null 2>&1 || true; [ $rc -eq 0 ] || echo FAILURE; }
trap cleanup EXIT

# 1. config
lamb "sudo bash scripts/fw_setup.sh $CFG $RULES $TRACE"
lamb "sudo bash scripts/fw_stats.sh prep $PORT"

# 2.-4. before / traffic / after
before=$(lamb "sudo bash scripts/fw_stats.sh read")
SECS=$(( (COUNT + PPS - 1) / PPS ))          # traffic duration; clock is sampled during it, on CPU 0
                                             # (packets are processed on CPU 3, see the cpus column)
lamb "sudo taskset -c 0 bash scripts/fw_stats.sh freq $SECS" > "$FQ" 2>/dev/null & FQ_PID=$!
pg=$(sudo bash scripts/pktgen_sender.sh "$PPS" "$PKT_SIZE" "$COUNT" "$PORT")
wait "$FQ_PID" || true; FQ_PID=
fq=$(cat "$FQ")
sleep 1                                      # let in-flight packets drain
after=$(lamb "sudo bash scripts/fw_stats.sh read")
echo "$pg"
echo "$fq"

get()  { grep -oP "(^| )$1=\K\S+" <<<"$2" || echo 0; }
delta() { echo $(( $(get "$1" "$after") - $(get "$1" "$before") )); }

sent=$(grep -oP 'pkts-sofar: \K[0-9]+' <<<"$pg" || echo 0)
errs=$(grep -oP 'errors: \K[0-9]+' <<<"$pg" | tail -1 || echo 0)
usec=$(grep -oP 'Result: OK: \K[0-9]+' <<<"$pg" || echo 0)
run_cnt=$(delta run_cnt); run_ns=$(delta run_ns)
ns_pkt=$(awk -v n="$run_ns" -v c="$run_cnt" 'BEGIN{ if (c>0) printf "%.2f", n/c; else print "" }')
nft_ns=$(delta nft_ns); nft_calls=$(delta nft_calls)
# netfilter time per call of nft_do_chain at FORWARD (one call per packet). For A this is the
# counterpart of B's ns_per_pkt; for B it is the netfilter work every packet still passes (Docker).
nft_ns_call=$(awk -v n="$nft_ns" -v c="$nft_calls" 'BEGIN{ if (c>0) printf "%.2f", n/c; else print "" }')
pct() { awk -v a="$1" -v b="$2" 'BEGIN{ if (b>0) printf "%.2f", 100*a/b; else print "" }'; }
cpu_total=$(delta cpu_total)
cpu_busy_pct=$(pct "$(delta cpu_busy)" "$cpu_total")      # all CPUs of casual-lamb
cpu_sirq_pct=$(pct "$(delta cpu_sirq)" "$cpu_total")
expected=$([ "$POS" = miss ] && [ "$CFG" != b0 ] && echo drop || echo accept)

header="timestamp,rep,config,rules,position,dst_port,expected,pps,pkt_size,sent,pktgen_errors,pktgen_usec,fwd,accept,drop,tcfail,a_accept,a_drop,run_cnt,run_ns,ns_per_pkt,cpu_busy_pct,cpu_softirq_pct,cpus,pkt_cpu,pkt_cpu_mhz,deep_idle_pct,mhz_all,nft_ns,nft_calls,nft_ns_per_call"
line="$(date +%Y%m%d_%H%M%S),$REP,$CFG,$RULES,$POS,$PORT,$expected,$PPS,$PKT_SIZE,$sent,$errs,$usec,$(delta fwd),$(delta accept),$(delta drop),$(delta tcfail),$(delta a_accept),$(delta a_drop),$run_cnt,$run_ns,$ns_pkt,$cpu_busy_pct,$cpu_sirq_pct,$(get cpus "$after"),$(get pkt_cpu "$fq"),$(get pkt_cpu_mhz "$fq"),$(get deep_idle_pct "$fq"),$(get mhz_all "$fq"),$nft_ns,$nft_calls,$nft_ns_call"

mkdir -p "$(dirname "$RESULTS")"
[ -f "$RESULTS" ] || echo "$header" > "$RESULTS"
echo "$line" >> "$RESULTS"
echo "$header"
echo "$line"
echo "RESULT=OK"
echo "SUCCESS"

