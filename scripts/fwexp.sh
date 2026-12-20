#!/usr/bin/env bash
# scripts/fwexp.sh — ONE experiment run. Runs on apt-kitten (NTAS command).
#
# Usage: bash fwexp.sh <none|a|b0|b1|b2> <best|middle|worst|miss|mix> [pps] [count] [pkt_size] [rules]
#   none: baseline, casual-lamb only forwards: nothing of ours is attached (no program, no egress
#         counter, no timer); the packets out are counted by the interface (out_pkts) and by NTAS
#   e.g. bash fwexp.sh b2 best 30000 300000
#   mix: several streams at once (pktgen_mix.sh), shares from MIX=position:percent,...
#        default MIX=best:25,middle:25,worst:25,miss:25; pps and count are the totals
#
#   1. checks that casual-lamb and smooth-gecko are reachable          (else ERROR)
#   2. cleans casual-lamb: Docker stopped + disabled, its rules removed (lamb_env.sh clean)
#   3. sets up the config on casual-lamb                                (fw_setup.sh)
#   4. verifies that only this config is loaded, nothing else           (lamb_env.sh verify)
#   5. zeroes the counters, reads them                                  (lamb_env.sh zero, fw_stats.sh read)
#   6. sends the traffic from here                                      (pktgen_sender.sh)
#   7. reads the counters again and checks that they add up             (sent = arrived = forwarded/dropped)
#   8. prints ONE CSV line (also appended to results), with the steady state of the per-packet
#      CPU time (sampled once per second during the run; the samples go to <results>_series/)
#   9. always cleans up: config off, then verifies nothing of ours is left — even on error / Ctrl+C
#   SUCCESS only if every step and check passed; otherwise ERROR lines and FAILURE (exit 1).
#
# Switches (environment): STRICT=0  count checks only warn (overload runs, where loss is the result)
#                         TOL_PCT=1 tolerance of the count checks, % of the packets sent
#                         ALLOW_FOREIGN=1  rules that are not ours only warn
#                         GECKO_CHECK=0    skip the smooth-gecko reachability check
#                         NO_STATS=1       bpf_stats stay off (no processing time for B; cost of the measurement)
#                         NO_SAMPLER=1     no clock sampling or per-second reading on casual-lamb during the traffic
#                         NO_COUNTER=1     no egress counter (the check uses the interface count out_pkts)
#                         CLOCK_KHZ=2000000  fixed CPU clock on casual-lamb for this run (fw_clock.sh), always
#                                          reset when the run ends; unset = the clock follows the load as usual
#
# NTAS: select streams 010000010201 + 010000010202 to also get the MP captures.

set -euo pipefail
export HOME=${HOME:-/home/ubuntu}          # NTAS may start us without HOME
cd "$(dirname "$0")/.."                     # run from the repo root, wherever we are started from

CFG=${1:?config: none|a|b0|b1|b2}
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
    mix) PORT=9900; MIX=${MIX:-best:25,middle:25,worst:25,miss:25} ;;   # the forwarded-packet counter follows the worst stream
    *) echo "position must be best|middle|worst|miss|mix"; exit 1 ;;
esac
case "$CFG" in none|a|b0|b1|b2) ;; *) echo "config must be none|a|b0|b1|b2"; exit 1 ;; esac
# no egress counter for config none, or with NO_COUNTER=1
NOCTR=$({ [ "$CFG" = none ] || [ "${NO_COUNTER:-0}" = 1 ]; } && echo 1 || echo 0)

lamb() { ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$LAMB" "cd $REPO && $*"; }   # -n: never read our stdin
err()  { echo "ERROR: $*"; exit 1; }
GECKO_IP=10.35.4.4                           # smooth-gecko on the outgoing VLAN

FQ=$(mktemp); FQ_PID=; FS=$(mktemp); FS_PID=; DONE=0; CHECK=ok
cleanup() {
    rc=$?; [ -n "$FQ_PID" ] && kill "$FQ_PID" 2>/dev/null; [ -n "$FS_PID" ] && kill "$FS_PID" 2>/dev/null; rm -f "$FQ" "$FS"
    lamb "sudo bash scripts/fw_setup.sh off" >/dev/null 2>&1 || true
    [ -n "${CLOCK_KHZ:-}" ] && { lamb "sudo bash scripts/fw_clock.sh reset" || { echo "ERROR: CPU clock not reset"; rc=1; }; }
    # 9. nothing of ours may be left on casual-lamb
    if ! lamb "sudo env ALLOW_FOREIGN=${ALLOW_FOREIGN:-0} bash scripts/lamb_env.sh verify off"; then
        echo "ERROR: casual-lamb is not clean after the run"; rc=1
    fi
    if [ $rc -eq 0 ] && [ $DONE = 1 ]; then echo SUCCESS; else echo FAILURE; rc=1; fi
    exit $rc
}
trap cleanup EXIT

# 1. reachability: casual-lamb over the control network, smooth-gecko from casual-lamb
lamb true >/dev/null 2>&1 || err "casual-lamb is not reachable over ssh ($LAMB)"
if [ "${GECKO_CHECK:-1}" = 1 ]; then
    lamb "ping -c 2 -W 2 $GECKO_IP >/dev/null" || err "smooth-gecko ($GECKO_IP) does not answer from casual-lamb"
fi

# 2. clean the environment (Docker off and its rules removed; agreed with Patrik)
lamb "sudo bash scripts/lamb_env.sh clean"

# 3. config (and, only with CLOCK_KHZ, a fixed CPU clock; reset in cleanup)
[ -n "${CLOCK_KHZ:-}" ] && lamb "sudo bash scripts/fw_clock.sh fix $CLOCK_KHZ"
lamb "sudo env NO_STATS=${NO_STATS:-0} NO_COUNTER=$NOCTR bash scripts/fw_setup.sh $CFG $RULES $TRACE"
[ "$NOCTR" = 1 ] || lamb "sudo bash scripts/fw_stats.sh prep $PORT"

# 4. only this config is loaded, nothing else
lamb "sudo env ALLOW_FOREIGN=${ALLOW_FOREIGN:-0} NO_COUNTER=$NOCTR bash scripts/lamb_env.sh verify $CFG" || err "casual-lamb is not in the expected state"

# 5. zero the counters (bpf_stats cannot be zeroed: every counter is also read before and after)
lamb "sudo bash scripts/lamb_env.sh zero"

# 2.-4. before / traffic / after
before=$(lamb "sudo bash scripts/fw_stats.sh read")
SECS=$(( (COUNT + PPS - 1) / PPS ))          # traffic duration; clock is sampled during it, on CPU 0
                                             # (packets are processed on CPU 3, see the cpus column)
# NO_SAMPLER=1: nothing runs on casual-lamb during the traffic (no clock sampling, no per-second
# counter reading, no ssh output), to measure the bare setup; the clock and per-second columns stay empty
if [ "${NO_SAMPLER:-0}" != 1 ]; then
lamb "sudo taskset -c 0 bash scripts/fw_stats.sh freq $SECS" > "$FQ" 2>/dev/null & FQ_PID=$!
# the per-packet time once per second, to check that it is steady during the run (also on CPU 0)
lamb "sudo taskset -c 0 bash scripts/fw_stats.sh series $SECS" > "$FS" 2>/dev/null & FS_PID=$!
fi
if [ "$POS" = mix ]; then
    pg=$(sudo bash scripts/pktgen_mix.sh "$PPS" "$PKT_SIZE" "$COUNT" "$MIX")
else
    pg=$(sudo bash scripts/pktgen_sender.sh "$PPS" "$PKT_SIZE" "$COUNT" "$PORT")
fi
[ -n "$FQ_PID" ] && { wait "$FQ_PID" || true; }; FQ_PID=
[ -n "$FS_PID" ] && { wait "$FS_PID" || true; }; FS_PID=
fq=$(cat "$FQ")
# steady state of the per-packet CPU time: ns/packet per second (bpf_stats for B, netfilter timer
# for A), leaving out partial seconds and the first full second (start-up). cpu_drift_pct = second
# half against first half; steady = |drift| <= 5 % with at least 3 seconds; n/a for shorter runs
cpu=$(python3 - "$FS" "$CFG" <<'PY'
import re, statistics as st, sys
rows = []
for line in open(sys.argv[1]):
    d = dict(re.findall(r"(\w+)=(\d+)", line))
    if "run_ns" in d: rows.append({k: int(v) for k, v in d.items()})
src = ("nft_ns", "nft_calls") if sys.argv[2] == "a" else ("run_ns", "run_cnt")
iv = [(b[src[0]] - a[src[0]], b[src[1]] - a[src[1]]) for a, b in zip(rows, rows[1:])]
full = [x for x in iv if x[1] > 0]
med = st.median([c for _, c in full]) if full else 0
v = [ns / c for ns, c in full if c >= 0.5 * med][1:]          # whole seconds, first one left out
if len(v) < 3:
    print(f"{len(v)},,,n/a"); sys.exit()
h = len(v) // 2; m = st.mean(v)
drift = (st.mean(v[h:]) - st.mean(v[:h])) / m * 100
cv = st.stdev(v) / m * 100
print(f"{len(v)},{cv:.1f},{drift:.1f},{'yes' if abs(drift) <= 5 else 'no'}")
PY
)
echo "cpu per packet, per second: $(cut -d, -f1 <<<"$cpu") s, cv $(cut -d, -f2 <<<"$cpu") %, drift $(cut -d, -f3 <<<"$cpu") %, steady $(cut -d, -f4 <<<"$cpu")"
mkdir -p "${RESULTS%.csv}_series"
cp "$FS" "${RESULTS%.csv}_series/$(date +%Y%m%d_%H%M%S)_${CFG}_${POS}_${RULES}_${PPS}.txt"
sleep 1                                      # let in-flight packets drain
after=$(lamb "sudo bash scripts/fw_stats.sh read")
echo "$pg"
echo "$fq"

get()  { grep -oP "(^| )$1=\K\S+" <<<"$2" || echo 0; }
delta() { echo $(( $(get "$1" "$after") - $(get "$1" "$before") )); }

if [ "$POS" = mix ]; then
    sent=$(grep -oP 'mix-sent: \K[0-9]+' <<<"$pg" || echo 0)
    errs=$(grep -oP 'mix-errors: \K[0-9]+' <<<"$pg" || echo 0)
    usec=0
else
    sent=$(grep -oP 'pkts-sofar: \K[0-9]+' <<<"$pg" || echo 0)
    errs=$(grep -oP 'errors: \K[0-9]+' <<<"$pg" | tail -1 || echo 0)
    usec=$(grep -oP 'Result: OK: \K[0-9]+' <<<"$pg" || echo 0)
fi
run_cnt=$(delta run_cnt); run_ns=$(delta run_ns)
ns_pkt=$(awk -v n="$run_ns" -v c="$run_cnt" 'BEGIN{ if (c>0) printf "%.2f", n/c; else print "" }')
nft_ns=$(delta nft_ns); nft_calls=$(delta nft_calls)
# netfilter time per call of nft_do_chain at FORWARD (one call per packet). For A this is the
# counterpart of B's ns_per_pkt; for B it is the netfilter work every accepted packet still passes
# (~1 us at 2k pps, also without Docker: netfilter's own cost, not Docker's rules).
nft_ns_call=$(awk -v n="$nft_ns" -v c="$nft_calls" 'BEGIN{ if (c>0) printf "%.2f", n/c; else print "" }')
pct() { awk -v a="$1" -v b="$2" 'BEGIN{ if (b>0) printf "%.2f", 100*a/b; else print "" }'; }
cpu_total=$(delta cpu_total)
cpu_busy_pct=$(pct "$(delta cpu_busy)" "$cpu_total")      # all CPUs of casual-lamb
cpu_sirq_pct=$(pct "$(delta cpu_sirq)" "$cpu_total")
expected=$([ "$POS" = miss ] && [ "$CFG" != b0 ] && [ "$CFG" != none ] && echo drop || echo accept)
if [ "$POS" = mix ]; then
    expected=mix
    MISS_PCT=$(grep -oP '(^|,)miss:\K[0-9]+' <<<"$MIX" || echo 0)
    { [ "$CFG" = b0 ] || [ "$CFG" = none ]; } && MISS_PCT=0   # B0 and none accept everything
    PORT=$(tr ':,' '-+' <<<"$MIX")               # the mix goes into the dst_port column, CSV-safe
fi

# 7. do the counts add up? sent = arrived on the test VLAN = forwarded (accept) or 0 forwarded (drop)
in_pkts=$(delta in_pkts); fwd=$(delta fwd)
fwdc=$fwd; [ "$NOCTR" = 1 ] && fwdc=$(delta out_pkts)   # no egress counter: the interface count
tol=$(( COUNT * ${TOL_PCT:-1} / 100 )); [ "$tol" -lt 50 ] && tol=50
problems=()
if [ "$POS" = mix ]; then                     # per-stream counts are rounded down: up to 1 packet per stream
    [ $((COUNT - sent)) -ge 0 ] && [ $((COUNT - sent)) -le 8 ] || problems+=("pktgen sent $sent of $COUNT")
else
    [ "$sent" = "$COUNT" ] || problems+=("pktgen sent $sent of $COUNT")
fi
[ "$in_pkts" -lt $((sent - tol)) ] && problems+=("only $in_pkts of $sent arrived on enp0s25.3155 (lost before the firewall)")
[ "$in_pkts" -gt $((sent + tol)) ] && problems+=("$in_pkts arrived on enp0s25.3155 for $sent sent (extra traffic)")
if [ "$expected" = mix ]; then
    out_pkts=$(delta out_pkts); want=$(( sent * (100 - MISS_PCT) / 100 ))
    [ "$out_pkts" -lt $((want - tol)) ] && problems+=("only $out_pkts of the $want accepted packets of the mix left casual-lamb")
    [ "$out_pkts" -gt $((want + tol)) ] && problems+=("$out_pkts packets left casual-lamb for $want accepted in the mix")
elif [ "$expected" = accept ]; then
    [ "$fwdc" -lt $((in_pkts - tol)) ] && problems+=("only $fwdc of $in_pkts forwarded on accept")
else
    [ "$fwdc" -gt "$tol" ] && problems+=("$fwdc forwarded on drop")
fi
if [ ${#problems[@]} -gt 0 ]; then
    CHECK=$(IFS=';'; echo "${problems[*]}" | tr ',' ' ')
    for p in "${problems[@]}"; do
        if [ "${STRICT:-1}" = 1 ]; then echo "ERROR: $p"; else echo "WARNING: $p (STRICT=0)"; fi
    done
fi

header="timestamp,rep,config,rules,position,dst_port,expected,pps,pkt_size,sent,pktgen_errors,pktgen_usec,fwd,accept,drop,tcfail,a_accept,a_drop,run_cnt,run_ns,ns_per_pkt,cpu_busy_pct,cpu_softirq_pct,cpus,pkt_cpu,pkt_cpu_mhz,deep_idle_pct,mhz_all,nft_ns,nft_calls,nft_ns_per_call,in_pkts,out_pkts,nic_missed,irqs,sn_drop,sn_squeeze,nf_fwd,check,cpu_seconds,cpu_cv_pct,cpu_drift_pct,cpu_steady"
line="$(date +%Y%m%d_%H%M%S),$REP,$CFG,$RULES,$POS,$PORT,$expected,$PPS,$PKT_SIZE,$sent,$errs,$usec,$fwd,$(delta accept),$(delta drop),$(delta tcfail),$(delta a_accept),$(delta a_drop),$run_cnt,$run_ns,$ns_pkt,$cpu_busy_pct,$cpu_sirq_pct,$(get cpus "$after"),$(get pkt_cpu "$fq"),$(get pkt_cpu_mhz "$fq"),$(get deep_idle_pct "$fq"),$(get mhz_all "$fq"),$nft_ns,$nft_calls,$nft_ns_call,$in_pkts,$(delta out_pkts),$(delta nic_missed),$(delta irqs),$(delta sn_drop),$(delta sn_squeeze),$(delta nf_fwd),$CHECK,$cpu"

# 8. one CSV line. A results file with another (older) header is left alone: new rows go to the
#    first of *_v2.csv, *_v3.csv, ... that is new or has this header
mkdir -p "$(dirname "$RESULTS")"
base=${RESULTS%.csv}; n=2
while [ -f "$RESULTS" ] && [ "$(head -1 "$RESULTS")" != "$header" ]; do RESULTS=${base}_v$n.csv; n=$((n + 1)); done
[ -f "$RESULTS" ] || echo "$header" > "$RESULTS"
echo "$line" >> "$RESULTS"
echo "$header"
echo "$line"
if [ "$CHECK" != ok ] && [ "${STRICT:-1}" = 1 ]; then echo "RESULT=CHECK_FAILED"; exit 1; fi
echo "RESULT=OK"
DONE=1                                       # SUCCESS is printed by cleanup, after the clean-up check

