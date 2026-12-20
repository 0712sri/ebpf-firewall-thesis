#!/usr/bin/env bash
# scripts/srinika_ntas.sh — the NTAS command on apt-kitten. Lets NTAS run every
# experiment of the thesis. NTAS/platformcontrol starts it as root, without HOME, in
# /opt/platformcontrol; it switches to user ubuntu (whose ssh key reaches casual-lamb),
# goes to the repo and runs the same scripts as the terminal does:
#
#   srinika_ntas.sh run <a|b0|b1|b2|all> [reps] ["rule sizes"] ["pps ..."]   a whole measurement (run.sh)
#   srinika_ntas.sh <none|a|b0|b1|b2> <best|middle|worst|miss> [pps] [count] [pkt_size] [rules]   one run (fwexp.sh)
#
#   Lists with commas, no quotes (NTAS cannot take quotes inside the command):
#   e.g.  srinika_ntas.sh run all 1 10                       quick check, 16 runs, ~5 min
#         srinika_ntas.sh TRACE_NFT=1 run all 1 10,100,1000  with the netfilter timer for A
#         srinika_ntas.sh PKT_SIZES=64,imix run all 1 10,100,1000 20000   64 B and IMIX
#         srinika_ntas.sh run all 3 1000 30000,60000,90000,120000,140000   rate sweep, ~1 h
#         srinika_ntas.sh b2 worst 30000 300000 64 1000      one run, 10 s
#         srinika_ntas.sh ALLOW_FOREIGN=1 a mix 15000 450000 64 1000   foreign rules (the two counting rules in FORWARD) only warn
#
# Results: run -> ~/srinika/results/<config>_<date>_exp<EXPID>_run<RUNID>/ (results.csv, summary.txt, ...)
#          one run -> appended to ~/srinika/results/ntas.csv
# Log: /tmp/srinika_ntas_<date>.log. Last line: SUCCESS or FAILURE (the NTAS status).
# /home/ubuntu/srinika_ntas.sh (the path NTAS calls) only forwards to this file.
set -uo pipefail
REPO=/home/ubuntu/srinika/ebpf-firewall-thesis

if [ "$(id -u)" = 0 ]; then
    exec sudo -u ubuntu -H env EXPID="${EXPID:-}" RUNID="${RUNID:-}" KEYID="${KEYID:-}" \
        bash "$REPO/scripts/srinika_ntas.sh" "$@"
fi
export HOME=/home/ubuntu
cd "$REPO" || { echo "no repo at $REPO"; echo FAILURE; exit 1; }
LOG=/tmp/srinika_ntas_$(date +%Y%m%d_%H%M%S).log
echo "[ntas] exp=${EXPID:-?} run=${RUNID:-?} key=${KEYID:-?} repo=$(git rev-parse --short HEAD) args: $*" | tee "$LOG"

# Optional switches first, as KEY=VALUE (sudo drops environment variables, so NTAS passes them here):
#   TRACE_NFT=1        also time iptables (netfilter timer)
#   NO_STATS=1         leave the eBPF statistics off (to measure what they cost)
#   NO_SAMPLER=1       nothing runs on casual-lamb during the traffic (clock sampling, per-second reading)
#   NO_COUNTER=1       no egress counter on casual-lamb (NTAS counts the packets out)
#   PKT_SIZES=64,imix  64-byte and IMIX packets, interleaved
#   DURATION=2         seconds of traffic per run (default 10; shorter = smaller traces)
#   STRICT=0           count checks only warn (overload runs, where packet loss is the result)
#   TOL_PCT=1          tolerance of the count checks, % of the packets sent
#   ALLOW_FOREIGN=1    iptables rules that are not ours only warn
#   GECKO_CHECK=0      skip the smooth-gecko reachability check
#   MIX=best:25,middle:25,worst:25,miss:25   shares of the traffic mix (position "mix")
#   CLOCK_KHZ=2000000  fixed CPU clock on casual-lamb for this run (only with Patrik's OK), reset afterwards
#   e.g. srinika_ntas.sh TRACE_NFT=1 run all 1 10,100,1000
while [[ "${1:-}" =~ ^(TRACE_NFT|NO_STATS|NO_SAMPLER|NO_COUNTER|PKT_SIZES|DURATION|STRICT|TOL_PCT|ALLOW_FOREIGN|GECKO_CHECK|MIX|CLOCK_KHZ)=([A-Za-z0-9,:]+)$ ]]; do
    if [ "${BASH_REMATCH[1]}" = MIX ]; then export "MIX=${BASH_REMATCH[2]}"     # keeps its commas: best:40,worst:60
    else export "${BASH_REMATCH[1]}=${BASH_REMATCH[2]//,/ }"; fi
    echo "[ntas] ${BASH_REMATCH[1]}=${BASH_REMATCH[2]}" | tee -a "$LOG"
    shift
done

if [ "${1:-}" = run ]; then
    shift
    NTAS_TAG="exp${EXPID:-x}_run${RUNID:-x}" bash scripts/run.sh "$@" 2>&1 | tee -a "$LOG"
else
    RESULTS=$HOME/srinika/results/ntas.csv bash scripts/fwexp.sh "$@" 2>&1 | tee -a "$LOG"
fi
exit "${PIPESTATUS[0]}"          # run.sh / fwexp.sh print SUCCESS or FAILURE themselves
