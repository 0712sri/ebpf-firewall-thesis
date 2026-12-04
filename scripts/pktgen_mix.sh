#!/usr/bin/env bash
# scripts/pktgen_mix.sh — a traffic MIX: several streams at once, each to a different rule position.
# Runs on apt-kitten. Same packets as pktgen_sender.sh (UDP 10.35.5.203:40000 -> 10.35.4.4), but one
# pktgen device per stream (eno2@0, eno2@1, ...), each on its own pktgen thread, its own destination
# port and its own share of the rate. The streams interleave on the wire, so packets that need little
# work (best) and much work (worst, miss) queue behind each other in casual-lamb: Patrik's queueing
# question (4 Dec). Every stream has its own pktgen sequence numbers; port + sequence number still
# identify a packet uniquely, so trace_steady.py matches them as before. The streams are slightly
# desynchronised (see "delay" below) so their packets do not always arrive in clumps.
#
# Usage: sudo bash scripts/pktgen_mix.sh <total_pps> <pkt_size> <total_packets> <mix>
#   mix = position:percent,...   e.g. best:25,middle:25,worst:25,miss:25   (percent must add up to 100)
#   positions: best=80 middle=5500 worst=9900 miss=9999
# Prints one line per stream and a total line "mix-sent: <packets>".
set -euo pipefail

PPS=${1:?total pps}
PKT_SIZE=${2:-64}
NUM_PKTS=${3:?total packets}
MIX=${4:?mix, e.g. best:25,middle:25,worst:25,miss:25}

IFACE=eno2; VLAN=3155
SRC_IP=10.35.5.203; DST_IP=10.35.4.4; DST_MAC=00:22:4d:a8:54:9b; SRC_PORT=40000
PG=/proc/net/pktgen
port_of() { case "$1" in best) echo 80;; middle) echo 5500;; worst) echo 9900;; miss) echo 9999;;
            *) echo "unknown position $1" >&2; exit 1;; esac; }

# parse and check the mix
declare -a POS SHARE
total=0
IFS=',' read -r -a parts <<<"$MIX"
for p in "${parts[@]}"; do
    POS+=("${p%%:*}"); SHARE+=("${p##*:}"); total=$((total + ${p##*:}))
    port_of "${p%%:*}" >/dev/null
done
[ "$total" = 100 ] || { echo "mix percentages add up to $total, not 100"; exit 1; }
n=${#POS[@]}
[ "$n" -le "$(nproc)" ] || { echo "$n streams but only $(nproc) pktgen threads"; exit 1; }

modprobe pktgen
pg() { echo "$2" > "$PG/$1"; }
for t in $(seq 0 $(($(nproc) - 1))); do pg "kpktgend_$t" rem_device_all; done

for i in $(seq 0 $((n - 1))); do
    dev="$IFACE@$i"
    pps_i=$((PPS * SHARE[i] / 100)); cnt_i=$((NUM_PKTS * SHARE[i] / 100))
    [ "$pps_i" -gt 0 ] && [ "$cnt_i" -gt 0 ] || continue
    pg "kpktgend_$i" "add_device $dev"
    pg "$dev" "count $cnt_i"
    # Desynchronise the streams: all threads start at the same moment, so with equal periods their
    # packets would always arrive in a clump (one of each stream back to back). Stream i gets a
    # period longer by i x (period / (5 s x pps_i)) ns: a rate change of at most 0.12 % (2k pps), but its phase
    # against stream 0 slides through a whole period every ~5/i s, so over a run every packet
    # order and spacing between the streams occurs, as with independent senders.
    base=$((1000000000 / pps_i)); step=$(( base / (5 * pps_i) )); [ "$step" -lt 1 ] && step=1
    pg "$dev" "delay $((base + i * step))"
    if [ "$PKT_SIZE" = imix ]; then pg "$dev" "imix_weights 64,7 594,4 1518,1"; else pg "$dev" "pkt_size $PKT_SIZE"; fi
    pg "$dev" "vlan_id $VLAN"
    pg "$dev" "dst $DST_IP"
    pg "$dev" "dst_mac $DST_MAC"
    pg "$dev" "src_min $SRC_IP"; pg "$dev" "src_max $SRC_IP"
    pg "$dev" "udp_src_min $SRC_PORT"; pg "$dev" "udp_src_max $SRC_PORT"
    port=$(port_of "${POS[i]}")
    pg "$dev" "udp_dst_min $port"; pg "$dev" "udp_dst_max $port"
    echo "[pktgen-mix] stream $i: ${POS[i]} (port $port) ${SHARE[i]} %: $cnt_i pkts at $pps_i pps"
done

echo "[pktgen-mix] $NUM_PKTS pkts, ${PKT_SIZE} B, $PPS pps total, mix $MIX -> $DST_IP (vlan $VLAN)"
pg pgctrl start                                   # starts every thread, returns when all are done
sent=0; errs=0
for i in $(seq 0 $((n - 1))); do
    f="$PG/$IFACE@$i"; [ -f "$f" ] || continue
    s=$(grep -oP 'pkts-sofar: \K[0-9]+' "$f" || echo 0); e=$(grep -oP 'errors: \K[0-9]+' "$f" | tail -1 || echo 0)
    echo "[pktgen-mix] stream $i (${POS[i]}): sent $s, errors $e"
    sent=$((sent + s)); errs=$((errs + e))
done
echo "mix-sent: $sent  mix-errors: $errs"
for t in $(seq 0 $(($(nproc) - 1))); do pg "kpktgend_$t" rem_device_all; done   # leave pktgen empty: pgctrl
                                              # start in a later run would otherwise send these streams again
