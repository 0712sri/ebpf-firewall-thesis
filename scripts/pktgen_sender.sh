#!/usr/bin/env bash
# scripts/pktgen_sender.sh — traffic source, runs on apt-kitten (testbed)
# Sends UDP 10.35.5.203:40000 -> 10.35.4.4:<dst_port> through casual-lamb.
# pktgen uses the physical test NIC and adds the VLAN tag itself
# (pktgen on a VLAN interface is unreliable).
#
# Usage: sudo bash scripts/pktgen_sender.sh <pps> <pkt_size|imix> <num_packets> <dst_port>
#   pkt_size  frame size in bytes without FCS (64 = the smallest Ethernet frame), or
#   imix      Simple IMIX, the standard traffic mix of test equipment: frames of 64, 594 and
#             1518 bytes in the ratio 7:4:1 (mean 362 B), mixed at random by pktgen (imix_weights,
#             kernel >= 5.11). Keep pps x 362 B x 8 well below the 100 Mbit link: <= 25 000 pps.
set -euo pipefail

PPS=${1:-10000}
PKT_SIZE=${2:-64}
NUM_PKTS=${3:-100000}
DST_PORT=${4:-80}

IFACE=eno2                   # apt-kitten test NIC (100 Mbit)
VLAN=3155                    # apt-kitten <-> casual-lamb test VLAN
SRC_IP=10.35.5.203           # apt-kitten
DST_IP=10.35.4.4             # smooth-gecko (forwarded by casual-lamb)
DST_MAC=00:22:4d:a8:54:9b    # casual-lamb enp0s25 = next hop
SRC_PORT=40000               # fixed: must not match rule 6 (53/5001)
THREAD=kpktgend_0
DELAY=$((1000000000 / PPS))
PG=/proc/net/pktgen

modprobe pktgen
pg() { echo "$2" > "$PG/$1"; }

# clear EVERY pktgen thread, not only ours: "pgctrl start" starts all threads, so a device left on
# another thread (e.g. by pktgen_mix.sh) would be sent again with this run
for t in "$PG"/kpktgend_*; do echo rem_device_all > "$t"; done
pg "$THREAD" "add_device $IFACE"
pg "$IFACE" "count $NUM_PKTS"
pg "$IFACE" "delay $DELAY"
if [ "$PKT_SIZE" = imix ]; then
    pg "$IFACE" "imix_weights 64,7 594,4 1518,1"
else
    pg "$IFACE" "pkt_size $PKT_SIZE"
fi
pg "$IFACE" "vlan_id $VLAN"
pg "$IFACE" "dst $DST_IP"
pg "$IFACE" "dst_mac $DST_MAC"
pg "$IFACE" "src_min $SRC_IP"
pg "$IFACE" "src_max $SRC_IP"
pg "$IFACE" "udp_src_min $SRC_PORT"
pg "$IFACE" "udp_src_max $SRC_PORT"
pg "$IFACE" "udp_dst_min $DST_PORT"
pg "$IFACE" "udp_dst_max $DST_PORT"

echo "[pktgen] $NUM_PKTS pkts, ${PKT_SIZE} B, $PPS pps -> $DST_IP:$DST_PORT (vlan $VLAN)"
pg pgctrl start
grep -E "Result|pkts-sofar|errors" "$PG/$IFACE"
pg "$THREAD" rem_device_all                   # leave pktgen empty for the next run