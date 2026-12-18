#!/usr/bin/env bash
# scripts/fw_setup.sh — switch the firewall config on casual-lamb
#
# Usage: sudo bash scripts/fw_setup.sh <none|a|b0|b1|b2|off|status> [N] [trace]
#   N = rule set size: 10 (default), 100, 1000 (rules/config_a_N.rules, obj/nN/)
#   none    baseline: only forwarding, nothing of ours attached (no program, no counter, no timer)
#   a       iptables (config_a_setup.sh), scoped to the test VLAN
#   b0      eBPF empty baseline   (obj/nN/firewall_b0.bpf.o)
#   b1      eBPF tail calls       (obj/b1_loader, runs in the background)
#   b2      eBPF compressed       (obj/nN/firewall_b2.bpf.o)
#   off     remove everything this script ever adds
#   status  show what is active
#   NO_STATS=1 (environment): do not switch on bpf_stats, to measure what the statistics cost
#   NO_COUNTER=1 (environment): no egress counter (NTAS counts the packets out instead)
#   trace   also time netfilter (obj/nft_timer.bpf.o, fentry/fexit on nft_do_chain at FORWARD):
#           gives config A a per-packet time like bpf_stats gives B. Observes only.
#
# Every config also gets the egress counter on the outgoing VLAN (packets
# actually forwarded to smooth-gecko). Only the two test VLAN interfaces are
# touched — never the control NIC, Docker's rules, INPUT/OUTPUT, IPs or routes.
# Run from the repo root: ~/srinika/ebpf-firewall-thesis

set -euo pipefail
cd "$(dirname "$0")/.."

IFACE_IN=enp0s25.3155     # from apt-kitten   (B attaches here, A filters -i here)
IFACE_OUT=enp0s25.3154    # to smooth-gecko   (egress counter)
CFG=${1:-status}
N=${2:-10}                # rule set size (10, 100, 1000)
TRACE=${3:-}              # "trace" = also attach the netfilter timer
STATS=$([ "${NO_STATS:-0}" = 1 ] && echo 0 || echo 1)   # NO_STATS=1: leave bpf_stats off (cost of the measurement)
NFT_PIN=/sys/fs/bpf/nft_timer
OBJ=obj/n$N              # make builds obj/n10, obj/n100, obj/n1000

off() {
    IFACE_IN=$IFACE_IN bash scripts/config_a_setup.sh flush >/dev/null
    # stop B1 and WAIT until it is gone: on exit it removes the ingress hook,
    # which would otherwise delete the next config's hook
    pkill b1_loader 2>/dev/null || true
    for _ in $(seq 1 20); do pgrep -x b1_loader >/dev/null || break; sleep 0.25; done
    pkill -9 -x b1_loader 2>/dev/null || true
    tc qdisc del dev "$IFACE_IN"  clsact 2>/dev/null || true    # B0/B1/B2 hook
    tc qdisc del dev "$IFACE_OUT" clsact 2>/dev/null || true    # egress counter
    sysctl -qw kernel.bpf_stats_enabled=0
    rm -rf "$NFT_PIN"                                          # netfilter timer (trace)
}

trace_on() {
    [ "$TRACE" = trace ] || return 0
    [ -f obj/nft_timer.bpf.o ] || { echo "missing obj/nft_timer.bpf.o (run make)"; off; exit 1; }
    /usr/sbin/bpftool prog loadall obj/nft_timer.bpf.o "$NFT_PIN" autoattach
}

counter_on() {
    [ "${NO_COUNTER:-0}" = 1 ] && return 0
    tc qdisc add dev "$IFACE_OUT" clsact
    tc filter add dev "$IFACE_OUT" egress bpf da obj obj/pkt_counter_port.bpf.o sec tc
}

status() {
    echo "== $(hostname): config =="
    echo "iptables jump : $(iptables -S FORWARD | grep -c FW_FORWARD || true)"
    echo "b1_loader     : $(pgrep b1_loader >/dev/null && echo running || echo stopped)"
    echo "ingress $IFACE_IN : $(tc filter show dev "$IFACE_IN" ingress 2>/dev/null | grep -oP 'name \K\S+' || echo none)"
    echo "egress $IFACE_OUT : $(tc filter show dev "$IFACE_OUT" egress 2>/dev/null | grep -oP 'name \K\S+' || echo none)"
    echo "bpf_stats     : $(sysctl -n kernel.bpf_stats_enabled)"
    echo "nft timer     : $([ -d "$NFT_PIN" ] && echo on || echo off)"
    echo "rule set      : $(iptables -S ALLOW 2>/dev/null | grep -c -- "-A ALLOW" | awk '{print ($1 ? $1+3 " rules (A)" : "-")}')"
}

case "$CFG" in
    off|none)
        off
        ;;
    a)
        off
        IFACE_IN=$IFACE_IN bash scripts/config_a_setup.sh load "$N" >/dev/null
        counter_on
        trace_on
        ;;
    b0|b2)
        off
        [ -f "$OBJ/firewall_${CFG}.bpf.o" ] || { echo "missing $OBJ/firewall_${CFG}.bpf.o (run make)"; exit 1; }
        bash scripts/tc_attach.sh attach "$IFACE_IN" "$OBJ/firewall_${CFG}.bpf.o" tc >/dev/null
        counter_on
        trace_on
        sysctl -qw kernel.bpf_stats_enabled=$STATS
        ;;
    b1)
        off
        [ -f "$OBJ/firewall_b1.bpf.o" ] || { echo "missing $OBJ/firewall_b1.bpf.o (run make)"; exit 1; }
        setsid nohup stdbuf -oL ./obj/b1_loader "$IFACE_IN" "$OBJ/firewall_b1.bpf.o" < /dev/null > /tmp/b1_loader.log 2>&1 &
        for _ in $(seq 1 20); do       # wait until chain_input is attached (max 5 s)
            tc filter show dev "$IFACE_IN" ingress 2>/dev/null | grep -q chain_input && break
            sleep 0.25
        done
        tc filter show dev "$IFACE_IN" ingress | grep -q chain_input \
            || { echo "B1 did not attach:"; cat /tmp/b1_loader.log; off; exit 1; }
        counter_on
        trace_on
        sysctl -qw kernel.bpf_stats_enabled=$STATS
        ;;
    status)
        ;;
    *)
        echo "Usage: $0 <none|a|b0|b1|b2|off|status> [N] [trace]"; exit 1
        ;;
esac
status
