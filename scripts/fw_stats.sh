#!/usr/bin/env bash
# scripts/fw_stats.sh — read the measurement counters on casual-lamb
#
# Usage: sudo bash scripts/fw_stats.sh prep <dst_port>   # counter tracks <dst_port>, zeroed
#        sudo bash scripts/fw_stats.sh read              # one line of key=value
#        sudo bash scripts/fw_stats.sh freq <secs>       # CPU clock during the traffic
#        sudo bash scripts/fw_stats.sh series <secs>     # per-packet time counters once per second
#
# read prints:
#   run_ns  run_cnt   bpf_stats of the attached entry program (B0/B1/B2; 0 for A)
#                     B1: chain_input's numbers include the tail-called chains
#   accept drop tcfail  fw_stats map of B0/B1/B2 (0 for A)
#   a_accept a_drop     iptables counters of config A (0 for B)
#   fwd               packets that left on the outgoing VLAN to <dst_port>
#   cpus              which CPU processed the packets, e.g. cpu3:2000
#   nft_ns nft_calls  netfilter timer (fw_setup.sh ... trace): ns spent in nft_do_chain at the
#                     FORWARD hook and the number of calls (0 when the timer is not attached)
#   cpu_busy cpu_sirq cpu_total   CPU time of all CPUs from /proc/stat (jiffies):
#                     busy = user+nice+system+irq+softirq, sirq = softirq
#                     (packet processing runs in softirq), total = all states
#   in_pkts out_pkts  packets received on the test VLAN from apt-kitten / sent on the VLAN to gecko
#   nic_missed        packets the NIC lost before the kernel saw them
#   irqs              NIC interrupts (all CPUs): irqs per packet shows interrupt vs polling mode
#   sn_drop sn_squeeze  /proc/net/softnet_stat: backlog drops, NAPI polls cut short (budget used up)
#   nf_fwd            packets that crossed netfilter's FORWARD chain (policy + rules with an action)
# fwexp.sh reads it before and after the traffic and takes the difference.

set -euo pipefail
IFACE_IN=enp0s25.3155
BPFTOOL=/usr/sbin/bpftool

# map id of map <name> used by program <prog id>
map_of_prog() {
    $BPFTOOL -j prog show id "$1" | python3 -c '
import json, sys
for mid in json.load(sys.stdin).get("map_ids", []):
    print(mid)' | while read -r mid; do
        if [ "$($BPFTOOL -j map show id "$mid" | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')" = "$2" ]; then echo "$mid"; fi
    done | head -1
}

# per-CPU array -> "key:total,..." and cpu totals
dump_percpu() {
    $BPFTOOL -j map dump id "$1" | python3 -c '
import json, sys
def num(v):
    return v if isinstance(v, int) else int.from_bytes(bytes(int(x, 16) for x in v), "little")
tot, cpus = {}, {}
for e in json.load(sys.stdin):
    f = e.get("formatted", e)
    k = num(f["key"])
    for c in f["values"]:
        v = num(c["value"]); tot[k] = tot.get(k, 0) + v
        if k in (0, 1): cpus[c["cpu"]] = cpus.get(c["cpu"], 0) + v
print(" ".join(f"k{k}={v}" for k, v in sorted(tot.items())),
      "cpus=" + (",".join(f"cpu{c}:{v}" for c, v in sorted(cpus.items()) if v) or "-"))'
}

case "${1:-read}" in
    prep)
        PORT=${2:?dst port}
        lo=$((PORT & 0xFF)); hi=$((PORT >> 8))
        $BPFTOOL map update name target_port_map key 0 0 0 0 value "$lo" "$hi"
        $BPFTOOL map update name fwd_counter key 0 0 0 0 value 0 0 0 0 0 0 0 0
        ;;
    read)
        run_ns=0; run_cnt=0; accept=0; drop=0; tcfail=0; cpus=-
        PROG=$(tc filter show dev "$IFACE_IN" ingress 2>/dev/null | grep -oP ' id \K[0-9]+' | head -1 || true)
        if [ -n "$PROG" ]; then
            info=$($BPFTOOL prog show id "$PROG")
            run_ns=$(grep -oP 'run_time_ns \K[0-9]+' <<<"$info" || echo 0)
            run_cnt=$(grep -oP 'run_cnt \K[0-9]+' <<<"$info" || echo 0)
            MID=$(map_of_prog "$PROG" fw_stats || true)
            if [ -n "$MID" ]; then
                d=$(dump_percpu "$MID")
                accept=$(grep -oP 'k0=\K[0-9]+' <<<"$d" || echo 0)
                drop=$(grep -oP 'k1=\K[0-9]+' <<<"$d" || echo 0)
                tcfail=$(grep -oP 'k2=\K[0-9]+' <<<"$d" || echo 0)
                cpus=$(grep -oP 'cpus=\K\S+' <<<"$d")
            fi
        fi
        # config A: packets accepted anywhere in ALLOW + dropped (FILTER_DROP + final DROP)
        chain_sum() { { iptables -L "$1" -v -x -n 2>/dev/null || true; } | awk -v t="$2" '$3==t{s+=$1} END{print s+0}'; }
        a_accept=$(chain_sum ALLOW ACCEPT)
        a_drop=$(( $(chain_sum FILTER_DROP DROP) + $(chain_sum FW_FORWARD DROP) ))
        CMID=$($BPFTOOL -j map show name fwd_counter 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); d=d if isinstance(d,list) else [d]; print(d[0]["id"] if d else "")' 2>/dev/null || true)
        fwd=0
        [ -n "$CMID" ] && fwd=$(dump_percpu "$CMID" | grep -oP 'k0=\K[0-9]+' || echo 0)
        nft_ns=0; nft_calls=0
        NMID=$($BPFTOOL -j map show name nft_stats 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); d=d if isinstance(d,list) else [d]; print(d[0]["id"] if d else "")' 2>/dev/null || true)
        if [ -n "$NMID" ]; then
            d=$(dump_percpu "$NMID")
            nft_ns=$(grep -oP 'k0=\K[0-9]+' <<<"$d" || echo 0)
            nft_calls=$(grep -oP 'k1=\K[0-9]+' <<<"$d" || echo 0)
        fi
        read -r cpu_busy cpu_sirq cpu_total < <(awk '/^cpu /{b=$2+$3+$4+$7+$8; print b, $8, b+$5+$6+$9}' /proc/stat)
        # path counters (Patrik, 4 Dec): where every packet went, independent of our programs
        stat() { cat "/sys/class/net/$1/statistics/$2" 2>/dev/null || echo 0; }
        in_pkts=$(stat "$IFACE_IN" rx_packets)                # arrived on the test VLAN from apt-kitten
        out_pkts=$(stat enp0s25.3154 tx_packets)              # left on the VLAN to smooth-gecko
        nic_missed=$(stat enp0s25 rx_missed_errors)           # lost in the NIC before the kernel saw them
        irqs=$(awk '/enp0s25/{for(i=2;i<=NF;i++) if($i ~ /^[0-9]+$/) s+=$i} END{print s+0}' /proc/interrupts)
        sn_drop=0; sn_squeeze=0                               # /proc/net/softnet_stat (hex): backlog drops,
        while read -r _ d q _; do sn_drop=$((sn_drop + 0x$d)); sn_squeeze=$((sn_squeeze + 0x$q)); done < /proc/net/softnet_stat
        # packets that crossed netfilter's FORWARD chain: the policy + rules with an action (jump,
        # ACCEPT, DROP). Rules without an action only count and let the packet go on to the policy,
        # so counting them too would count those packets twice
        nf_fwd=$(iptables -L FORWARD -v -x -n 2>/dev/null | awk 'NR==1{gsub(/[^0-9 ]/," "); split($0,a," "); s=a[1]}
                 NR>2 && $3 !~ /^(all|tcp|udp|icmp|[0-9]+)$/ {s+=$1} END{print s+0}')
        echo "run_ns=$run_ns run_cnt=$run_cnt accept=$accept drop=$drop tcfail=$tcfail a_accept=$a_accept a_drop=$a_drop fwd=$fwd cpus=$cpus cpu_busy=$cpu_busy cpu_sirq=$cpu_sirq cpu_total=$cpu_total nft_ns=$nft_ns nft_calls=$nft_calls in_pkts=$in_pkts out_pkts=$out_pkts nic_missed=$nic_missed irqs=$irqs sn_drop=$sn_drop sn_squeeze=$sn_squeeze nf_fwd=$nf_fwd"
        ;;
    freq)
        # Samples the CPU clock of every core 2x per second for <secs> (run it DURING
        # the traffic), then reports the core that did the packet work (most softirq
        # time in that window), its average clock and how much of the window it spent
        # in a deep idle state (C-state >= 2). Read-only: changes nothing on the host.
        # Kept light on purpose (bash builtins only in the loop, no new processes) and
        # pinned to CPU 0 by fwexp.sh, so it does not disturb the core it measures.
        SECS=${2:?seconds}
        CPUS=$(ls -d /sys/devices/system/cpu/cpu[0-9]* | grep -oP 'cpu\K[0-9]+$' | sort -n)
        sirq() { awk '/^cpu[0-9]/{print substr($1,4), $8}' /proc/stat; }
        deep() { for c in $CPUS; do t=0
                     for f in /sys/devices/system/cpu/cpu$c/cpuidle/state[2-9]/time; do
                         [ -r "$f" ] && { read -r v < "$f"; t=$((t + v)); }; done
                     echo "$c $t"; done; }
        now_us() { local t=${EPOCHREALTIME/[.,]/}; echo "$t"; }
        declare -A s0 d0 sum
        while read -r c v; do s0[$c]=$v; done < <(sirq)
        while read -r c v; do d0[$c]=$v; done < <(deep)
        exec {SLP}<> <(:)                                     # an fd that never has data: read -t on it = sleep
        t0=$(now_us); n=0; end=$((t0 + SECS * 1000000))
        while [ "${EPOCHREALTIME/[.,]/}" -lt "$end" ]; do
            for c in $CPUS; do
                v=0; read -r v 2>/dev/null < "/sys/devices/system/cpu/cpu$c/cpufreq/scaling_cur_freq" || v=0
                sum[$c]=$(( ${sum[$c]:-0} + v ))
            done
            n=$((n + 1)); read -r -t 0.5 -u "$SLP" || true       # sleep 0.5 s without a new process
        done
        t1=$(now_us)
        best=0; bsirq=-1
        while read -r c v; do d=$((v - s0[$c])); [ "$d" -gt "$bsirq" ] && { bsirq=$d; best=$c; }; done < <(sirq)
        while read -r c v; do [ "$c" = "$best" ] && deep_us=$((v - d0[$c])); done < <(deep)
        all=$(for c in $CPUS; do printf 'cpu%s:%s/' "$c" $(( sum[$c] / n / 1000 )); done)
        echo "pkt_cpu=$best pkt_cpu_mhz=$(( sum[$best] / n / 1000 ))" \
             "deep_idle_pct=$(awk -v u="${deep_us:-0}" -v w=$(( t1 - t0 )) 'BEGIN{printf "%.1f", 100*u/w}')" \
             "mhz_all=${all%/}"
        ;;
    series)
        # Once per second for <secs> (run it DURING the traffic, pinned to CPU 0 like freq): the
        # cumulative counters, so every quantity can be followed second by second (steady state of
        # each configuration under load, Patrik 20 Dec). Samples are taken on whole seconds after
        # the start (no drift). One line per sample, all values cumulative since boot:
        #   t=<ms since start>
        #   run_ns run_cnt     bpf_stats of the entry program (B0/B1/B2)
        #   nft_ns nft_calls   netfilter timer (A, when attached)
        #   in_pkts out_pkts   packets received on the test VLAN / sent on the VLAN to smooth-gecko
        #   fwd                egress counter: forwarded test packets (UDP to the test port)
        #   nic_missed         packets the NIC could not store (lost before the kernel saw them)
        #   sn_drop sn_squeeze /proc/net/softnet_stat: backlog drops, NAPI rounds cut short
        #   irqs               NIC interrupts
        #   idle_us            time the packet core (PKT_CPU, default 3) spent in deep idle (C2+), us
        SECS=${2:?seconds}
        PKT_CPU=${PKT_CPU:-3}
        PROG=$(tc filter show dev "$IFACE_IN" ingress 2>/dev/null | grep -oP ' id \K[0-9]+' | head -1 || true)
        mapid() { $BPFTOOL -j map show name "$1" 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); d=d if isinstance(d,list) else [d]; print(d[0]["id"] if d else "")' 2>/dev/null || true; }
        NMID=$(mapid nft_stats); CMID=$(mapid fwd_counter)
        rd() { local v=0; read -r v 2>/dev/null < "$1" || v=0; echo "$v"; }
        exec {SLP}<> <(:)                                     # read -t on it = sleep without a new process
        t0=${EPOCHREALTIME/[.,]/}
        for k in $(seq 0 "$SECS"); do
            rn=0; rc=0; nn=0; nc=0; fw=0
            if [ -n "$PROG" ]; then
                info=$($BPFTOOL prog show id "$PROG")
                rn=$(grep -oP 'run_time_ns \K[0-9]+' <<<"$info" || echo 0)
                rc=$(grep -oP 'run_cnt \K[0-9]+' <<<"$info" || echo 0)
            fi
            if [ -n "$NMID" ]; then
                d=$(dump_percpu "$NMID"); nn=$(grep -oP 'k0=\K[0-9]+' <<<"$d" || echo 0); nc=$(grep -oP 'k1=\K[0-9]+' <<<"$d" || echo 0)
            fi
            [ -n "$CMID" ] && fw=$(dump_percpu "$CMID" | grep -oP 'k0=\K[0-9]+' || echo 0)
            ip=$(rd "/sys/class/net/$IFACE_IN/statistics/rx_packets")
            op=$(rd /sys/class/net/enp0s25.3154/statistics/tx_packets)
            nm=$(rd /sys/class/net/enp0s25/statistics/rx_missed_errors)
            sd=0; sq=0
            while read -r _ d q _; do sd=$((sd + 0x$d)); sq=$((sq + 0x$q)); done < /proc/net/softnet_stat
            iq=$(awk '/enp0s25/{for(i=2;i<=NF;i++) if($i ~ /^[0-9]+$/) s+=$i} END{print s+0}' /proc/interrupts)
            id=0
            for f in /sys/devices/system/cpu/cpu$PKT_CPU/cpuidle/state[2-9]/time; do
                [ -r "$f" ] && { read -r v < "$f"; id=$((id + v)); }
            done
            now=${EPOCHREALTIME/[.,]/}
            echo "t=$(( (now - t0) / 1000 ))ms run_ns=$rn run_cnt=$rc nft_ns=$nn nft_calls=$nc in_pkts=$ip out_pkts=$op fwd=$fw nic_missed=$nm sn_drop=$sd sn_squeeze=$sq irqs=$iq idle_us=$id"
            next=$(( t0 + (k + 1) * 1000000 )); now=${EPOCHREALTIME/[.,]/}
            [ "$next" -gt "$now" ] && read -r -t "$(awk -v d=$(( next - now )) 'BEGIN{printf "%.6f", d/1e6}')" -u "$SLP" || true
        done
        ;;
    *)
        echo "Usage: $0 prep <port> | read | freq <secs> | series <secs>"; exit 1 ;;
esac
