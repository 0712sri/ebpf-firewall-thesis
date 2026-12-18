#!/usr/bin/env bash
# scripts/lamb_env.sh — control the environment on casual-lamb around every run 
#
# Usage: sudo bash scripts/lamb_env.sh clean            # stop + disable Docker, remove its leftover rules,
#                                                       #   its empty nat/raw tables and the NAT/conntrack modules
#        sudo bash scripts/lamb_env.sh verify <cfg>     # only our config is loaded, nothing else
#                                                       #   cfg = a|b0|b1|b2, or off = nothing of ours left
#                                                       #   ALLOW_FOREIGN=1: rules that are not ours only warn
#        sudo bash scripts/lamb_env.sh zero             # zero iptables and our eBPF counters
#
# fwexp.sh calls: clean -> (fw_setup.sh <cfg>) -> verify <cfg> -> zero -> run -> (off) -> verify off.
# verify prints "verify <cfg>: OK" or the problems and exits 1. clean only touches Docker:
# it never changes IPs, routes, VLANs, the control NIC or the FORWARD policy.
# Docker stays disabled; whoever needs it enables it and cleans up after.

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

IFACE_IN=enp0s25.3155
IFACE_OUT=enp0s25.3154
NIC=enp0s25
BPFTOOL=/usr/sbin/bpftool
OUR_JUMP="-A FORWARD -i $IFACE_IN -j FW_FORWARD"
OUR_CHAINS='-A (FW_FORWARD|FILTER_DROP|ALLOW) '

# rules in all iptables tables that are not ours ("-A ..." lines of iptables-save)
foreign_rules() {
    for cmd in iptables ip6tables; do
        $cmd-save 2>/dev/null | awk -v c="$cmd" '/^\*/{t=substr($0,2)} /^-A /{print c, t, $0}'
    done | grep -v -E -- " $OUR_CHAINS" | grep -v -F -- " $OUR_JUMP" || true
}

clean() {
    if systemctl list-unit-files docker.service >/dev/null 2>&1 && systemctl cat docker.service >/dev/null 2>&1; then
        systemctl stop docker.socket docker.service 2>/dev/null || true
        systemctl disable docker.socket docker.service >/dev/null 2>&1 || true
    fi
    # Docker does not remove its rules when it stops: delete every rule that jumps to a DOCKER
    # chain or names a Docker bridge, then empty and delete the DOCKER* chains themselves
    local cmd t line chain
    for cmd in iptables ip6tables; do
        for t in filter nat mangle raw; do
            $cmd-save -t "$t" 2>/dev/null | grep -E '^-A ' | grep -E 'DOCKER|docker0|br-[0-9a-f]{12}' \
                | grep -v -E '^-A DOCKER' | while read -r line; do
                    eval "$cmd -t $t ${line/-A /-D }" 2>/dev/null || true
                done
            for chain in $($cmd-save -t "$t" 2>/dev/null | grep -oP '^:\KDOCKER\S*'); do
                $cmd -t "$t" -F "$chain" 2>/dev/null || true
            done
            for chain in $($cmd-save -t "$t" 2>/dev/null | grep -oP '^:\KDOCKER\S*'); do
                $cmd -t "$t" -X "$chain" 2>/dev/null || true
            done
        done
    done
    # Docker also leaves empty nat (and raw) tables. Empty nat chains keep the NAT and conntrack
    # modules loaded (approved by Patrik, 4 Dec: remove them). Only tables WITHOUT rules are deleted.
    local fam name
    for fam in ip ip6; do for name in nat raw mangle; do
        nft list table "$fam" "$name" >/dev/null 2>&1 || continue
        if [ -z "$(nft list table "$fam" "$name" | grep -vE '^[[:space:]]*(table |chain |type |[}]|$)')" ]; then
            nft delete table "$fam" "$name" 2>/dev/null || true
        fi
    done; done
    modprobe -r xt_MASQUERADE xt_nat nft_chain_nat nf_nat xt_conntrack nf_conntrack_netlink nf_conntrack 2>/dev/null || true
    echo "clean: docker $(systemctl is-active docker 2>/dev/null || true)/$(systemctl is-enabled docker 2>/dev/null || true)," \
         "foreign rules left: $(foreign_rules | grep -c . || true)," \
         "nft tables: $(nft list tables 2>/dev/null | awk '{print $2"/"$3}' | paste -sd' ' -)," \
         "conntrack $(lsmod | grep -q '^nf_conntrack ' && echo loaded || echo off)"
}

verify() {
    local cfg=${1:?cfg} bad=() want_in want_jump
    case "$cfg" in
        a)   want_in=none; want_jump=1 ;;
        b0)  want_in=firewall_empty; want_jump=0 ;;
        b1)  want_in=chain_input; want_jump=0 ;;
        b2)  want_in=firewall_compre; want_jump=0 ;;     # tc shows the first 15 characters of the name
        off|none) want_in=none; want_jump=0 ;;
        *)   echo "verify: unknown config $cfg"; exit 1 ;;
    esac

    [ "$(systemctl is-active docker 2>/dev/null)" = active ] && bad+=("docker is running")
    [ "$(sysctl -n net.ipv4.ip_forward)" = 1 ] || bad+=("net.ipv4.ip_forward is not 1")

    local f; f=$(foreign_rules)
    if [ -n "$f" ]; then
        if [ "${ALLOW_FOREIGN:-0}" = 1 ]; then echo "verify: WARNING, rules that are not ours (ALLOW_FOREIGN=1):"; echo "$f"
        else bad+=("rules that are not ours:"$'\n'"$f"); fi
    fi
    local nft_other
    nft_other=$(nft list tables 2>/dev/null | grep -v -E '^table (ip|ip6|inet) (filter|nat|mangle|raw|security)$' || true)
    [ -n "$nft_other" ] && bad+=("nftables tables that are not from iptables: $nft_other")

    local jumps; jumps=$(iptables -S FORWARD | grep -c -F -- "-i $IFACE_IN -j FW_FORWARD" || true)
    [ "$jumps" = "$want_jump" ] || bad+=("FORWARD jumps to FW_FORWARD: $jumps (expected $want_jump)")
    if [ "$cfg" = off ]; then
        for c in FW_FORWARD FILTER_DROP ALLOW; do iptables -S "$c" >/dev/null 2>&1 && bad+=("chain $c still exists"); done
    fi

    local ing eg
    ing=$(tc filter show dev "$IFACE_IN" ingress 2>/dev/null | grep -oP 'name \K\S+' | sort -u | paste -sd, -)
    eg=$(tc filter show dev "$IFACE_OUT" egress 2>/dev/null | grep -oP 'name \K\S+' | sort -u | paste -sd, -)
    [ "${ing:-none}" = "$want_in" ] || bad+=("ingress on $IFACE_IN: ${ing:-none} (expected $want_in)")
    if [ "$cfg" = none ] || [ "${NO_COUNTER:-0}" = 1 ]; then
        [ -z "$eg" ] || bad+=("egress on $IFACE_OUT: $eg (expected nothing: config none / NO_COUNTER=1)")
    fi
    if [ "$cfg" = off ]; then
        [ -z "$eg" ] || bad+=("egress on $IFACE_OUT still has: $eg")
        pgrep -x b1_loader >/dev/null && bad+=("b1_loader still running")
        [ -d /sys/fs/bpf/nft_timer ] && bad+=("netfilter timer still pinned")
    elif [ "$cfg" != none ] && [ "${NO_COUNTER:-0}" != 1 ]; then
        [ "$eg" = count_forwarded ] || bad+=("egress on $IFACE_OUT: ${eg:-none} (expected count_forwarded)")
    fi
    for i in "$NIC" "$IFACE_IN" "$IFACE_OUT"; do
        ip -d link show dev "$i" 2>/dev/null | grep -q -w xdp && bad+=("an XDP program is attached to $i")
    done

    # B accepts at TC and hands the packet on to netfilter: with FORWARD policy DROP and no rule
    # that accepts it there, every packet B accepts would be dropped by netfilter
    local pol; pol=$(iptables -S FORWARD | awk '/^-P FORWARD/{print $3}')
    case "$cfg" in none|b0|b1|b2)
        [ "$pol" = DROP ] && bad+=("FORWARD policy is DROP: packets B (or the baseline) accepts would be dropped in netfilter") ;;
    esac

    if [ ${#bad[@]} -eq 0 ]; then
        echo "verify $cfg: OK (FORWARD policy $pol, ingress ${ing:-none}, egress ${eg:-none}, docker $(systemctl is-active docker 2>/dev/null || true)," \
             "conntrack $(lsmod | grep -q '^nf_conntrack ' && echo loaded || echo off))"
    else
        echo "verify $cfg: FAILED"; printf '  - %s\n' "${bad[@]}"; exit 1
    fi
}

# per-CPU arrays of ours, by name: set every key to 0
zero_map() {
    local name=$1 keys=$2 id k
    for id in $($BPFTOOL -j map show 2>/dev/null | python3 -c "import json,sys
print(' '.join(str(m['id']) for m in json.load(sys.stdin) if m.get('name')=='$name'))"); do
        for k in $(seq 0 $((keys - 1))); do
            $BPFTOOL map update id "$id" key $k 0 0 0 value 0 0 0 0 0 0 0 0 2>/dev/null || true
        done
    done
}

zero() {
    local t
    for t in filter nat mangle raw; do iptables -t "$t" -Z 2>/dev/null || true; done
    zero_map fw_stats 3          # accept / drop / tail-call failures (B0/B1/B2)
    zero_map nft_stats 2         # netfilter timer: ns / calls
    echo "zero: iptables counters and eBPF maps zeroed (bpf_stats cannot be zeroed: read as before/after)"
}

case "${1:-}" in
    clean)  clean ;;
    verify) verify "${2:-}" ;;
    zero)   zero ;;
    *) echo "Usage: $0 clean | verify <none|a|b0|b1|b2|off> | zero"; exit 1 ;;
esac
