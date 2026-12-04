#!/usr/bin/env bash
# scripts/live_view.sh — watch, live, which firewall counts the packets. Runs on casual-lamb.
#
#   sudo bash scripts/fw_setup.sh b2 10 && sudo iptables -Z FORWARD     # load a config, zero FORWARD
#   sudo watch -n 1 bash scripts/live_view.sh                            # this view, every second
#   (on apt-kitten) sudo bash scripts/pktgen_sender.sh 1000 64 20000 80     accepted packets
#                   sudo bash scripts/pktgen_sender.sh 1000 64 20000 9999   dropped packets (miss)
#   sudo bash scripts/fw_setup.sh off                                    # when done
#
# B2 on miss: "VLAN in" and the eBPF run_cnt climb, iptables FORWARD and "VLAN out" stay still.
echo "VLAN 3155 in  (from kitten): $(cat /sys/class/net/enp0s25.3155/statistics/rx_packets)"
echo "VLAN 3154 out (to gecko)   : $(cat /sys/class/net/enp0s25.3154/statistics/tx_packets)"
echo; echo "eBPF program on ingress (run_cnt = packets it judged):"
found=0
for n in firewall_compre firewall_empty chain_input; do
    l=$(bpftool prog show name "$n" 2>/dev/null | grep -oE "name \S+|run_cnt [0-9]+" | paste -sd' ')
    [ -n "$l" ] && { echo "  $l"; found=1; }
done
[ $found = 1 ] || echo "  none (config A or off)"
echo; echo "iptables FORWARD chain:"; iptables -L FORWARD -v -x -n | head -6
echo; echo "iptables rules of config A (chain ALLOW):"
if iptables -S ALLOW >/dev/null 2>&1; then iptables -L ALLOW -v -x -n | head -4; else echo "  not loaded"; fi
