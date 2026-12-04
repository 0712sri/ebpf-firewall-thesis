#!/usr/bin/env python3
"""scripts/trace_compare.py - what does the firewall (casual-lamb) change in a packet it forwards?

Runs on the bastion, reading capshow's hexdump like trace_steady.py:

    capshow -x -a --ip.src 10.35.5.203 --ip.dst 10.35.4.4 /mnt/LONTAS/traces/<exp>/trace-<exp>-1-grizzly.cap \\
        2>/dev/null | python3 trace_compare.py [--seq N]

Takes one pktgen packet (the first one, or sequence number N) as it went IN (card d01, VLAN 3155)
and as it came OUT (card d00, VLAN 3154), and prints every byte that differs, named by field
(Ethernet with 802.1Q tag: MACs, VLAN, then IPv4, UDP, pktgen header).
The firewall sits between two networks (kitten's VLAN 3155, gecko's VLAN 3154) and forwards
packets between them, i.e. it behaves like a router. Expected: destination and source MAC (the
next hop, gecko, which casual-lamb knows from its neighbour/ARP table, and casual-lamb's own MAC),
the VLAN id, IP TTL - 1 and the IP header checksum change; the UDP header and the payload
(pktgen's sequence number) stay the same.
"""
import argparse, re, sys

HDR = re.compile(r"^\[\s*\d+\]:(d\d+):\S+?:(\d+)\.(\d+):.*vlan# (\d+)")
ROW = re.compile(r"^\[([0-9a-fA-F]{4})\]\s+((?:[0-9a-fA-F]{2}\s+)+)")

FIELDS = [(0, 6, "Ethernet destination MAC"), (6, 12, "Ethernet source MAC"), (12, 14, "802.1Q TPID"),
          (14, 16, "802.1Q TCI (VLAN id)"), (16, 18, "EtherType"), (18, 19, "IP version/IHL"),
          (19, 20, "IP DSCP/ECN"), (20, 22, "IP total length"), (22, 24, "IP identification"),
          (24, 26, "IP flags/fragment"), (26, 27, "IP TTL"), (27, 28, "IP protocol"),
          (28, 30, "IP header checksum"), (30, 34, "IP source address"), (34, 38, "IP destination address"),
          (38, 40, "UDP source port"), (40, 42, "UDP destination port"), (42, 44, "UDP length"),
          (44, 46, "UDP checksum"), (46, 50, "pktgen magic"), (50, 54, "pktgen sequence number"),
          (54, 62, "pktgen send time"), (62, 10_000, "rest of the payload")]


def frames(lines):
    """yield (card, vlan, bytes) per packet."""
    cur = None
    for line in lines:
        m = HDR.match(line)
        if m:
            if cur:
                yield cur
            cur = (m.group(1), int(m.group(4)), bytearray())
            continue
        r = ROW.match(line)
        if cur and r:
            cur[2].extend(bytes.fromhex(r.group(2).replace(" ", "")))
    if cur:
        yield cur


def seq_of(b):
    return int.from_bytes(b[50:54], "big") if len(b) >= 54 and b[46:50] == bytes.fromhex("BE9BE955") else None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seq", type=int, help="sequence number of the packet to compare (default: the first)")
    a = ap.parse_args()
    ins, outs = {}, {}
    for card, vlan, b in frames(sys.stdin):
        s = seq_of(b)
        if s is None:
            continue
        if card == "d01" and vlan == 3155:
            ins.setdefault(s, b)
        elif card == "d00" and vlan == 3154:
            outs.setdefault(s, b)
        if a.seq is None and s in ins and s in outs:
            break
        if a.seq is not None and a.seq in ins and a.seq in outs:
            break
    both = sorted(set(ins) & set(outs))
    if not both:
        sys.exit("no packet seen both in (d01/3155) and out (d00/3154); is the capture size >= 62 bytes?")
    s = a.seq if a.seq in both else both[0]
    bi, bo = ins[s], outs[s]
    n = min(len(bi), len(bo))
    print(f"sequence number {s}: {len(bi)} bytes captured in, {len(bo)} out (compared: {n})\n")
    print(f"{'field':28} {'in (d01, VLAN 3155)':>26} {'out (d00, VLAN 3154)':>26}  changed")
    for lo, hi, name in FIELDS:
        if lo >= n:
            break
        hi = min(hi, n)
        x, y = bi[lo:hi].hex(), bo[lo:hi].hex()
        if hi - lo > 12:
            x, y = x[:22] + "..", y[:22] + ".."
        changed = "CHANGED" if bi[lo:hi] != bo[lo:hi] else ""
        print(f"{name:28} {x:>26} {y:>26}  {changed}")
    if n > 26:
        print(f"\nTTL {bi[26]} -> {bo[26]}, VLAN {int.from_bytes(bi[14:16], 'big') & 0xFFF} -> "
              f"{int.from_bytes(bo[14:16], 'big') & 0xFFF}")


if __name__ == "__main__":
    main()
