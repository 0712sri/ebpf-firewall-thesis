#!/usr/bin/env python3
"""scripts/trace_seq.py - one line per test packet from an NTAS trace (runs on the bastion).

    capshow -x -a --ip.src 10.35.5.203 --ip.dst 10.35.4.4 /mnt/LONTAS/traces/<exp>/trace-<exp>-1-grizzly.cap \
        | python3 trace_seq.py | gzip > seq_<exp>.txt.gz

Output, one line per packet, in the order of the trace:
    <card> <time> <port> <seq>
    card  d01 = into casual-lamb (VLAN 3155), d00 = out of it (VLAN 3154)
    time  the DPMI timestamp as written by capshow (seconds.fraction, all digits kept)
    port  UDP destination port (80, 5500, 9900, 9999 = the four rule positions)
    seq   pktgen's sequence number (hex), found after its marker BE 9B E9 55
A packet counts only if it is IPv4/UDP from 10.35.5.203:40000 to 10.35.4.4 on a test port and
carries the pktgen marker; everything else on the links (ARP, ...) is ignored.
Same format as the seq_<exp>.txt.gz files used before; the delay and the losses are computed
from it by scripts/analyze_load.py.
"""
import re
import sys

HDR = re.compile(r"^\[\s*\d+\]:(d\d+):\S+?:(\d+\.\d+):.*vlan# (\d+).*"
                 r"UDP: ([\d.]+):(\d+) --> ([\d.]+):(\d+)")
SRC, SPORT, DST = "10.35.5.203", 40000, "10.35.4.4"
PORTS = {80, 5500, 9900, 9999}
CARD_VLAN = {"d01": 3155, "d00": 3154}


def main():
    cur = None
    n = 0
    out = sys.stdout
    for line in sys.stdin:
        m = HDR.match(line)
        if m:
            card, t, vlan, s_ip, s_port, d_ip, d_port = m.groups()
            ours = (s_ip == SRC and int(s_port) == SPORT and d_ip == DST and int(d_port) in PORTS
                    and CARD_VLAN.get(card) == int(vlan))
            cur = (card, t, d_port) if ours else None
            continue
        if cur and line.startswith("[0030]"):
            b = line[6:].split("|")[0].split()
            if len(b) >= 6 and b[0] == "E9" and b[1] == "55":       # rest of the marker BE 9B E9 55
                out.write("%s %s %s %s\n" % (cur[0], cur[1], cur[2], "".join(b[2:6])))
                n += 1
            cur = None
    sys.stderr.write("# %d test packets\n" % n)


if __name__ == "__main__":
    main()
