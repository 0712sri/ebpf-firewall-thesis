#!/usr/bin/env python3
"""scripts/trace_delay.py - per-packet delay through casual-lamb from an NTAS trace.

Runs on the bastion (where the traces are), reading capshow's output:

    capshow -x -a --ip.src 10.35.5.203 --ip.dst 10.35.4.4 /mnt/LONTAS/traces/<exp>/trace-<exp>-1-grizzly.cap \
        | python3 trace_delay.py > delay_<exp>.csv

How it works (one packet = one row of capshow + its hexdump):
  - in  = card d01, VLAN 3155 (from apt-kitten into casual-lamb)
    out = card d00, VLAN 3154 (from casual-lamb towards smooth-gecko)
  - pktgen writes a sequence number into every packet (bytes 50-53 of the frame, after its
    marker BE 9B E9 55); the firewall does not change it. Same port + same sequence number =
    the same packet. delay = time out - time in, in picoseconds from the DPMI timestamps.
  - Packets are sorted by time first (the raw -grizzly file is not sorted across cards).
  - Runs are separated by pauses (setup between runs); a gap > 0.5 s in the incoming packets
    starts a new run. Run 1, 2, 3 ... are in the same order as the lines of results.csv.
Output: one CSV line per run: run, port, packets in, out, matched, delay in microseconds
(min, p1, median, mean, p99, max). With --packets FILE, every packet's delay is also written.
"""
import re, sys

HDR = re.compile(r"^\[\s*\d+\]:(d\d+):\S+?:(\d+)\.(\d+):.*vlan# (\d+).*UDP: [\d.]+:\d+ --> [\d.]+:(\d+)")
GAP_PS = 500_000_000_000          # 0.5 s between runs
MAX_DELAY_PS = 100_000_000_000    # a match more than 0.1 s apart is not the same packet


def packets(lines):
    """yield (card, vlan, port, time_ps, seq) for each of our packets."""
    cur = None
    for line in lines:
        m = HDR.match(line)
        if m:
            card, sec, frac, vlan, port = m.groups()
            cur = [card, int(vlan), int(port), int(sec) * 10**12 + int(frac[:12].ljust(12, "0")), None]
            continue
        if cur and line.startswith("[0030]"):
            b = line[6:].split("|")[0].split()
            if len(b) >= 6 and b[0] == "E9" and b[1] == "55":       # rest of pktgen's marker BE 9B E9 55
                cur[4] = int("".join(b[2:6]), 16)
                yield tuple(cur)
            cur = None


def pct(v, p):
    return v[min(len(v) - 1, int(p / 100 * len(v)))]


def main():
    out_pk = open(sys.argv[sys.argv.index("--packets") + 1], "w") if "--packets" in sys.argv else None
    if out_pk:
        out_pk.write("run,port,seq,delay_us\n")
    # the raw (-grizzly) file is not sorted by time across cards: sort first, then match
    pk = sorted(packets(sys.stdin), key=lambda x: x[3])
    runs, waiting, last_in = [], {}, None
    for card, vlan, port, t, seq in pk:
        if card == "d01" and vlan == 3155:                     # into the firewall
            if last_in is None or t - last_in > GAP_PS:
                runs.append(dict(port=port, n_in=0, n_out=0, d=[]))
                waiting = {}
            last_in = t
            runs[-1]["n_in"] += 1
            waiting[(port, seq)] = t
        elif card == "d00" and vlan == 3154 and runs:          # out of the firewall
            r = runs[-1]
            r["n_out"] += 1
            t0 = waiting.pop((port, seq), None)
            if t0 is not None and 0 <= t - t0 < MAX_DELAY_PS:
                r["d"].append(t - t0)
                if out_pk:
                    out_pk.write(f"{len(runs)},{port},{seq},{(t - t0) / 1e6:.3f}\n")
    print("run,port,packets_in,packets_out,matched,min_us,p1_us,median_us,mean_us,p99_us,max_us")
    for i, r in enumerate(runs, 1):
        d = sorted(r["d"])
        if d:
            us = lambda x: f"{x / 1e6:.3f}"
            print(f"{i},{r['port']},{r['n_in']},{r['n_out']},{len(d)},{us(d[0])},{us(pct(d, 1))},{us(pct(d, 50))},"
                  f"{us(sum(d) / len(d))},{us(pct(d, 99))},{us(d[-1])}")
        else:
            print(f"{i},{r['port']},{r['n_in']},{r['n_out']},0,,,,,,")
    print(f"# {len(runs)} runs", file=sys.stderr)


if __name__ == "__main__":
    main()
