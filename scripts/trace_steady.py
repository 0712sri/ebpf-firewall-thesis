#!/usr/bin/env python3
"""scripts/trace_steady.py - steady state, bursts and per-packet delay from an NTAS trace.

Runs on the bastion (Python 3, standard library only), next to trace_delay.py, reading
capshow's output exactly like trace_delay.py does:

    capshow -x -a --ip.src 10.35.5.203 --ip.dst 10.35.4.4 /mnt/LONTAS/traces/<exp>/trace-<exp>-1-grizzly.cap \\
        | python3 trace_steady.py --out steady_<exp>

Writes four CSV files (plot them with plot_steady.py on the laptop):
  steady_<exp>_packets.csv   one line per matched packet: seq, arrival and departure time
                             (s from the first arrival), delay, gap to the previous arrival / departure
  steady_<exp>_windows.csv   one line per time window (default 1 s): packets in, out, matched,
                             delay percentiles, share of back-to-back departures
  steady_<exp>_summary.csv   one line per run: counts, delay distribution, burstiness and
                             the steady-state verdict (with the numbers it is based on)
  steady_<exp>_ports.csv     one line per run and destination port: the delay per stream of a
                             traffic mix (fwexp.sh ... mix); one line for a single stream
and prints the summary.

Filter first, then match (Patrik, 4 Dec): a packet only counts if it is IPv4/UDP from the
expected sender (--src, --sport) to the expected receiver (--dst) on one of our destination
ports (--ports). Only then is pktgen's sequence number read (bytes 50-53, after its marker
BE 9B E9 55). The summary also counts reordered packets: per stream, a packet that leaves after
one with a higher sequence number. in = card d01 / VLAN 3155,
out = card d00 / VLAN 3154; same port + same sequence number = same packet.

Steady state (per run). The delay distribution can have several modes (e.g. CPU awake / asleep),
so a single number such as the median of a window can jump between modes without anything
changing; the test therefore compares whole distributions:
  - flow balance: in every window but the last, packets out = packets in, within max(2, 0.5 %)
  - same distribution: the delays of the first and the second half of the run differ by a
    Kolmogorov-Smirnov distance below 0.05 (largest gap between the two CDFs)
  - no drift: the linear trend of the delay over the whole run is below max(10 us, 5 % of the median)
  - the first window is reported as a start-up transient when its distribution differs from the
    rest by a KS distance above 0.10
The spread of the window medians is still reported (window_median_max_dev_pct), for information.

Start-up transient: the delay statistics and the steady-state test leave out the first --skip
seconds of each run (default 1 s; skip_s and packets_used are in the summary). The packets and
windows files keep every packet, so the transient can still be shown and checked.
"""
import argparse, re, statistics as st, sys

HDR = re.compile(r"^\[\s*\d+\]:(d\d+):\S+?:(\d+)\.(\d+):.*vlan# (\d+).*"
                 r"UDP: ([\d.]+):(\d+) --> ([\d.]+):(\d+)")
GAP_PS = 500_000_000_000          # a pause > 0.5 s in the arrivals starts a new run
MAX_DELAY_PS = 100_000_000_000    # a match more than 0.1 s apart is not the same packet
B2B_US = 10.0                     # departure gap below this = back to back (line rate is 7.04 us)


def packets(lines, src, sport, dst, ports):
    """yield (card, vlan, port, time_ps, seq) for every packet of our flow: IPv4/UDP from src:sport
    to dst on one of our destination ports (anything else on the link is ignored)."""
    cur = None
    for line in lines:
        m = HDR.match(line)
        if m:
            card, sec, frac, vlan, s_ip, s_port, d_ip, d_port = m.groups()
            ours = s_ip == src and int(s_port) == sport and d_ip == dst and int(d_port) in ports
            cur = [card, int(vlan), int(d_port), int(sec) * 10**12 + int(frac[:12].ljust(12, "0")), None] if ours else None
            continue
        if cur and line.startswith("[0030]"):
            b = line[6:].split("|")[0].split()
            if len(b) >= 6 and b[0] == "E9" and b[1] == "55":       # rest of pktgen's marker BE 9B E9 55
                cur[4] = int("".join(b[2:6]), 16)
                yield tuple(cur)
            cur = None


def pct(v, p):
    """p-th percentile of a sorted list (nearest rank)."""
    return v[min(len(v) - 1, int(p / 100 * len(v)))] if v else None


def ks(a, b):
    """Kolmogorov-Smirnov distance: the largest gap between the CDFs of two samples."""
    a, b = sorted(a), sorted(b)
    i = j = 0; d = 0.0
    while i < len(a) and j < len(b):
        x = min(a[i], b[j])
        while i < len(a) and a[i] <= x: i += 1
        while j < len(b) and b[j] <= x: j += 1
        d = max(d, abs(i / len(a) - j / len(b)))
    return d


def f(x, nd=3):
    return "" if x is None else f"{x:.{nd}f}"


def split_runs(pk):
    runs = []
    last_in = None
    for card, vlan, port, t, seq in pk:
        if card == "d01" and vlan == 3155:
            if last_in is None or t - last_in > GAP_PS:
                runs.append(dict(port=port, ins=[], outs=[]))
            last_in = t
            runs[-1]["ins"].append((t, port, seq))
        elif card == "d00" and vlan == 3154 and runs:
            runs[-1]["outs"].append((t, port, seq))
    return runs


def analyse(run, win_s, skip_s):
    ins, outs = run["ins"], run["outs"]
    t0 = ins[0][0]
    t_in = {(p, s): t for t, p, s in ins}
    rows = []                                     # matched packets, in departure order
    prev_out = None
    for t, p, s in outs:
        ti = t_in.get((p, s))
        if ti is None or not 0 <= t - ti < MAX_DELAY_PS:
            continue
        gap_out = None if prev_out is None else (t - prev_out) / 1e6
        prev_out = t
        rows.append(dict(port=p, seq=s, t_in=(ti - t0) / 1e12, t_out=(t - t0) / 1e12, delay=(t - ti) / 1e6, gap_out=gap_out))
    gap_in = {}
    for (ta, pa, sa), (tb, pb, sb) in zip(ins, ins[1:]):
        gap_in[(pb, sb)] = (tb - ta) / 1e6
    for r in rows:
        r["gap_in"] = gap_in.get((r["port"], r["seq"]))

    # windows by arrival time (in, matched, delays) and by departure time (out)
    n_win = int(((ins[-1][0] - t0) / 1e12) // win_s) + 1
    W = [dict(n_in=0, n_out=0, d=[], b2b=0, gaps=0) for _ in range(n_win)]
    # flow balance only for the ports that leave casual-lamb: a port the firewall drops by design
    # (miss in a traffic mix) has no packets out and is not a loss
    out_ports = {r["port"] for r in rows}
    for t, p, _ in ins:
        if p in out_ports:
            W[min(n_win - 1, int((t - t0) / 1e12 // win_s))]["n_in"] += 1
    for t, _, _ in outs:
        k = int((t - t0) / 1e12 // win_s)
        if 0 <= k < n_win:
            W[k]["n_out"] += 1
    for r in rows:
        w = W[min(n_win - 1, int(r["t_in"] // win_s))]
        w["d"].append(r["delay"])
        if r["gap_out"] is not None:
            w["gaps"] += 1
            w["b2b"] += r["gap_out"] < B2B_US
    for w in W:
        w["d"].sort()

    # reordering (Patrik: print the sequence numbers, they should come out in order): per stream,
    # a departure whose sequence number is lower than one that already left was overtaken
    reordered, top = 0, {}
    for r in rows:                                  # rows are in departure order
        if r["seq"] < top.get(r["port"], -1):
            reordered += 1
        top[r["port"]] = max(top.get(r["port"], -1), r["seq"])

    # the statistics use the packets after the start-up transient (--skip, default the first 1 s);
    # the packets and windows files keep everything, so the transient stays visible
    use = [r for r in rows if r["t_in"] >= skip_s]
    n_in_used = sum(1 for t, p, _ in ins if (t - t0) / 1e12 >= skip_s and p in out_ports)
    d = sorted(r["delay"] for r in use)
    med = pct(d, 50)
    gaps_out = [r["gap_out"] for r in use if r["gap_out"] is not None]
    gaps_in = [r["gap_in"] for r in use if r["gap_in"] is not None]
    b2b_share = sum(g < B2B_US for g in gaps_out) / len(gaps_out) if gaps_out else None
    # burst = run of back-to-back departures; length = packets in it
    bursts, cur = [], 1
    for g in gaps_out:
        if g < B2B_US:
            cur += 1
        else:
            bursts.append(cur); cur = 1
    bursts.append(cur)

    # steady state: flow balance per window, same distribution in both halves, no drift
    last_partial = len(W) > 1 and W[-1]["n_in"] < 0.5 * max(w["n_in"] for w in W)   # last window only partly filled
    body_idx = [i for i in range(1, len(W) - (1 if last_partial else 0)) if W[i]["d"] and W[i]["n_in"] >= 10]
    # the last window never counts: packets still in flight when the capture ends cannot be seen
    # leaving (the NTAS capture can also stop a little before the run does)
    count_bad = [i for i in range(len(W) - 1)
                 if W[i]["n_in"] >= 10 and abs(W[i]["n_out"] - W[i]["n_in"]) > max(2, 0.005 * W[i]["n_in"])]
    wmed = [pct(W[i]["d"], 50) for i in body_idx]
    body_med = st.median(wmed) if wmed else None
    dev = max(abs(m - body_med) / body_med for m in wmed) * 100 if wmed and body_med else None
    all_arrival = [r["delay"] for r in sorted(rows, key=lambda r: r["t_in"])]
    t_first = sum(1 for r in rows if r["t_in"] < win_s)
    ks_first = ks(all_arrival[:t_first], all_arrival[t_first:]) if t_first >= 50 and len(all_arrival) - t_first >= 50 else None
    by_arrival = [r["delay"] for r in sorted(use, key=lambda r: r["t_in"])]
    h = len(by_arrival) // 2
    ks_halves = ks(by_arrival[:h], by_arrival[h:]) if h >= 50 else None
    drift = None
    if len(use) >= 100:
        ts = [r["t_in"] for r in use]; xs = [r["delay"] for r in use]
        mt, mx = st.mean(ts), st.mean(xs)
        sxx = sum((t - mt) ** 2 for t in ts)
        if sxx > 0:
            drift = sum((t - mt) * (x - mx) for t, x in zip(ts, xs)) / sxx * (max(ts) - min(ts))   # us over the run
    drift_lim = max(10.0, 0.05 * med) if med else 10.0
    transient = ks_first is not None and ks_first > 0.10
    reasons = []
    if ks_halves is None: reasons.append("too few packets")
    if count_bad: reasons.append(f"out != in in windows {count_bad}")
    if ks_halves is not None and ks_halves > 0.05: reasons.append(f"halves differ (KS {ks_halves:.3f})")
    if drift is not None and abs(drift) > drift_lim: reasons.append(f"delay drifts {drift:+.0f} us over the run")
    steady = not reasons

    summary = dict(port=run["port"], packets_in=len(ins), packets_out=len(outs), matched=len(rows),
                   lost=sum(1 for _, p, _ in ins if p in out_ports) - len(rows),
                   dropped_by_rule=sum(1 for _, p, _ in ins if p not in out_ports),
                   duration_s=(ins[-1][0] - t0) / 1e12,
                   skip_s=skip_s, packets_used=len(use), lost_used=n_in_used - len(use),
                   rate_in_pps=(len(ins) - 1) / ((ins[-1][0] - t0) / 1e12) if len(ins) > 1 else None,
                   min_us=pct(d, 0), p1_us=pct(d, 1), p10_us=pct(d, 10), p25_us=pct(d, 25), median_us=med,
                   p75_us=pct(d, 75), p90_us=pct(d, 90), p99_us=pct(d, 99), max_us=d[-1] if d else None,
                   mean_us=st.mean(d) if d else None,
                   gap_in_median_us=st.median(gaps_in) if gaps_in else None,
                   gap_out_median_us=st.median(gaps_out) if gaps_out else None,
                   back_to_back_pct=None if b2b_share is None else 100 * b2b_share,
                   burst_mean_pkts=st.mean(bursts), burst_max_pkts=max(bursts),
                   reordered=reordered,
                   windows=len(W), ks_halves=ks_halves, drift_us=drift, ks_first_window=ks_first,
                   window_median_max_dev_pct=dev,
                   transient_first_window=bool(transient), steady=steady,
                   reason="; ".join(reasons) or "ok")
    # per destination port (a traffic mix has several): the same statistics after the skip
    ports = []
    for port in sorted({p for _, p, _ in ins}):
        dp = sorted(r["delay"] for r in use if r["port"] == port)
        n_in_p = sum(1 for t, pp, _ in ins if pp == port and (t - t0) / 1e12 >= skip_s)
        ports.append(dict(port=port, packets_in=n_in_p, matched=len(dp), lost=n_in_p - len(dp),
                          p1_us=pct(dp, 1), median_us=pct(dp, 50), p99_us=pct(dp, 99),
                          mean_us=st.mean(dp) if dp else None))
    return rows, W, summary, ports


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True, help="prefix of the output files, e.g. steady_40890")
    ap.add_argument("--window", type=float, default=1.0, help="window length in seconds (default 1)")
    ap.add_argument("--skip", type=float, default=1.0,
                    help="seconds at the start left out of the statistics: the start-up transient (default 1, 0 = none)")
    ap.add_argument("--src", default="10.35.5.203"); ap.add_argument("--sport", type=int, default=40000)
    ap.add_argument("--dst", default="10.35.4.4")
    ap.add_argument("--ports", default="80,5500,9900,9999", help="destination ports that count (default: the four positions)")
    a = ap.parse_args()

    ports = {int(p) for p in a.ports.split(",")}
    pk = sorted(packets(sys.stdin, a.src, a.sport, a.dst, ports), key=lambda x: x[3])
    runs = split_runs(pk)
    if not runs:
        sys.exit("no packets of the flow found (check --src/--sport/--dst and the capshow filter)")

    fp = open(f"{a.out}_packets.csv", "w")
    fw = open(f"{a.out}_windows.csv", "w")
    fs = open(f"{a.out}_summary.csv", "w")
    fpp = open(f"{a.out}_ports.csv", "w")
    fp.write("run,seq,t_in_s,t_out_s,delay_us,gap_in_us,gap_out_us,port\n")
    fpp.write("run,port,packets_in,matched,lost,p1_us,median_us,p99_us,mean_us\n")
    fw.write("run,window,t_start_s,packets_in,packets_out,matched,median_us,p1_us,p99_us,back_to_back_pct\n")
    cols = None
    for i, run in enumerate(runs, 1):
        rows, W, s, P = analyse(run, a.window, a.skip)
        for r in rows:
            fp.write(f"{i},{r['seq']},{r['t_in']:.9f},{r['t_out']:.9f},{r['delay']:.3f},{f(r['gap_in'])},{f(r['gap_out'])},{r['port']}\n")
        for q in P:
            fpp.write(f"{i},{q['port']},{q['packets_in']},{q['matched']},{q['lost']},{f(q['p1_us'])},{f(q['median_us'])},"
                      f"{f(q['p99_us'])},{f(q['mean_us'])}\n")
        for k, w in enumerate(W):
            fw.write(f"{i},{k},{k * a.window:.1f},{w['n_in']},{w['n_out']},{len(w['d'])},{f(pct(w['d'], 50))},"
                     f"{f(pct(w['d'], 1))},{f(pct(w['d'], 99))},{f(100 * w['b2b'] / w['gaps'] if w['gaps'] else None, 1)}\n")
        if cols is None:
            cols = list(s)
            fs.write("run," + ",".join(cols) + "\n")
        fs.write(f"{i}," + ",".join(f(v) if isinstance(v, float) else str(v) for v in s.values()) + "\n")
        print(f"run {i}: port {s['port']}, {s['packets_in']} in, {s['matched']} matched, {s['rate_in_pps']:.0f} pps | "
              f"delay median {s['median_us']:.1f} us, p99 {s['p99_us']:.1f} us | "
              f"back-to-back {s['back_to_back_pct']:.0f} %, bursts {s['burst_mean_pkts']:.1f} pkts on average, "
              f"{s['reordered']} reordered | "
              f"steady: {'YES' if s['steady'] else 'NO'} ({s['reason']})"
              f"{f' [first {a.skip:g} s left out]' if a.skip else ''}"
              f"{', first window is a transient' if s['transient_first_window'] else ''}")
        if len(P) > 1:
            for q in P:
                print(f"   port {q['port']}: {q['packets_in']} in, {q['lost']} not out"
                      f"{' (dropped by the firewall)' if q['matched'] == 0 else ''} | "
                      + (f"delay median {q['median_us']:.1f} us, p99 {q['p99_us']:.1f} us, mean {q['mean_us']:.1f} us"
                         if q['matched'] else "no delay"))
    for fh in (fp, fw, fs, fpp):
        fh.close()
    print(f"-> {a.out}_packets.csv, {a.out}_windows.csv, {a.out}_summary.csv, {a.out}_ports.csv", file=sys.stderr)


if __name__ == "__main__":
    main()

