#!/usr/bin/env python3
"""scripts/stability_check.py - is the whole run stable, and did pktgen send what we asked?

Reads the per-packet files that trace_steady.py writes (steady_<exp>_packets.csv[.gz]) and
answers three questions for each run, over the WHOLE run (not only the halves):

  1. What did pktgen really send?  Gaps between packets entering casual-lamb (card d01):
     mean, spread, share within +-10 % of the asked gap, pauses (> 1 ms) and catch-up
     bursts (< 100 us).
  2. Is the packet rate stable at every time scale?  Packets in and out counted in windows
     of 1 ms, 10 ms, 100 ms and 1 s (the same idea as DPMI's bitrate tool: rate per
     sampling interval); mean and coefficient of variation (CV = sd / mean).
  3. Is the delay stable second by second?  Per 1 s window: mean, median, 99th percentile,
     and the share of fast packets (< 200 us).

The first --skip seconds (default 1, the start-up transient) and the last, partly filled
second are left out of 2 and 3. Dropped-by-rule packets (no t_out) count as in, not out.

Usage (laptop, in the repo):
  python3 scripts/stability_check.py bench/testbed/ntas/delay_2k_20261204/steady_4091[4-7]_packets.csv.gz \
      --out bench/testbed/ntas/stability_2k --label 40914=A 40915=B0 40916=B1 40917=B2
Writes <out>_pktgen.csv, <out>_rates.csv, <out>_seconds.csv and <out>.png.
"""
import argparse, csv, gzip, math, os, re, statistics as st

def load(path):
    op = gzip.open if path.endswith(".gz") else open
    tin, tout, d = [], [], []
    with op(path, "rt") as f:
        r = csv.DictReader(f)
        for row in r:
            ti = float(row["t_in_s"]); tin.append(ti)
            if row["t_out_s"]:
                tout.append(float(row["t_out_s"])); d.append((ti, float(row["delay_us"])))
    tin.sort(); tout.sort()
    return tin, tout, d

def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--skip", type=float, default=1.0)
    ap.add_argument("--fast", type=float, default=200.0, help="fast-mode threshold in us")
    ap.add_argument("--label", nargs="*", default=[], help="exp=name, e.g. 40914=A")
    a = ap.parse_args()
    names = dict(x.split("=", 1) for x in a.label)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    P, R, S = [], [], []
    series = {}
    for path in a.files:
        exp = re.search(r"steady_(\d+)", path).group(1)
        name = names.get(exp, exp)
        tin, tout, d = load(path)
        T = tin[-1]
        # 1. what pktgen sent (gaps at the firewall's input)
        g = [(tin[i] - tin[i - 1]) * 1e6 for i in range(1, len(tin))]
        m = st.mean(g)
        P.append(dict(exp=exp, name=name, packets_in=len(tin), duration_s=round(T, 3),
                      rate_pps=round(len(tin) / T, 2), gap_mean_us=round(m, 3),
                      gap_sd_us=round(st.stdev(g), 3), gap_p1_us=round(pct(g, .01), 2),
                      gap_p99_us=round(pct(g, .99), 2),
                      within_10pct=round(100 * sum(1 for x in g if abs(x - m) <= 0.1 * m) / len(g), 2),
                      pauses_over_1ms=sum(1 for x in g if x > 1000),
                      longest_pause_ms=round(max(g) / 1000, 2),
                      burst_gaps_under_100us=sum(1 for x in g if x < 100)))
        # 2. rate per sampling interval, in and out
        last = math.floor(T)                                   # leave the partly filled last second out
        for iv in (0.001, 0.01, 0.1, 1.0):
            n = int(round((last - a.skip) / iv))
            ci, co = [0] * n, [0] * n
            for t in tin:
                k = math.floor((t - a.skip) / iv)
                if 0 <= k < n: ci[k] += 1
            for t in tout:
                k = math.floor((t - a.skip) / iv)
                if 0 <= k < n: co[k] += 1
            ri = [c / iv for c in ci]; ro = [c / iv for c in co]
            R.append(dict(exp=exp, name=name, interval_s=iv, windows=n,
                          in_mean_pps=round(st.mean(ri), 1), in_cv_pct=round(100 * st.pstdev(ri) / st.mean(ri), 2),
                          out_mean_pps=round(st.mean(ro), 1), out_cv_pct=round(100 * st.pstdev(ro) / st.mean(ro), 2)))
        # 3. delay per second
        W = {}
        for ti, x in d:
            if a.skip <= ti < last: W.setdefault(math.floor(ti), []).append(x)
        rows = []
        for s in sorted(W):
            w = W[s]
            rows.append(dict(exp=exp, name=name, second=s, packets=len(w), mean_us=round(st.mean(w), 2),
                             median_us=round(st.median(w), 2), p99_us=round(pct(w, .99), 2),
                             fast_share_pct=round(100 * sum(1 for x in w if x < a.fast) / len(w), 2)))
        S += rows
        series[name] = rows
    for suffix, data in (("pktgen", P), ("rates", R), ("seconds", S)):
        with open(f"{a.out}_{suffix}.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0])); w.writeheader(); w.writerows(data)
    # print a short summary
    for p in P:
        print(f"{p['name']:>4} ({p['exp']}): {p['rate_pps']} pps, gap {p['gap_mean_us']} us, "
              f"{p['within_10pct']} % within 10 %, {p['pauses_over_1ms']} pauses > 1 ms (longest {p['longest_pause_ms']} ms)")
    for name, rows in series.items():
        mean = [r["mean_us"] for r in rows]; p99 = [r["p99_us"] for r in rows]
        print(f"{name:>4}: per-second mean {min(mean)}..{max(mean)} us (CV {100 * st.pstdev(mean) / st.mean(mean):.1f} %), "
              f"p99 {min(p99)}..{max(p99)} us, {len(rows)} s")
    # figure: per-second mean and p99 over the run, one line per run
    try:
        import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib missing: no figure"); return
    colors = ["#C2571A", "#8A8F98", "#7B4FE0", "#2A6CB3", "#2E8B57", "#B8860B"]
    fig, ax = plt.subplots(1, 3, figsize=(15, 4.2))
    for i, (name, rows) in enumerate(series.items()):
        c = colors[i % len(colors)]
        x = [r["second"] for r in rows]
        ax[0].plot(x, [r["mean_us"] for r in rows], color=c, lw=2, label=name)
        ax[1].plot(x, [r["p99_us"] for r in rows], color=c, lw=2, label=name)
        ax[2].plot(x, [r["fast_share_pct"] for r in rows], color=c, lw=2, label=name)
    for axis, title, unit in zip(ax, ("mean delay per second", "99th percentile per second",
                                      f"share of fast packets (< {a.fast:.0f} us)"), ("us", "us", "%")):
        axis.set_title(title); axis.set_xlabel("time in run (s)"); axis.set_ylabel(unit)
        axis.grid(color="#dddddd", lw=0.8); axis.set_ylim(bottom=0)
        for sp in ("top", "right"): axis.spines[sp].set_visible(False)
    ax[0].legend(frameon=False)
    fig.text(0.99, 0.01, f"first {a.skip:g} s left out (start-up transient)", ha="right", fontsize=8, color="#777777")
    fig.tight_layout(); fig.savefig(f"{a.out}.png", dpi=150)
    print(f"-> {a.out}_pktgen.csv, _rates.csv, _seconds.csv, .png")

if __name__ == "__main__":
    main()
