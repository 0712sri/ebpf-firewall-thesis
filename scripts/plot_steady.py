#!/usr/bin/env python3
"""scripts/plot_steady.py - plots of trace_steady.py's output (laptop, needs matplotlib).

One experiment:   python3 scripts/plot_steady.py steady_40890
  -> steady_40890.png, four panels:
     a) delay against sequence number, first 400 packets after the first second (the sawtooth)
     b) delay against arrival time, the whole run (trend? = steady state)
     c) median and 99 % delay per window
     d) packets in and out per window

Distributions:    python3 scripts/plot_steady.py --cdf "10 rules" steady_40903:A steady_40907:B0 ... \
                                                    --cdf "1000 rules" steady_40914:A ... [--out delay_cdf.png]
     a run can be narrowed to one stream of a traffic mix: steady_40950@9900:"A worst"
  -> one panel per --cdf group: the CDF of the per-packet delay of each run in it (reads
     <prefix>_packets.csv or <prefix>_packets.csv.gz), with the median, 99 % and mean in the legend

Rate sweep:       python3 scripts/plot_steady.py --sweep steady_40890 steady_40891 ... [--ntas ntas_v2.csv]
  -> rate_sweep.png: median/99 % delay, back-to-back departures and burst length against the
     sending rate; with --ntas also NIC interrupts per packet (irqs / in_pkts of the runs at that rate)
"""
import argparse, csv, gzip, os, statistics as st
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

INK, MUTED, GRID = "#1f2328", "#6e7781", "#d0d7de"
C_MED, C_P99, C_IN, C_OUT = "#2f6fb0", "#c2571a", "#2f6fb0", "#8250df"
plt.rcParams.update({"font.size": 9, "axes.edgecolor": GRID, "axes.labelcolor": INK, "xtick.color": MUTED,
                     "ytick.color": MUTED, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
                     "axes.spines.top": False, "axes.spines.right": False})


def rows(path):
    """a CSV as a list of dicts; reads path.gz when only the compressed file is there."""
    fh = open(path) if os.path.exists(path) or not os.path.exists(path + ".gz") else gzip.open(path + ".gz", "rt")
    return list(csv.DictReader(fh))


def packets(prefix, skip=0.0, port=None):
    """per-packet delays of a run, leaving out the first <skip> seconds (start-up transient);
    with port, only the packets to that destination port (one stream of a traffic mix)."""
    f = f"{prefix}_packets.csv"
    fh = open(f) if os.path.exists(f) else gzip.open(f + ".gz", "rt")
    return [float(r["delay_us"]) for r in csv.DictReader(fh)
            if float(r["t_in_s"]) >= skip and (port is None or r.get("port") == str(port))]


CONFIG_COLOR = {"A": "#c2571a", "B0": "#8c959f", "B1": "#8250df", "B2": "#2f6fb0",
                "best": "#2f6fb0", "middle": "#8250df", "worst": "#c2571a", "miss": "#8c959f"}


def cdf(groups, out, skip, xmax_user=None):
    fig, ax = plt.subplots(1, len(groups), figsize=(4.4 * len(groups), 3.8), sharey=True, sharex=True, squeeze=False)
    xmax = 0.0
    for a, (title, runs) in zip(ax[0], groups):
        for spec in runs:
            prefix, label = spec.split(":", 1) if ":" in spec else (spec, spec)
            prefix, port = prefix.split("@", 1) if "@" in prefix else (prefix, None)
            d = sorted(packets(prefix, skip, port))
            n = len(d)
            med, p99, mean = d[n // 2], d[min(n - 1, int(0.99 * n))], st.mean(d)
            xmax = max(xmax, d[min(n - 1, int(0.999 * n))])          # same x axis for all panels, up to 99.9 %
            a.plot(d, [(i + 1) / n for i in range(n)], lw=1.8, color=CONFIG_COLOR.get(label.split()[0]),
                   label=f"{label}: median {med:.0f}, 99 % {p99:.0f}, mean {mean:.0f}")
        a.set(title=title, xlabel="delay through casual-lamb (\u00b5s)", ylim=(0, 1.0))
        a.legend(frameon=False, fontsize=7.5, loc="lower right")
    ax[0][0].set_xlim(0, xmax_user or xmax * 1.1)
    ax[0][0].set_ylabel("share of packets with at most this delay")
    if skip:
        fig.text(0.995, 0.005, f"first {skip:g} s of each run left out (start-up transient)", ha="right", va="bottom",
                 fontsize=7, color=MUTED)
    fig.tight_layout(rect=(0, 0.04 if skip else 0, 1, 1))
    fig.savefig(out, dpi=150)
    print(f"-> {out}")


def one(prefix):
    P = [r for r in rows(f"{prefix}_packets.csv") if r["run"] == "1"]
    W = [r for r in rows(f"{prefix}_windows.csv") if r["run"] == "1"]
    S = rows(f"{prefix}_summary.csv")[0]
    fig, ax = plt.subplots(2, 2, figsize=(11, 6.5))
    fig.suptitle(f"{prefix}: {float(S['rate_in_pps']):.0f} pps, median {float(S['median_us']):.0f} µs, "
                 f"99 % {float(S['p99_us']):.0f} µs, steady: {'yes' if S['steady'] == 'True' else 'no'} "
                 f"({S['reason']})", fontsize=10, color=INK)

    a = ax[0][0]
    z = [r for r in P if float(r["t_in_s"]) >= 1.0][:400]
    a.plot([int(r["seq"]) for r in z], [float(r["delay_us"]) for r in z], color=C_MED, lw=1.2, marker="o", ms=2.5)
    a.set(title="a) Delay per packet (400 packets after the first second)", xlabel="sequence number", ylabel="delay (µs)")

    a = ax[0][1]
    step = max(1, len(P) // 20000)                       # at most ~20 000 dots
    a.scatter([float(r["t_in_s"]) for r in P[::step]], [float(r["delay_us"]) for r in P[::step]], s=1, color=C_MED, alpha=0.4, lw=0)
    a.set(title="b) Delay against arrival time (whole run)", xlabel="arrival time (s)", ylabel="delay (µs)")

    a = ax[1][0]
    t = [float(w["t_start_s"]) for w in W if w["median_us"]]
    a.plot(t, [float(w["median_us"]) for w in W if w["median_us"]], color=C_MED, lw=2, marker="o", ms=4, label="median")
    a.plot(t, [float(w["p99_us"]) for w in W if w["p99_us"]], color=C_P99, lw=2, marker="o", ms=4, label="99 %")
    a.set(title="c) Delay per window", xlabel="window start (s)", ylabel="delay (µs)", ylim=(0, None))
    a.legend(frameon=False)

    a = ax[1][1]
    t = [float(w["t_start_s"]) for w in W]
    width = 0.35 * (t[1] - t[0] if len(t) > 1 else 1)
    a.bar([x - width / 2 for x in t], [int(w["packets_in"]) for w in W], width=width, color=C_IN, label="in")
    a.bar([x + width / 2 for x in t], [int(w["packets_out"]) for w in W], width=width, color=C_OUT, label="out")
    top = max([int(w["packets_in"]) for w in W] + [int(w["packets_out"]) for w in W] + [1])
    a.set(title="d) Packets in and out per window", xlabel="window start (s)", ylabel="packets", ylim=(0, top * 1.25))
    a.legend(frameon=False, ncol=2, loc="upper center")

    fig.tight_layout()
    fig.savefig(f"{prefix}.png", dpi=150)
    print(f"-> {prefix}.png")


def sweep(prefixes, ntas):
    S = sorted((rows(f"{p}_summary.csv")[0] for p in prefixes), key=lambda s: float(s["rate_in_pps"]))
    rate = [float(s["rate_in_pps"]) / 1000 for s in S]
    panels = 4 if ntas else 3
    fig, ax = plt.subplots(1, panels, figsize=(3.6 * panels, 3.4))
    a = ax[0]
    a.plot(rate, [float(s["median_us"]) for s in S], color=C_MED, lw=2, marker="o", ms=5, label="median")
    a.plot(rate, [float(s["p99_us"]) for s in S], color=C_P99, lw=2, marker="o", ms=5, label="99 %")
    a.set(title="Delay", xlabel="sending rate (k pps)", ylabel="µs", ylim=(0, None)); a.legend(frameon=False)
    a = ax[1]
    a.plot(rate, [float(s["back_to_back_pct"]) for s in S], color=C_MED, lw=2, marker="o", ms=5)
    a.set(title="Back-to-back departures", xlabel="sending rate (k pps)", ylabel="% of departures", ylim=(0, 100))
    a = ax[2]
    a.plot(rate, [float(s["burst_mean_pkts"]) for s in S], color=C_MED, lw=2, marker="o", ms=5)
    a.set(title="Mean burst length", xlabel="sending rate (k pps)", ylabel="packets", ylim=(0, None))
    if ntas:
        R = [r for r in rows(ntas) if r.get("irqs") and int(r.get("in_pkts") or 0) > 0]
        by = {}
        for r in R:
            by.setdefault(int(r["pps"]), []).append(int(r["irqs"]) / int(r["in_pkts"]))
        x = sorted(by)
        a = ax[3]
        a.plot([k / 1000 for k in x], [st.mean(by[k]) for k in x], color=C_MED, lw=2, marker="o", ms=5)
        a.axhline(1, color=MUTED, lw=1, ls="--")
        a.set(title="NIC interrupts per packet", xlabel="sending rate (k pps)", ylabel="interrupts / packet", ylim=(0, None))
    fig.tight_layout()
    fig.savefig("rate_sweep.png", dpi=150)
    print("-> rate_sweep.png")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("prefix", nargs="*", help="output prefix(es) of trace_steady.py")
    ap.add_argument("--sweep", action="store_true", help="one rate-sweep figure from several experiments")
    ap.add_argument("--ntas", help="ntas_v2.csv, for interrupts per packet in the rate sweep")
    ap.add_argument("--cdf", nargs="+", action="append", metavar=("TITLE", "PREFIX:LABEL"),
                    help="one CDF panel: a title, then the runs as prefix:label (label starts with A/B0/B1/B2)")
    ap.add_argument("--out", default="delay_cdf.png", help="output file of --cdf")
    ap.add_argument("--skip", type=float, default=1.0, help="--cdf: seconds at the start left out (default 1, 0 = none)")
    ap.add_argument("--xmax", type=float, help="--cdf: right end of the x axis in us (default: the 99.9 %% of all runs)")
    a, rest = ap.parse_known_args()
    if a.cdf:
        cdf([(g[0], g[1:]) for g in a.cdf], a.out, a.skip, a.xmax)
    elif a.sweep:
        sweep(a.prefix, a.ntas)
    else:
        for p in a.prefix:
            one(p)
