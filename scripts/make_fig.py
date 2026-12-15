#!/usr/bin/env python3
"""Figures and numbers for the revision after the 14 Dec meeting.
Reads the NTAS packet traces in bench/testbed/ntas (already in the repo).
Usage: python3 make_figs.py <repo>/bench/testbed/ntas <outdir>
"""
import csv, gzip, sys, statistics as st, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

NT, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
COL = {"A": "#1aa37a", "B1": "#f07a2a", "B2": "#2a7de1", "B0": "#9a9a9a"}
NAME = {"A": "A (iptables)", "B1": "B1 (tail calls)", "B2": "B2 (compressed)", "B0": "B0 (no rules)"}
plt.rcParams.update({"font.size": 9, "axes.grid": True, "grid.alpha": .3})


def load(path, skip=1.0):
    rows = []
    with gzip.open(path, "rt") as f:
        for r in csv.DictReader(f):
            rows.append((int(r["seq"]), float(r["t_in_s"]), float(r["t_out_s"]),
                         float(r["delay_us"]), r.get("port", "")))
    t0 = rows[0][1]
    return [r for r in rows if r[1] - t0 >= skip], rows


def stats(d):
    s = sorted(d)
    p = lambda q: s[min(len(s) - 1, int(q * len(s)))]
    return st.mean(d), st.median(d), p(.99)


out = open(os.path.join(OUT, "numbers.txt"), "w")

# ---------- 2 000 pps, 1000 rules: means (overall, fast, slow) ----------
D2K = {"A": 40914, "B1": 40916, "B2": 40917, "B0": 40915}
out.write("2 000 pps, 1000 rules, worst (fast = delay < 200 us)\n")
out.write("cfg  mean  fast_mean  slow_mean  fast_share  median  p99\n")
tr2 = {}
for c, run in D2K.items():
    used, allrows = load(f"{NT}/delay_2k_20261204/steady_{run}_packets.csv.gz")
    tr2[c] = (used, allrows)
    d = [r[3] for r in used]
    f = [x for x in d if x < 200]; s = [x for x in d if x >= 200]
    m, med, p99 = stats(d)
    out.write(f"{c:3s} {m:6.1f} {st.mean(f):9.1f} {st.mean(s):10.1f} {100*len(f)/len(d):9.1f}% {med:7.1f} {p99:6.1f}\n")

# ---------- Figure: raw data (2 000 pps, 1000 rules) ----------
fig, ax = plt.subplots(1, 2, figsize=(9, 3.2))
for c in ["A", "B2"]:
    used, allrows = tr2[c]
    seg = used[:60]
    ax[0].plot([r[0] for r in seg], [r[3] for r in seg], ".-", ms=3, lw=.5, color=COL[c], label=NAME[c])
ax[0].set_xlabel("sequence number"); ax[0].set_ylabel("delay (µs)")
ax[0].set_title("(a) delay of 60 consecutive packets")
ax[0].legend(fontsize=8)
for c in ["A", "B2"]:
    _, allrows = tr2[c]
    t0 = allrows[0][1]
    ax[1].plot([r[1] - t0 for r in allrows], [r[3] for r in allrows], ",", color=COL[c], alpha=.5, label=NAME[c])
ax[1].axvspan(0, 1, color="0.85", zorder=0); ax[1].text(1.3, 1250, "first second\nleft out", fontsize=7, va="top")
ax[1].set_xlabel("arrival time at the firewall (s)"); ax[1].set_ylabel("delay (µs)")
ax[1].set_title("(b) every packet of the whole run")
fig.tight_layout(); fig.savefig(f"{OUT}/raw_trace_2k.pdf"); fig.savefig(f"{OUT}/raw_trace_2k.png", dpi=150); plt.close(fig)

out.write("\nRaw records, A, 2 000 pps, 1000 rules (first 5 used packets)\nseq  t_in_s  t_out_s  delay_us\n")
for r in tr2["A"][0][:5]:
    out.write(f"{r[0]} {r[1]:.9f} {r[2]:.9f} {r[3]:.3f}\n")

# ---------- 30 000 pps, single stream, worst ----------
D30 = {10: {"A": 40877, "B0": 40878, "B1": 40879, "B2": 40880},
       100: {"A": 40881, "B0": 40882, "B1": 40883, "B2": 40884},
       1000: {"A": 40885, "B0": 40886, "B1": 40887, "B2": 40888}}
out.write("\n30 000 pps, single stream, worst position (2 s runs, first second left out, 29 998 packets used)\n")
out.write("rules cfg  mean  median  p99\n")
tr30 = {}
for n, m in D30.items():
    for c in ["A", "B1", "B2", "B0"]:
        used, _ = load(f"{NT}/delay_30k_20261202_recheck/steady_{m[c]}_packets.csv.gz")
        d = [r[3] for r in used]
        mean, med, p99 = stats(d)
        out.write(f"{n:5d} {c:3s} {mean:7.1f} {med:7.1f} {p99:8.1f}\n")
        if n == 1000: tr30[c] = d

fig, ax = plt.subplots(1, 2, figsize=(9, 3.2))
for c in ["B0", "B2", "B1", "A"]:
    d = sorted(tr30[c]); y = [(i + 1) / len(d) for i in range(len(d))]
    for a in ax:
        a.plot(d, y, color=COL[c], label=NAME[c], lw=1.2)
ax[0].set_xlim(0, 700); ax[0].set_title("(a) 0–700 µs")
ax[1].set_xscale("log"); ax[1].set_title("(b) whole range, log scale")
for a in ax:
    a.set_xlabel("delay through the firewall host (µs)"); a.set_ylabel("share of packets with at most this delay")
ax[0].legend(fontsize=8, loc="lower right")
fig.tight_layout(); fig.savefig(f"{OUT}/delay_cdf_30k.pdf"); fig.savefig(f"{OUT}/delay_cdf_30k.png", dpi=150); plt.close(fig)

out.close()
print(open(os.path.join(OUT, "numbers.txt")).read())

# ======== added: CPU time over the 10 runs, share forwarded, mix means ========
import collections
TB = os.path.dirname(NT)
o = open(os.path.join(OUT, "numbers.txt"), "a")
cpu = collections.defaultdict(list)
for r in csv.DictReader(open(f"{TB}/all_20261201_155309_nft/results.csv")):
    if r["pps"] != "30000": continue
    # same definition as scripts/analyze.py: A = netfilter time / packets sent, B = bpf_stats
    if r["config"] == "a":
        v = float(r["nft_ns"]) / float(r["sent"]) if r["nft_ns"] and float(r["sent"]) else None
    else:
        v = float(r["ns_per_pkt"]) if r["ns_per_pkt"] else None
    if v: cpu[(int(r["rules"]), r["config"].upper(), r["position"])].append(v / 1000)
o.write("\nCPU time per packet (us), 10 runs at 30 000 pps: mean, median, min, max\n")
for k in sorted(cpu):
    x = cpu[k]
    o.write(f"{k[0]:5d} {k[1]:3s} {k[2]:7s} {st.mean(x):8.3f} {st.median(x):8.3f} {min(x):8.3f} {max(x):8.3f}\n")

POS = ["best", "middle", "worst", "miss"]
fig, ax = plt.subplots(1, 3, figsize=(10, 3.4), sharey=True)
for i, n in enumerate([10, 100, 1000]):
    for j, p in enumerate(POS):
        for k, c in enumerate(["A", "B1", "B2", "B0"]):
            x = cpu[(n, c, p)]
            pos = j * 5 + k
            b = ax[i].boxplot([x], positions=[pos], widths=.7, patch_artist=True, showfliers=False)
            for part in ("boxes",):
                b[part][0].set(facecolor=COL[c], alpha=.35, edgecolor=COL[c])
            b["medians"][0].set(color="k")
            ax[i].plot([pos] * len(x), x, ".", ms=2.5, color=COL[c])
            ax[i].plot([pos - .35, pos + .35], [st.mean(x)] * 2, color="red", lw=1)
    ax[i].set_xticks([j * 5 + 1.5 for j in range(4)], POS)
    ax[i].set_yscale("log"); ax[i].set_title(f"{n} rules")
ax[0].set_ylabel("CPU time per packet (µs)")
from matplotlib.lines import Line2D
h = [Line2D([], [], color=COL[c], marker="s", ls="", label=NAME[c]) for c in ["A", "B1", "B2", "B0"]]
h += [Line2D([], [], color="k", label="median"), Line2D([], [], color="red", label="mean")]
fig.legend(handles=h, loc="lower center", ncol=6, fontsize=8, frameon=False)
fig.tight_layout(rect=(0, .08, 1, 1))
fig.savefig(f"{OUT}/cpu_runs_distribution.pdf"); fig.savefig(f"{OUT}/cpu_runs_distribution.png", dpi=150); plt.close(fig)

# Figure 4.1 again, in microseconds (mean of the 10 runs, 95 % CI as error bars)
from math import sqrt
T975 = 2.262  # t(0.975, 9)
fig, ax = plt.subplots(1, 4, figsize=(10, 3.0), sharey=True)
for j, p in enumerate(POS):
    for c in ["A", "B1", "B2", "B0"]:
        xs, ys, es = [], [], []
        for n in [10, 100, 1000]:
            x = cpu[(n, c, p)]
            xs.append(n); ys.append(st.mean(x)); es.append(T975 * st.stdev(x) / sqrt(len(x)))
        ax[j].errorbar(xs, ys, yerr=es, marker="o", ms=4, color=COL[c], label=NAME[c], capsize=2)
    ax[j].set_xscale("log"); ax[j].set_yscale("log"); ax[j].set_title(p)
    ax[j].set_xlabel("number of rules"); ax[j].set_xticks([10, 100, 1000], ["10", "100", "1000"])
ax[0].set_ylabel("CPU time per packet (µs)")
h = [Line2D([], [], color=COL[c], marker="o", label=NAME[c]) for c in ["A", "B1", "B2", "B0"]]
fig.legend(handles=h, loc="lower center", ncol=4, fontsize=8, frameon=False)
fig.tight_layout(rect=(0, .1, 1, 1))
fig.savefig(f"{OUT}/fig1_cpu_us.pdf"); fig.savefig(f"{OUT}/fig1_cpu_us.png", dpi=150); plt.close(fig)

tp = collections.defaultdict(list)
for r in csv.DictReader(open(f"{TB}/all_20261201_133736/results.csv")):
    if r["rules"] == "1000":
        tp[(r["position"], int(r["pps"]), r["config"].upper())].append(100 * float(r["fwd"]) / float(r["sent"]))
o.write("\nShare of packets forwarded (%), 1000 rules, 3 runs: mean, median, min, max\n")
for k in sorted(tp):
    x = tp[k]
    o.write(f"{k[0]:7s} {k[1]:6d} {k[2]:3s} {st.mean(x):7.2f} {st.median(x):7.2f} {min(x):7.2f} {max(x):7.2f}\n")

MIX = {"A": 40935, "B1": 40937, "B2": 40939, "B0": 40938}
o.write("\nTraffic mix 15 000 pps, 1000 rules, all forwarded packets (us): mean, median, p99\n")
for c, run in MIX.items():
    used, _ = load(f"{NT}/mix_1000_20261204/steady_{run}_packets.csv.gz")
    d = [r[3] for r in used]
    m, med, p99 = stats(d)
    o.write(f"{c:3s} {m:7.1f} {med:7.1f} {p99:7.1f}\n")
o.close()

# ======== added 15 Dec (2): whole-run views and the mix departures ========
import glob
SER = f"{TB}/checks_20261204/cpu_steady_20261204_2242_series"

def per_second(path, cfg):
    pts = []
    for line in open(path):
        kv = dict(x.split("=") for x in line.split())
        pts.append((int(kv["t"].rstrip("ms")) / 1000, int(kv["run_ns"]), int(kv["run_cnt"]),
                    int(kv["nft_ns"]), int(kv["nft_calls"])))
    out = []
    for a, b in zip(pts, pts[1:]):
        if cfg == "A":
            dn, dc = b[3] - a[3], b[4] - a[4]
        else:
            dn, dc = b[1] - a[1], b[2] - a[2]
        if dc > 0: out.append((b[0], dn / dc / 1000, dc))
    return out

fig, ax = plt.subplots(1, 1, figsize=(9, 3.4))
o = open(os.path.join(OUT, "numbers.txt"), "a")
o.write("\nProcessing time per second (us), 1000 rules, worst, 30 000 pps, first repetition\n")
for c, tag in [("A", "a"), ("B1", "b1"), ("B2", "b2"), ("B0", "b0")]:
    f = sorted(glob.glob(f"{SER}/*_{tag}_worst_1000_30000.txt"))[0]
    s = per_second(f, c)
    ax.plot([x[0] for x in s], [x[1] for x in s], "o-", ms=3, color=COL[c], label=NAME[c])
    full = [x[1] for x in s if x[2] > 25000]
    o.write(f"{c:3s} seconds={len(s)} full={len(full)} mean_full={st.mean(full):.3f} median_full={st.median(full):.3f} "
            f"first={s[0][1]:.3f} (pkts {s[0][2]}) last={s[-1][1]:.3f} (pkts {s[-1][2]})\n")
ax.axvspan(0, 1.1, color="0.85", zorder=0); ax.text(0.55, 0.13, "start\n(partial second)", ha="center", fontsize=7)
ax.set_yscale("log"); ax.set_xlabel("time since the start of the run (s)"); ax.set_ylabel("processing time per packet (µs)")
ax.set_title("each second of a 10 s run, 1000 rules, last rule, 30 000 pps", fontsize=9)
ax.legend(fontsize=8, ncol=4, loc="center right")
fig.tight_layout(); fig.savefig(f"{OUT}/cpu_per_second.pdf"); fig.savefig(f"{OUT}/cpu_per_second.png", dpi=150); plt.close(fig)

# mix: arrivals spread, departures in groups
MIX4 = {"A": 40935, "B1": 40937, "B2": 40939, "B0": 40938}
fig, ax = plt.subplots(1, 2, figsize=(10, 3.4))
o.write("\nMix 15 000 pps: share of packets that follow the previous one within 8 us (one frame = 7.04 us)\n")
for c, run in MIX4.items():
    used, _ = load(f"{NT}/mix_1000_20261204/steady_{run}_packets.csv.gz")
    tin = sorted(r[1] for r in used); tout = sorted(r[2] for r in used)
    gi = [(b - a) * 1e6 for a, b in zip(tin, tin[1:])]; go = [(b - a) * 1e6 for a, b in zip(tout, tout[1:])]
    gs = sorted(go); ax[0].plot(gs, [(i + 1) / len(gs) for i in range(len(gs))], color=COL[c], label=f"{NAME[c]}, leaving")
    if c == "B2":
        gsi = sorted(gi); ax[0].plot(gsi, [(i + 1) / len(gsi) for i in range(len(gsi))], "--", color="k", label="arriving (all configurations alike)")
    o.write(f"{c:3s} arriving {100*sum(1 for x in gi if x < 8)/len(gi):.0f}%  leaving {100*sum(1 for x in go if x < 8)/len(go):.0f}%  median gap leaving {st.median(go):.1f} us\n")
    if c == "B2":
        t0 = used[0][1] + 10.0
        a_ = [(r[1] - t0) * 1e3 for r in used if 0 <= r[1] - t0 < 0.002]
        d_ = [(r[2] - t0) * 1e3 for r in used if 0 <= r[2] - t0 < 0.002]
        ax[1].eventplot([d_, a_], lineoffsets=[0, 1], linelengths=.7, colors=["k", COL["B2"]])
        ax[1].set_yticks([0, 1], ["leaving", "arriving"]); ax[1].set_xlabel("time (ms), 2 ms of the B2 run")
        ax[1].set_title("B2: packets arrive spread out and leave in groups", fontsize=9)
ax[0].axvline(7.04, color="0.5", lw=.8, ls=":"); ax[0].text(7.6, 0.05, "one frame\n7.04 µs", fontsize=7)
ax[0].set_xscale("log"); ax[0].set_xlim(3, 2000)
ax[0].set_xlabel("time to the previous packet (µs)"); ax[0].set_ylabel("share of packets")
ax[0].set_title("time between consecutive packets", fontsize=9); ax[0].legend(fontsize=6.5, loc="lower right")
fig.tight_layout(); fig.savefig(f"{OUT}/mix15k_departures.pdf"); fig.savefig(f"{OUT}/mix15k_departures.png", dpi=150); plt.close(fig)

o.write("\nIMIX 2 000 pps, 1000 rules, worst, mean / median / p99 (us)\n")
for c, run in [("A", 40941), ("B2", 40942)]:
    used, _ = load(f"{NT}/imix_2k_20261205/steady_{run}_packets.csv.gz")
    m, med, p99 = stats([r[3] for r in used]); o.write(f"{c:3s} {m:.1f} {med:.1f} {p99:.1f}\n")
o.close()
