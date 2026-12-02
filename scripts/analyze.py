#!/usr/bin/env python3
"""scripts/analyze.py - results.csv files -> thesis tables and figures.

Runs on the laptop, after the result folders are copied into bench/testbed/.

Usage:
    python3 scripts/analyze.py                         # every bench/testbed/all_*/results.csv
    python3 scripts/analyze.py bench/testbed/all_20261125_164434 ...   # only these folders

Output: bench/testbed/analysis/
    summary.csv        one row per (run folder, pps, rules, config, position):
                       n, mean, sd, 95% CI, median, IQR, CV, forwarded %, CPU %, clock, deep idle
    b1_vs_b2.csv       RQ2: B2 - B1 per (pps, rules, position): difference, % reduction,
                       95% CI of the difference, Welch t-test
    rule_cost.csv      B1 and B2 minus the empty program B0 (the cost of the rules alone)
    per_rule_cost.csv  ns per extra rule, per rule-set size: (worst - best) / rules between
    tables.md          the same tables, ready to paste
    fig*.png / .pdf    the figures (PDF for the thesis, PNG to look at); fig8 = per-packet delay from
                       the NTAS traces (bench/testbed/ntas_delays_*.csv, made by trace_delay.py)

Which data goes where:
    RQ2 figures (1, 2, 3, 7): the run folder with the most rule sizes at 30 000 pps
                              (the full run of 25 Nov).
    Rate figures (4, 5, 6):   1000 rules, the run folder with the most rates
                              (the rate sweep); without one, all 1000-rule rows.
Needs: python3 -m pip install matplotlib scipy
"""
import csv, glob, math, os, statistics as st, sys
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy import stats

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OUT = os.path.join(ROOT, "bench", "testbed", "analysis")
POS = ["best", "middle", "worst", "miss"]
CFG = ["a", "b0", "b1", "b2"]
NAME = {"a": "A (iptables)", "b0": "B0 (no rules)", "b1": "B1 (tail calls)", "b2": "B2 (compressed)"}
# one colour per configuration in every figure (validated categorical slots 1-3 + grey)
COL = {"b2": "#257de0", "b1": "#f47230", "a": "#00b894", "b0": "#9a9a9a"}
INK, INK2, GRID = "#191919", "#666666", "#e3e3e3"


def rules_checked(n, pos):
    """How many verdict rules a packet passes before its verdict (rule_generator.py layout)."""
    return {"best": 4, "middle": (4 + n) // 2, "worst": n, "miss": n}[pos]


# ---------------------------------------------------------------- load
def load(paths):
    files = []
    for p in paths or sorted(glob.glob(os.path.join(ROOT, "bench", "testbed", "all_*"))):
        f = p if p.endswith(".csv") else os.path.join(p, "results.csv")
        if os.path.isfile(f):
            files.append(f)
    rows = []
    for f in files:
        run = os.path.basename(os.path.dirname(os.path.abspath(f)))
        for r in csv.DictReader(open(f)):
            # a run with several packet sizes (PKT_SIZES="64 imix") is analysed as one run per size
            r["run"] = run if r.get("pkt_size", "64") == "64" else f"{run}_{r['pkt_size']}"
            r["pps"], r["rules"], r["sent"], r["fwd"] = int(r["pps"]), int(r["rules"]), int(r["sent"]), int(r["fwd"])
            r["ns"] = float(r["ns_per_pkt"]) if r.get("ns_per_pkt") else None
            # netfilter timer (TRACE_NFT=1 runs): ns in nft_do_chain at FORWARD per packet sent.
            # For A this IS its per-packet time (bpf_stats cannot see iptables); for B it is the
            # netfilter work (Docker's chains) every packet still passes after our program.
            nft = int(r.get("nft_ns") or 0)
            r["nft_ns_pkt"] = nft / r["sent"] if nft and r["sent"] else None
            r["nft_calls_pkt"] = int(r.get("nft_calls") or 0) / r["sent"] if nft and r["sent"] else None
            if r["config"] == "a" and r["nft_ns_pkt"] is not None:
                r["ns"] = r["nft_ns_pkt"]
            for c in ("cpu_busy_pct", "cpu_softirq_pct", "pkt_cpu_mhz", "deep_idle_pct"):
                v = r.get(c)
                r[c] = float(v) if v not in (None, "", "0") else None
            # cycles = ns x GHz, with the average clock of the packet core during this run (an estimate:
            # the clock is sampled 2x/s, not counted by hardware)
            r["cycles"] = r["ns"] * r["pkt_cpu_mhz"] / 1000 if r["ns"] is not None and r["pkt_cpu_mhz"] else None
            rows.append(r)
    if not rows:
        sys.exit("no results.csv found")
    print(f"[analyze] {len(rows)} runs from {len(files)} folders: " + ", ".join(sorted({r['run'] for r in rows})))
    return rows


# ---------------------------------------------------------------- statistics
def ci95(v):
    return stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v)) if len(v) > 1 else float("nan")


def describe(v):
    v = sorted(v)
    q = st.quantiles(v, n=4) if len(v) > 1 else [v[0]] * 3
    m = st.mean(v)
    sd = st.stdev(v) if len(v) > 1 else float("nan")
    return dict(n=len(v), mean=m, sd=sd, ci95=ci95(v), median=st.median(v),
                q1=q[0], q3=q[2], iqr=q[2] - q[0], cv_pct=100 * sd / m if m else float("nan"))


def welch(a, b):
    """b - a: difference, 95% CI (Welch-Satterthwaite), t, p."""
    ma, mb, va, vb, na, nb = st.mean(a), st.mean(b), st.variance(a), st.variance(b), len(a), len(b)
    se = math.sqrt(va / na + vb / nb)
    df = (va / na + vb / nb) ** 2 / ((va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1))
    t, p = stats.ttest_ind(b, a, equal_var=False)
    h = stats.t.ppf(0.975, df) * se
    return dict(diff=mb - ma, lo=mb - ma - h, hi=mb - ma + h, t=t, p=p, df=df)


def avg(g, col):
    v = [r[col] for r in g if r[col] is not None]
    return st.mean(v) if v else None


def group(rows):
    g = defaultdict(list)
    for r in rows:
        g[(r["run"], r["pps"], r["rules"], r["config"], r["position"])].append(r)
    return g


def summary(groups):
    out = []
    for k in sorted(groups, key=lambda k: (k[0], k[1], k[2], CFG.index(k[3]), POS.index(k[4]))):
        g = groups[k]
        ns = [r["ns"] for r in g if r["ns"] is not None]
        d = describe(ns) if ns else dict(n=len(g), mean=None, sd=None, ci95=None, median=None,
                                         q1=None, q3=None, iqr=None, cv_pct=None)
        d.update(run=k[0], pps=k[1], rules=k[2], config=k[3], position=k[4],
                 rules_checked=rules_checked(k[2], k[4]),
                 fwd_pct=100 * sum(r["fwd"] for r in g) / max(1, sum(r["sent"] for r in g)),
                 cpu_busy_pct=avg(g, "cpu_busy_pct"), cpu_softirq_pct=avg(g, "cpu_softirq_pct"),
                 pkt_cpu_mhz=avg(g, "pkt_cpu_mhz"), deep_idle_pct=avg(g, "deep_idle_pct"),
                 cycles=avg(g, "cycles"),
                 nft_ns_pkt=avg(g, "nft_ns_pkt"), nft_calls_pkt=avg(g, "nft_calls_pkt"),
                 cycles_ci=ci95([r["cycles"] for r in g if r["cycles"] is not None])
                 if sum(r["cycles"] is not None for r in g) > 1 else None,
                 tcfail=sum(int(r["tcfail"] or 0) for r in g),
                 wrong=sum((r["expected"] == "drop") != (r["fwd"] == 0) for r in g))
        out.append(d)
    return out


def comparisons(groups):
    b1b2, cost = [], []
    for (run, pps, n, cfg, pos), g in groups.items():
        if cfg != "b2":
            continue
        ns = lambda c: [r["ns"] for r in groups.get((run, pps, n, c, pos), []) if r["ns"] is not None]
        b0, b1, b2 = ns("b0"), ns("b1"), ns("b2")
        base = dict(run=run, pps=pps, rules=n, position=pos)
        if len(b1) > 1 and len(b2) > 1:
            w = welch(b1, b2)
            cy = lambda c: [r["cycles"] for r in groups.get((run, pps, n, c, pos), []) if r["cycles"] is not None]
            c1, c2 = cy("b1"), cy("b2")
            b1b2.append(dict(base, b1=st.mean(b1), b2=st.mean(b2), diff=w["diff"], ci_lo=w["lo"], ci_hi=w["hi"],
                             reduction_pct=-100 * w["diff"] / st.mean(b1), t=w["t"], p=w["p"],
                             b1_cycles=st.mean(c1) if c1 else None, b2_cycles=st.mean(c2) if c2 else None,
                             reduction_cycles_pct=100 * (st.mean(c1) - st.mean(c2)) / st.mean(c1) if c1 and c2 else None))
        if len(b0) > 1 and len(b1) > 1 and len(b2) > 1:
            c1, c2 = st.mean(b1) - st.mean(b0), st.mean(b2) - st.mean(b0)
            e = lambda x: stats.t.ppf(0.975, len(x) - 1) ** 2 * st.variance(x) / len(x)
            cost.append(dict(base, b0=st.mean(b0), b1_rules=c1, b1_rules_ci=math.sqrt(e(b1) + e(b0)),
                             b2_rules=c2, b2_rules_ci=math.sqrt(e(b2) + e(b0)),
                             rule_cost_saved_pct=100 * (c1 - c2) / c1 if c1 > 0 else float("nan")))
    key = lambda d: (d["run"], d["pps"], d["rules"], POS.index(d["position"]))
    return sorted(b1b2, key=key), sorted(cost, key=key)


def per_rule_cost(summ):
    """Marginal cost of one rule, per rule-set size: (worst - best) / (rules between them).
    Both positions run the same parser, counter and jumps, so only the extra rules differ."""
    S = {(s["run"], s["pps"], s["rules"], s["config"], s["position"]): s for s in summ}
    out = []
    for (run, pps, n, cfg, pos), w in S.items():
        if pos != "worst" or cfg not in ("a", "b1", "b2") or (run, pps, n, cfg, "best") not in S:
            continue
        b = S[run, pps, n, cfg, "best"]
        if w["mean"] is None or b["mean"] is None:
            continue
        k = rules_checked(n, "worst") - rules_checked(n, "best")
        out.append(dict(run=run, pps=pps, rules=n, config=cfg, ns_per_rule=(w["mean"] - b["mean"]) / k,
                        ns_per_rule_ci=math.hypot(w["ci95"], b["ci95"]) / k, extra_rules=k))
    return sorted(out, key=lambda d: (d["run"], d["pps"], d["rules"], d["config"]))


# ---------------------------------------------------------------- output helpers
def write_csv(name, rows):
    if not rows:
        return
    with open(os.path.join(OUT, name), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.4g}" if isinstance(v, float) else v) for k, v in r.items()})


def md_table(head, rows):
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] +
                     ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]) + "\n"


def fmt(v, d=1):
    return "-" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:,.{d}f}"


def style(ax, title=None):
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bdbdbd")
    ax.tick_params(colors=INK2, labelsize=9)
    if title:
        ax.set_title(title, fontsize=10, color=INK, loc="left")


def save(fig, name, title, note):
    fig.suptitle(title, x=0.01, ha="left", fontsize=12, color=INK)
    fig.text(0.01, 0.005, note, fontsize=8, color=INK2, ha="left", va="bottom")
    fig.tight_layout(rect=(0, 0.04, 1, 0.95))
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(OUT, f"{name}.{ext}"), dpi=200)
    plt.close(fig)
    print(f"[analyze] {name}.png/.pdf")


def legend(fig, cfgs):
    h = [plt.Line2D([], [], color=COL[c], marker="o", lw=2, ms=6) for c in cfgs]
    fig.legend(h, [NAME[c] for c in cfgs], loc="upper right", ncol=len(cfgs), frameon=False, fontsize=9,
               bbox_to_anchor=(1, 0.95))


# ---------------------------------------------------------------- figures
def fig_ns_vs_rules(summ, run, pps):
    S = {(s["config"], s["rules"], s["position"]): s for s in summ if s["run"] == run and s["pps"] == pps}
    sizes = sorted({k[1] for k in S})
    cfgs = [c for c in CFG if any(k[0] == c and S[k]["mean"] is not None for k in S)]
    fig, axs = plt.subplots(1, 4, figsize=(11, 3.6), sharey=True)
    for ax, pos in zip(axs, POS):
        for c in cfgs:
            pts = [(n, S[c, n, pos]) for n in sizes if (c, n, pos) in S and S[c, n, pos]["mean"] is not None]
            if pts:
                ax.errorbar([n for n, _ in pts], [s["mean"] for _, s in pts], yerr=[s["ci95"] for _, s in pts],
                            color=COL[c], marker="o", ms=5, lw=2, capsize=3)
        ax.set_xscale("log"); ax.set_yscale("log")
        ax.set_xticks(sizes); ax.set_xticklabels([str(n) for n in sizes])
        ax.set_xlabel("rules in the rule set", fontsize=9, color=INK2)
        style(ax, pos)
    axs[0].set_ylabel("ns per packet (log)", fontsize=9, color=INK2)
    legend(fig, cfgs)
    note = ("A: netfilter timer (fentry/fexit on nft_do_chain at FORWARD); B: bpf_stats run_time_ns / run_cnt"
            if "a" in cfgs else "bpf_stats run_time_ns / run_cnt; A has no in-program timer in this run")
    title = "Per-packet time grows with the rules a packet passes; B2 stays below B1"
    if "a" in cfgs:
        ratio = [S["a", n, p]["mean"] / S["b2", n, p]["mean"] for n in sizes for p in ("worst", "miss")
                 if ("a", n, p) in S and ("b2", n, p) in S and S["a", n, p]["mean"] and S["b2", n, p]["mean"]]
        if ratio:
            title = (f"iptables needs {min(ratio):.1f}-{max(ratio):.0f}x the time of B2 per packet "
                     "(last rule / no match); B2 stays below B1")
    save(fig, "fig1_ns_per_packet_vs_rules", title,
         f"{note}. Mean ± 95% CI, {pps:,} pps, run {run}.")


def fig_saving(b1b2, run, pps):
    D = [d for d in b1b2 if d["run"] == run and d["pps"] == pps]
    sizes = sorted({d["rules"] for d in D})
    fig, ax = plt.subplots(figsize=(8, 3.8))
    w = 0.8 / len(sizes)
    for i, n in enumerate(sizes):
        for j, pos in enumerate(POS):
            d = next((d for d in D if d["rules"] == n and d["position"] == pos), None)
            if not d:
                continue
            x = j - 0.4 + w * (i + 0.5)
            ax.bar(x, d["reduction_pct"], w * 0.92, color=COL["b2"], alpha=[0.35, 0.65, 1][i % 3],
                   label=f"{n} rules" if j == 0 else None)
            lo, hi = -100 * d["ci_hi"] / d["b1"], -100 * d["ci_lo"] / d["b1"]
            ax.errorbar(x, d["reduction_pct"], yerr=[[d["reduction_pct"] - lo], [hi - d["reduction_pct"]]],
                        color=INK2, lw=1, capsize=2)
            ax.text(x, hi + 1, f"{d['reduction_pct']:.0f}%", ha="center", fontsize=8, color=INK)
    ax.set_xticks(range(len(POS))); ax.set_xticklabels(POS)
    ax.set_ylabel("B2 time saved vs B1, %", fontsize=9, color=INK2)
    ax.legend(frameon=False, fontsize=9, ncol=len(sizes), loc="upper left")
    style(ax)
    red = lambda n: [d["reduction_pct"] for d in D if d["rules"] == n]
    save(fig, "fig2_b2_saving", f"Compression saves {min(red(sizes[0])):.0f}-{max(red(sizes[0])):.0f}% at {sizes[0]} rules "
              f"and up to {max(red(sizes[-1])):.0f}% at {sizes[-1]} rules",
         f"(B1 - B2) / B1 per position, whiskers = 95% CI of the difference (Welch), {pps:,} pps, run {run}.")


def fig_per_rule(cost, run, pps):
    D = [d for d in cost if d["run"] == run and d["pps"] == pps]
    sizes = sorted({d["rules"] for d in D})
    cfgs = [c for c in ("a", "b1", "b2") if any(d["config"] == c for d in D)]
    w = 0.8 / len(cfgs)
    fig, ax = plt.subplots(figsize=(7, 3.8))
    for i, c in enumerate(cfgs):
        for j, n in enumerate(sizes):
            d = next((d for d in D if d["config"] == c and d["rules"] == n), None)
            if not d:
                continue
            x = j - 0.4 + w * (i + 0.5)
            ax.bar(x, d["ns_per_rule"], w * 0.92, color=COL[c], label=NAME[c] if j == 0 else None)
            ax.errorbar(x, d["ns_per_rule"], yerr=d["ns_per_rule_ci"], color=INK2, lw=1, capsize=2)
            ax.text(x, d["ns_per_rule"] + d["ns_per_rule_ci"] + 0.3, f"{d['ns_per_rule']:.1f}", ha="center",
                    fontsize=8, color=INK)
    ax.set_xticks(range(len(sizes))); ax.set_xticklabels([f"{n} rules" for n in sizes])
    ax.set_ylabel("ns per extra rule checked", fontsize=9, color=INK2)
    ax.legend(frameon=False, fontsize=9, loc="upper right")
    style(ax)
    save(fig, "fig3_cost_per_rule", "Each extra rule costs iptables several times more than eBPF; B2 below B1 at 100 and 1000 rules",
         f"(worst - best) / rules between them, whiskers = 95% CI, {pps:,} pps, run {run}.")


def rate_rows(summ):
    S = [s for s in summ if s["rules"] == 1000]
    by_run = defaultdict(set)
    for s in S:
        by_run[s["run"]].add(s["pps"])
    best = max(by_run, key=lambda r: len(by_run[r]), default=None)
    if best and len(by_run[best]) >= 3:
        return [s for s in S if s["run"] == best], f"run {best}"
    return S, "runs " + ", ".join(sorted(by_run))


def fig_rate(summ):
    S, src = rate_rows(summ)
    if len({s["pps"] for s in S}) < 2:
        print("[analyze] fewer than 2 rates at 1000 rules: no rate figures")
        return
    agg = defaultdict(list)
    for s in S:
        agg[(s["config"], s["position"], s["pps"])].append(s)
    def series(c, pos, col):
        pts = sorted((p, st.mean([s[col] for s in g if s.get(col) is not None]))
                     for (cc, pp, p), g in agg.items() if cc == c and pp == pos and any(s.get(col) is not None for s in g))
        return [p / 1000 for p, _ in pts], [v for _, v in pts]

    # 4: forwarded % vs offered rate
    fig, axs = plt.subplots(1, 3, figsize=(11, 3.6), sharey=True)
    for ax, pos in zip(axs, ["best", "middle", "worst"]):
        for c in CFG:
            x, y = series(c, pos, "fwd_pct")
            ax.plot(x, y, color=COL[c], marker="o", ms=5, lw=2)
        ax.set_xlabel("offered rate, 1000 packets/s", fontsize=9, color=INK2)
        style(ax, pos)
    axs[0].set_ylabel("forwarded, % of sent", fontsize=9, color=INK2)
    legend(fig, CFG)
    save(fig, "fig4_forwarded_vs_rate", "At 1000 rules iptables loses packets first, then B1; B2 follows the link",
         f"1000 rules, forwarded / sent (egress counter), {src}. B0 shows the 100 Mbit link limit.")

    # 5: CPU busy vs rate (worst)
    fig, axs = plt.subplots(1, 2, figsize=(10, 3.6), sharey=True)
    for ax, pos in zip(axs, ["worst", "miss"]):
        for c in CFG:
            x, y = series(c, pos, "cpu_busy_pct")
            ax.plot(x, y, color=COL[c], marker="o", ms=5, lw=2)
        ax.axhline(25, color="#9a9a9a", lw=1, ls="--")
        ax.text(ax.get_xlim()[0], 24.4, " one of four cores full", fontsize=8, color=INK2, ha="left", va="top")
        ax.set_xlabel("offered rate, 1000 packets/s", fontsize=9, color=INK2)
        style(ax, pos)
    axs[0].set_ylabel("CPU busy, % of all 4 cores", fontsize=9, color=INK2)
    legend(fig, CFG)
    save(fig, "fig5_cpu_vs_rate", "CPU use rises with rate until the packet core is full",
         f"1000 rules, /proc/stat (user+nice+system+irq+softirq), {src}. All test packets are processed on one core.")

    # 6: clock of the packet core, ns/packet and cycles/packet vs rate (three panels, no second axis)
    if not any(s.get("pkt_cpu_mhz") for s in S):
        print("[analyze] no clock data yet: no fig6")
        return
    fig, axs = plt.subplots(1, 3, figsize=(13, 3.8))
    for c in ("a", "b0", "b1", "b2"):
        for pos, ls in (("worst", "-"), ("miss", ":")):
            x, y = series(c, pos, "pkt_cpu_mhz")
            axs[0].plot(x, y, color=COL[c], marker="o", ms=4, lw=2, ls=ls)
    for c in ("b1", "b2"):
        for pos, ls in (("worst", "-"), ("miss", ":")):
            for ax, col in ((axs[1], "mean"), (axs[2], "cycles")):
                x, y = series(c, pos, col)
                ax.plot(x, y, color=COL[c], marker="o", ms=4, lw=2, ls=ls)
    axs[0].set_ylabel("MHz", fontsize=9, color=INK2)
    axs[1].set_ylabel("ns per packet", fontsize=9, color=INK2)
    axs[2].set_ylabel("cycles per packet (ns x GHz)", fontsize=9, color=INK2)
    for ax, t in zip(axs, ["clock of the packet core", "time per packet changes with the clock",
                           "cycles per packet: miss = worst"]):
        ax.set_xlabel("offered rate, 1000 packets/s", fontsize=9, color=INK2)
        ax.set_ylim(bottom=0)
        style(ax, t)
    h = [plt.Line2D([], [], color=COL[c], lw=2) for c in CFG] + \
        [plt.Line2D([], [], color=INK2, lw=2, ls="-"), plt.Line2D([], [], color=INK2, lw=2, ls=":")]
    fig.legend(h, [NAME[c] for c in CFG] + ["worst (last rule)", "miss (no rule)"], loc="upper right",
               ncol=6, frameon=False, fontsize=8, bbox_to_anchor=(1, 0.95))
    save(fig, "fig6_clock_vs_rate", "The packet core speeds up with load; in cycles, a miss costs the same as the last rule",
         f"1000 rules, scaling_cur_freq sampled 2x/s during the traffic, {src}. Cycles are an estimate (average clock).")


def fig_variability(rows, run, pps, n=10):
    R = [r for r in rows if r["run"] == run and r["pps"] == pps and r["rules"] == n and r["ns"] is not None]
    if not R:
        return
    fig, ax = plt.subplots(figsize=(8, 3.8))
    for j, pos in enumerate(POS):
        for i, c in enumerate(("b0", "b1", "b2")):
            v = [r["ns"] for r in R if r["config"] == c and r["position"] == pos]
            x = j + (i - 1) * 0.25
            ax.scatter([x + 0.04 * ((k % 5) - 2) for k in range(len(v))], v, s=14, color=COL[c], alpha=0.8,
                       label=NAME[c] if j == 0 else None, zorder=3)
            if v:
                ax.hlines(st.median(v), x - 0.1, x + 0.1, color=INK, lw=1.2, zorder=4)
    ax.set_xticks(range(len(POS))); ax.set_xticklabels(POS)
    ax.set_ylabel("ns per packet", fontsize=9, color=INK2)
    ax.set_ylim(bottom=0)
    ax.legend(frameon=False, fontsize=9, ncol=3, loc="lower right")
    style(ax)
    save(fig, "fig7_run_to_run", f"Every run at {n} rules: B1 varies more from run to run than B2",
         f"One dot per run, black line = median, {pps:,} pps, run {run}.")


def fig_delay():
    """Per-packet delay through casual-lamb from NTAS traces (scripts/trace_delay.py on the bastion)."""
    files = sorted(glob.glob(os.path.join(ROOT, "bench", "testbed", "ntas_delays_*.csv")))
    if not files:
        return None
    D = [r for f in files for r in csv.DictReader(open(f))]
    sizes = sorted({int(r["rules"]) for r in D})
    cfgs = [c for c in CFG if any(r["config"] == c for r in D)]
    fig, axs = plt.subplots(1, 2, figsize=(11, 3.8), sharey=False)
    for ax, col, t in ((axs[0], "median_us", "median"), (axs[1], "p99_us", "99th percentile")):
        w = 0.8 / len(cfgs)
        for i, c in enumerate(cfgs):
            for j, n in enumerate(sizes):
                r = next((r for r in D if r["config"] == c and int(r["rules"]) == n), None)
                if not r:
                    continue
                x = j - 0.4 + w * (i + 0.5)
                v = float(r[col])
                ax.scatter(x, v, s=55, color=COL[c], zorder=3)
                ax.text(x, v * 1.12, f"{v:,.0f}", ha="center", fontsize=7.5, color=INK)
        ax.set_yscale("log")
        ax.set_xlim(-0.5, len(sizes) - 0.5)
        lo, hi = ax.get_ylim(); ax.set_ylim(lo, hi * 1.6)
        ax.set_xticks(range(len(sizes))); ax.set_xticklabels([f"{n} rules" for n in sizes])
        ax.set_ylabel("delay through casual-lamb, \u00b5s (log)", fontsize=9, color=INK2)
        style(ax, t)
    legend(fig, cfgs)
    save(fig, "fig8_delay", "Per-packet delay is the same up to 100 rules; at 1000 rules B2 cuts B1's tail by two thirds",
         "NTAS traces 40877-40888: time out (d00, VLAN 3154) - time in (d01, VLAN 3155) per packet, matched by pktgen "
         "sequence number; last rule, 30 000 pps, 60 000 packets each.")
    return D


# ---------------------------------------------------------------- main
def main():
    os.makedirs(OUT, exist_ok=True)
    rows = load(sys.argv[1:])
    groups = group(rows)
    summ = summary(groups)
    b1b2, cost = comparisons(groups)

    # main RQ2 data: folder with most rule sizes at 30 000 pps (else any rate)
    sizes = defaultdict(set)
    for s in summ:
        sizes[(s["run"], s["pps"])].add(s["rules"])
    main_run, main_pps = max((k for k in sizes if not k[0].endswith("_imix")),
                             key=lambda k: (len(sizes[k]), k[1] == 30000, k[0]))
    fits = per_rule_cost(summ)

    write_csv("summary.csv", summ)
    write_csv("b1_vs_b2.csv", b1b2)
    write_csv("rule_cost.csv", cost)
    write_csv("per_rule_cost.csv", fits)

    md = [f"# Results tables\n\nGenerated by `scripts/analyze.py` from: {', '.join(sorted({r['run'] for r in rows}))}.\n"]
    md.append("\n## Per-packet time, forwarding and CPU\n\nns/packet = bpf_stats for B0/B1/B2, the netfilter timer for A "
              "(runs with TRACE_NFT=1); mean ± 95% CI; IQR; CV. netfilter ns/pkt = time in nft_do_chain at FORWARD "
              "per packet (for B: Docker's chains that every forwarded packet still passes).\n\n")
    md.append(md_table(["run", "pps", "rules", "config", "position", "n", "ns/pkt", "± CI", "median", "IQR", "CV %",
                        "fwd %", "CPU %", "MHz", "deep idle %", "cycles/pkt", "netfilter ns/pkt"],
              [[s["run"].replace("all_", ""), f"{s['pps']:,}", s["rules"], s["config"].upper(), s["position"], s["n"],
                fmt(s.get("mean")), fmt(s.get("ci95")), fmt(s.get("median")), fmt(s.get("iqr")), fmt(s.get("cv_pct")),
                fmt(s["fwd_pct"], 2), fmt(s["cpu_busy_pct"], 2), fmt(s["pkt_cpu_mhz"], 0), fmt(s["deep_idle_pct"]),
                fmt(s["cycles"], 0), fmt(s["nft_ns_pkt"])]
               for s in summ]))
    md.append("\n## RQ2: B2 vs B1\n\nDifference B2 - B1 in ns/packet, 95% CI (Welch), Welch t-test.\n\n")
    md.append(md_table(["pps", "rules", "position", "B1 ns", "B2 ns", "B2 - B1", "95% CI", "reduction %", "p",
                        "B1 cycles", "B2 cycles", "reduction % (cycles)"],
              [[f"{d['pps']:,}", d["rules"], d["position"], fmt(d["b1"]), fmt(d["b2"]), fmt(d["diff"]),
                f"[{fmt(d['ci_lo'])}, {fmt(d['ci_hi'])}]", fmt(d["reduction_pct"]), f"{d['p']:.1e}",
                fmt(d["b1_cycles"], 0), fmt(d["b2_cycles"], 0), fmt(d["reduction_cycles_pct"])] for d in b1b2]))
    md.append("\n## Cost of the rules alone (minus B0)\n\n")
    md.append(md_table(["pps", "rules", "position", "B0", "B1 - B0", "B2 - B0", "rule cost saved %"],
              [[f"{d['pps']:,}", d["rules"], d["position"], fmt(d["b0"]), f"{fmt(d['b1_rules'])} ± {fmt(d['b1_rules_ci'])}",
                f"{fmt(d['b2_rules'])} ± {fmt(d['b2_rules_ci'])}", fmt(d["rule_cost_saved_pct"])] for d in cost]))
    md.append("\n## Cost of one extra rule: (worst - best) / rules between them\n\n")
    md.append(md_table(["run", "pps", "rules", "config", "ns per rule", "± 95% CI"],
              [[f["run"].replace("all_", ""), f"{f['pps']:,}", f["rules"], f["config"].upper(), fmt(f["ns_per_rule"], 2),
                fmt(f["ns_per_rule_ci"], 2)] for f in fits]))
    # 64 B vs IMIX, same run, same rate (PKT_SIZES="64 imix")
    S = {(s["run"], s["pps"], s["rules"], s["config"], s["position"]): s for s in summ}
    pairs = [(S[k], S[(k[0] + "_imix",) + k[1:]]) for k in sorted(S, key=lambda k: (k[0], k[2], CFG.index(k[3]), POS.index(k[4])))
             if (k[0] + "_imix",) + k[1:] in S]
    if pairs:
        md.append("\n## 64-byte frames vs IMIX (7:4:1 of 64/594/1518 B), same run and rate\n\n"
                  "The firewall reads only the headers, so per-packet time should not depend on frame size.\n\n")
        md.append(md_table(["pps", "rules", "config", "position", "ns 64 B", "ns IMIX", "IMIX - 64 B %", "fwd % 64 B",
                            "fwd % IMIX", "CPU % 64 B", "CPU % IMIX"],
                  [[f"{a['pps']:,}", a["rules"], a["config"].upper(), a["position"], fmt(a["mean"]), fmt(b["mean"]),
                    fmt(100 * (b["mean"] - a["mean"]) / a["mean"]) if a["mean"] and b["mean"] else "-",
                    fmt(a["fwd_pct"], 2), fmt(b["fwd_pct"], 2), fmt(a["cpu_busy_pct"], 2), fmt(b["cpu_busy_pct"], 2)]
                   for a, b in pairs]))
    for f in sorted(glob.glob(os.path.join(ROOT, "bench", "testbed", "ntas_delays_*.csv"))):
        D = list(csv.DictReader(open(f)))
        md.append(f"\n## Per-packet delay through the firewall ({os.path.basename(f)})\n\n"
                  "From NTAS traces: time out of casual-lamb (d00, VLAN 3154) minus time in (d01, VLAN 3155), "
                  "each packet matched by pktgen's sequence number; microseconds.\n\n")
        md.append(md_table(["exp", "config", "rules", "position", "matched", "min", "median", "mean", "p99", "max"],
                  [[r["exp"], r["config"].upper(), r["rules"], r["position"], r["matched"], r["min_us"], r["median_us"],
                    r["mean_us"], r["p99_us"], r["max_us"]] for r in D]))
    for f in sorted(glob.glob(os.path.join(ROOT, "bench", "testbed", "prog_info_*.csv")))[-1:]:
        P = list(csv.DictReader(open(f)))
        md.append(f"\n## Program size and load time ({os.path.basename(f)})\n\n"
                  "jited = machine code the CPU runs (L1 instruction cache: 32 KiB per core). Load = load + "
                  "verify of the whole object (all its programs), not attached. B1 = sum of its 3 programs.\n\n")
        rows_p = []
        for n in sorted({int(p["rules"]) for p in P}):
            for c in ("b0", "b1", "b2"):
                g = [p for p in P if int(p["rules"]) == n and p["config"] == c]
                if g:
                    big = max(g, key=lambda p: int(p["jited_bytes"] or 0))
                    rows_p.append([n, c.upper(), len(g), sum(int(p["insns"]) for p in g),
                                   f"{sum(int(p['jited_bytes'] or 0) for p in g) / 1024:.1f}",
                                   f"{big['program']} {int(big['jited_bytes'] or 0) / 1024:.1f}",
                                   f"{g[0]['load_ms_mean']} ± {g[0]['load_ms_sd']}"])
        md.append(md_table(["rules", "config", "programs", "instructions", "jited KiB (all)", "largest program KiB",
                            "load ms (mean ± sd)"], rows_p))
    bad = sum(s["wrong"] for s in summ); tc = sum(s["tcfail"] for s in summ)
    md.append(f"\n{len(rows)} runs, {tc} tail-call failures, {bad} runs with an unexpected verdict.\n")
    open(os.path.join(OUT, "tables.md"), "w").write("".join(md))
    print("[analyze] summary.csv b1_vs_b2.csv rule_cost.csv per_rule_cost.csv tables.md")

    fig_ns_vs_rules(summ, main_run, main_pps)
    fig_saving(b1b2, main_run, main_pps)
    fig_per_rule(fits, main_run, main_pps)
    fig_rate(summ)
    fig_variability(rows, main_run, main_pps)
    fig_delay()
    print(f"[analyze] done -> {os.path.relpath(OUT, ROOT)}/")


if __name__ == "__main__":
    main()
