#!/usr/bin/env python3
"""scripts/analyze_load.py - one NTAS run over time: delay, losses, queue, host counters.

    python3 analyze_load.py seq_<exp>.txt.gz --label a_mix30k_r1 [--series <file>] [--sent N] [--out DIR]

Input
  seq_<exp>.txt.gz   from scripts/trace_seq.py: "<card> <time> <port> <seq>" per test packet
                     (d01 = into casual-lamb, d00 = out of it)
  --series FILE      the per-second counter file of the same run (results/ntas_series/...),
                     written by fw_stats.sh series; optional
  --sent N           packets pktgen sent (from ntas.csv); gives the losses before the host

Delay of a packet = time on d00 - time on d01, matched by (port, sequence number); times are
kept as integer picoseconds. A packet seen on d01 but never on d00 is lost inside the host
(or dropped by a rule: the miss stream, port 9999, in the traffic mix).

Output (DIR/<label>_*)
  summary.json   the run as a whole: packets, losses, mean/median/p95/p99/max, per port, and
                 the steady-state checks applied to this run on its own
  win1s.csv      1 s windows by arrival time: packets in/out, lost, queue, median/p95/p99/max
  win100ms.csv   the same in 100 ms windows
  series.csv     the host counters per second (differences), if --series was given
  episodes.csv   high-delay episodes: consecutive 100 ms windows whose median delay exceeds
                 --high-us (default 1000 us), with what happened just before and during them
  timeline.png   the run over time (rates, delay, queue, host counters)
"""
import argparse, gzip, json, math, os, re
import numpy as np

PS = 10**12


def read_seq(path):
    op = gzip.open if path.endswith(".gz") else open
    card, sec, frac, port, seq = [], [], [], [], []
    with op(path, "rt") as f:
        for line in f:
            p = line.split()
            if len(p) < 4 or p[0] not in ("d00", "d01"):
                continue
            s, _, fr = p[1].partition(".")
            card.append(p[0] == "d01"); sec.append(int(s)); frac.append(int(fr[:12].ljust(12, "0")))
            port.append(int(p[2])); seq.append(int(p[3], 16))
    sec = np.array(sec, dtype=np.int64)
    t = (sec - sec.min()) * PS + np.array(frac, dtype=np.int64)       # integer ps, no overflow
    return np.array(card), t, np.array(port), np.array(seq, dtype=np.int64)


def match(card, t, port, seq):
    """per packet that went in: arrival time, port, departure time (or -1)."""
    key = port.astype(np.int64) * (1 << 40) + seq
    ki, ti, pi = key[card], t[card], port[card]
    ko, to = key[~card], t[~card]
    # keep the first record of every key on each side
    ui, ii = np.unique(ki, return_index=True); uo, io = np.unique(ko, return_index=True)
    pos = np.searchsorted(uo, ui)
    pos[pos >= len(uo)] = 0
    hit = (len(uo) > 0) & (uo[pos] == ui) if len(uo) else np.zeros(len(ui), bool)
    t_in = ti[ii]; p_in = pi[ii]
    t_out = np.where(hit, to[io][pos], -1)
    bad = (t_out >= 0) & ((t_out < t_in) | (t_out - t_in > PS // 10))   # > 0.1 s apart: not the same packet
    t_out[bad] = -1
    o = np.argsort(t_in)
    return t_in[o], p_in[o], t_out[o], np.sort(to)


def pct(x, p):
    return float(np.percentile(x, p)) if len(x) else float("nan")


def ks(a, b):
    a, b = np.sort(a), np.sort(b)
    x = np.concatenate([a, b])
    return float(np.max(np.abs(np.searchsorted(a, x, "right") / len(a) - np.searchsorted(b, x, "right") / len(b))))


def windows(t_in, d_us, lost, t_dep, w_ps, t_end):
    n = int(math.ceil(t_end / w_ps))
    wi = np.minimum((t_in // w_ps).astype(int), n - 1)
    wo = np.minimum((t_dep // w_ps).astype(int), n - 1)
    n_in = np.bincount(wi, minlength=n); n_out = np.bincount(wo, minlength=n)
    n_lost = np.bincount(wi[lost], minlength=n)
    queue = np.cumsum(n_in) - np.cumsum(n_out) - np.cumsum(n_lost)     # packets inside the host at the window end
    rows = []
    ok = ~lost
    wd = wi[ok]
    order = np.argsort(wd, kind="stable"); wd_s = wd[order]; d_s = d_us[order]
    bounds = np.searchsorted(wd_s, np.arange(n + 1))
    for k in range(n):
        d = d_s[bounds[k]:bounds[k + 1]]
        rows.append(dict(t_s=k * w_ps / PS, n_in=int(n_in[k]), n_out=int(n_out[k]), lost=int(n_lost[k]),
                         queue=int(queue[k]), median_us=pct(d, 50), p95_us=pct(d, 95), p99_us=pct(d, 99),
                         max_us=float(d.max()) if len(d) else float("nan")))
    return rows


def write_csv(path, rows):
    if not rows:
        return
    keys = list(rows[0])
    with open(path, "w") as f:
        f.write(",".join(keys) + "\n")
        for r in rows:
            f.write(",".join(("%.3f" % v) if isinstance(v, float) else str(v) for v in r.values()) + "\n")


def read_series(path):
    rows = []
    for line in open(path):
        kv = dict(re.findall(r"(\w+)=(-?\d+)", line))
        if "t" in kv:
            rows.append({k: int(v) for k, v in kv.items()})
    out = []
    for a, b in zip(rows, rows[1:]):
        dt = (b["t"] - a["t"]) / 1000
        r = dict(t_s=round(b["t"] / 1000, 3))
        for k in ("in_pkts", "out_pkts", "fwd", "nic_missed", "sn_drop", "sn_squeeze", "irqs"):
            if k in b:
                r[k] = b[k] - a[k]
        if "idle_us" in b:
            r["deep_idle_pct"] = round(100 * (b["idle_us"] - a["idle_us"]) / (dt * 1e6), 1)
        cnt = (b.get("run_cnt", 0) - a.get("run_cnt", 0)) or (b.get("nft_calls", 0) - a.get("nft_calls", 0))
        ns = (b.get("run_ns", 0) - a.get("run_ns", 0)) + (b.get("nft_ns", 0) - a.get("nft_ns", 0))
        pk = r.get("in_pkts") or cnt
        r["proc_us_per_pkt"] = round(ns / pk / 1000, 3) if pk else float("nan")
        out.append(r)
    return out


def episodes(w100, t_in, t_out_all, lost_t, high_us, nominal_pps, series):
    """runs of consecutive 100 ms windows with median delay > high_us."""
    eps, cur = [], None
    for r in w100:
        hi = r["median_us"] == r["median_us"] and r["median_us"] > high_us
        if hi and cur is None:
            cur = dict(start_s=r["t_s"], end_s=r["t_s"] + 0.1, max_us=r["max_us"], max_queue=r["queue"], lost=r["lost"])
        elif hi:
            cur["end_s"] = r["t_s"] + 0.1; cur["max_us"] = max(cur["max_us"], r["max_us"])
            cur["max_queue"] = max(cur["max_queue"], r["queue"]); cur["lost"] += r["lost"]
        elif cur is not None:
            eps.append(cur); cur = None
    if cur is not None:
        eps.append(cur)
    ts = t_in / PS
    gaps = np.diff(ts)
    for e in eps:
        a, b = e["start_s"] - 0.2, e["start_s"]                      # the 200 ms before it started
        m = (ts[1:] >= a) & (ts[1:] < b)
        e["max_arrival_gap_before_ms"] = round(float(gaps[m].max()) * 1000, 3) if m.any() else float("nan")
        # the busiest 10 ms of arrivals just before/at the start, as a share of the nominal rate
        sel = ts[(ts >= a) & (ts < e["start_s"] + 0.1)]
        if len(sel) > 1 and nominal_pps:
            c = np.bincount(((sel - a) / 0.01).astype(int))
            e["max_10ms_rate_vs_nominal"] = round(float(c.max()) / (nominal_pps * 0.01), 2)
        e["duration_s"] = round(e["end_s"] - e["start_s"], 1)
        if series:
            sq = [s.get("sn_squeeze", 0) for s in series if e["start_s"] - 1 < s["t_s"] <= e["end_s"] + 1]
            nm = [s.get("nic_missed", 0) for s in series if e["start_s"] - 1 < s["t_s"] <= e["end_s"] + 1]
            e["squeeze_around"] = int(sum(sq)); e["nic_missed_around"] = int(sum(nm))
    return eps


def plot(path, label, w100, w1, series, high_us):
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    n = 4 if series else 3
    fig, ax = plt.subplots(n, 1, figsize=(10, 2.3 * n), sharex=True)
    t = np.array([r["t_s"] for r in w100]) + 0.05
    ax[0].plot(t, [r["n_in"] * 10 for r in w100], lw=.8, label="in")
    ax[0].plot(t, [r["n_out"] * 10 for r in w100], lw=.8, label="out")
    ax[0].set_ylabel("packets/s\n(100 ms)"); ax[0].legend(loc="lower right", fontsize=8, ncol=2)
    t1 = np.array([r["t_s"] for r in w1]) + 0.5
    ax[1].plot(t, [r["median_us"] for r in w100], lw=.6, color="0.6", label="median (100 ms)")
    ax[1].plot(t1, [r["median_us"] for r in w1], lw=1.4, color="k", label="median (1 s)")
    ax[1].plot(t1, [r["p99_us"] for r in w1], lw=1.4, color="k", ls="--", label="99th percentile (1 s)")
    ax[1].axhline(high_us, color="r", lw=.6, ls=":")
    ax[1].set_yscale("log"); ax[1].set_ylabel("delay (µs)"); ax[1].legend(loc="upper right", fontsize=8, ncol=3)
    ax[1].yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: "%g" % v))
    ax[2].plot(t, [r["queue"] for r in w100], lw=.8, color="C2")
    ax[2].set_ylabel("packets in\nthe host")
    if series:
        ts = [s["t_s"] for s in series]
        ax[3].bar(ts, [s.get("sn_squeeze", 0) for s in series], width=.8, color="C3", label="squeeze events")
        ax[3].bar(ts, [s.get("nic_missed", 0) for s in series], width=.4, color="C1", label="lost at the card")
        ax[3].set_ylabel("per second"); ax[3].legend(loc="upper right", fontsize=8)
        if "deep_idle_pct" in series[0]:
            a2 = ax[3].twinx(); a2.plot(ts, [s["deep_idle_pct"] for s in series], color="C0", lw=1)
            a2.set_ylabel("deep idle %", color="C0"); a2.set_ylim(0, 100)
    ax[-1].set_xlabel("time since the first packet (s)")
    fig.suptitle(label, fontsize=10); fig.tight_layout()
    fig.savefig(path, dpi=130); plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("seq"); ap.add_argument("--label", required=True)
    ap.add_argument("--series"); ap.add_argument("--sent", type=int)
    ap.add_argument("--out", default="."); ap.add_argument("--high-us", type=float, default=1000.0)
    ap.add_argument("--drop-port", type=int, default=9999, help="port whose packets the rules drop in the mix (default 9999)")
    ap.add_argument("--no-plot", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    pre = os.path.join(a.out, a.label)

    card, t, port, seq = read_seq(a.seq)
    t_in, p_in, t_out, t_dep = match(card, t, port, seq)
    ports = sorted(set(p_in.tolist()))
    mix = len(ports) > 1
    dropped_by_rule = (p_in == a.drop_port) if mix else np.zeros(len(p_in), bool)
    keep = ~dropped_by_rule                                         # packets that should come out
    t_in_k, p_k, t_out_k = t_in[keep], p_in[keep], t_out[keep]
    lost = t_out_k < 0
    d_us = (t_out_k[~lost] - t_in_k[~lost]) / 1e6
    t0 = t_in.min()
    rel_in = t_in_k - t0; rel_dep = t_dep - t0
    t_end = max(rel_in.max(), rel_dep.max()) + 1
    w1 = windows(rel_in, d_us, lost, rel_dep, PS, t_end)
    w100 = windows(rel_in, d_us, lost, rel_dep, PS // 10, t_end)
    write_csv(pre + "_win1s.csv", w1); write_csv(pre + "_win100ms.csv", w100)

    series = read_series(a.series) if a.series else []
    write_csv(pre + "_series.csv", series)

    dur = (t_in.max() - t_in.min()) / PS
    nominal = len(t_in) / dur if dur > 0 else 0
    eps = episodes(w100, rel_in, rel_dep, None, a.high_us, nominal, series)
    write_csv(pre + "_episodes.csv", eps)

    # steady-state checks of this run on its own (Section 3.11)
    full = [r for r in w1 if r["n_in"] > 0.5 * nominal]             # whole seconds with traffic
    io = max((abs(r["n_in"] - r["n_out"] - r["lost"]) for r in full), default=0)
    ok_t = rel_in[~lost] / PS
    h = len(d_us) // 2
    slope = np.polyfit(ok_t, d_us, 1)[0] if len(d_us) > 2 else float("nan")
    meds = np.array([r["median_us"] for r in full])
    steady = dict(
        max_in_minus_out_per_s=int(io),
        max_queue=int(max(r["queue"] for r in w100)),
        ks_halves=round(ks(d_us[:h], d_us[h:]), 4) if h > 10 else float("nan"),
        drift_us=round(float(slope * (ok_t.max() - ok_t.min())), 2),
        cv_median_per_s_pct=round(float(100 * meds.std() / meds.mean()), 2) if len(meds) > 1 else float("nan"),
        first_s_median_us=round(float(meds[0]), 2) if len(meds) else float("nan"),
        rest_median_range_us=[round(float(meds[1:].min()), 2), round(float(meds[1:].max()), 2)] if len(meds) > 2 else None,
        episodes=len(eps), time_in_episodes_s=round(sum(e["duration_s"] for e in eps), 1),
    )
    summ = dict(label=a.label, seq_file=os.path.basename(a.seq), duration_s=round(dur, 3), ports=ports,
                sent=a.sent, recorded_in=int(len(t_in)), dropped_by_rule=int(dropped_by_rule.sum()),
                lost_before_host=(a.sent - int(len(t_in))) if a.sent else None,
                lost_inside=int(lost.sum()), forwarded_matched=int(len(d_us)),
                mean_us=round(float(d_us.mean()), 3), sd_us=round(float(d_us.std(ddof=1)), 3),
                median_us=round(pct(d_us, 50), 3), p95_us=round(pct(d_us, 95), 3), p99_us=round(pct(d_us, 99), 3),
                max_us=round(float(d_us.max()), 3), steady=steady)
    if mix:
        dk = (t_out_k - t_in_k) / 1e6
        summ["per_port"] = {str(p): dict(n=int(((p_k == p) & ~lost).sum()),
                                          mean_us=round(float(dk[(p_k == p) & ~lost].mean()), 3),
                                          median_us=round(pct(dk[(p_k == p) & ~lost], 50), 3),
                                          p99_us=round(pct(dk[(p_k == p) & ~lost], 99), 3))
                            for p in ports if p != a.drop_port}
    if series:
        pp = [s["proc_us_per_pkt"] for s in series if s.get("in_pkts", 0) > 0.5 * nominal]
        summ["host"] = dict(squeeze=int(sum(s.get("sn_squeeze", 0) for s in series)),
                            nic_missed=int(sum(s.get("nic_missed", 0) for s in series)),
                            proc_us_per_pkt_median=round(float(np.median(pp)), 3) if pp else None,
                            deep_idle_pct_median=float(np.median([s["deep_idle_pct"] for s in series]))
                            if "deep_idle_pct" in series[0] else None)
    json.dump(summ, open(pre + "_summary.json", "w"), indent=1)
    if not a.no_plot:
        plot(pre + "_timeline.png", a.label, w100, w1, series, a.high_us)
    print(json.dumps({k: summ[k] for k in ("label", "recorded_in", "lost_inside", "mean_us", "median_us", "p95_us", "p99_us", "max_us")}))
    print("steady:", json.dumps(steady))


if __name__ == "__main__":
    main()
