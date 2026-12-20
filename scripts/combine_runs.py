#!/usr/bin/env python3
"""scripts/combine_runs.py - repeated runs -> variation between runs (Patrik, 20 Dec).

    python3 combine_runs.py DIR [--out DIR/combined]

Reads every DIR/<label>_summary.json written by analyze_load.py. The label must be
    <config>_<block>_r<run>      e.g. a_mix30k_r3, b2_w2k_r1, none_w30k_r2
Every run counts once: the packets inside one run are not independent (batching, interrupt
moderation, queueing), so the uncertainty is computed from the per-run values only.

Output
  runs.csv     one line per run: mean, median, p95, p99, max, losses, steady-state checks,
               high-delay episodes, host counters
  between.csv  per block and config: number of runs, and for mean/median/p95/p99 the mean over
               the runs +- 95 % CI (t-distribution, n-1 degrees of freedom), the lowest and the
               highest run, and the CV between runs; plus in how many runs a high-delay
               episode occurred and the losses
"""
import argparse, glob, json, math, os, re
import numpy as np
from scipy import stats

LABEL = re.compile(r"^(?P<cfg>none|a|b0|b1|b2)_(?P<block>[A-Za-z0-9]+)_r(?P<run>\d+)$")
ORDER = {"none": 0, "b0": 1, "b2": 2, "b1": 3, "a": 4}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("dir"); ap.add_argument("--out")
    a = ap.parse_args()
    out = a.out or os.path.join(a.dir, "combined")
    os.makedirs(out, exist_ok=True)

    runs = []
    for f in sorted(glob.glob(os.path.join(a.dir, "*_summary.json"))):
        s = json.load(open(f))
        m = LABEL.match(s["label"])
        if not m:
            print("skip (label not <config>_<block>_r<n>):", s["label"]); continue
        st = s.get("steady", {}); h = s.get("host", {})
        runs.append(dict(block=m["block"], cfg=m["cfg"], run=int(m["run"]), label=s["label"],
                         recorded_in=s["recorded_in"], lost_before=s.get("lost_before_host"),
                         lost_inside=s["lost_inside"], mean_us=s["mean_us"], median_us=s["median_us"],
                         p95_us=s["p95_us"], p99_us=s["p99_us"], max_us=s["max_us"],
                         ks_halves=st.get("ks_halves"), drift_us=st.get("drift_us"),
                         cv_median_per_s_pct=st.get("cv_median_per_s_pct"), max_queue=st.get("max_queue"),
                         episodes=st.get("episodes"), time_in_episodes_s=st.get("time_in_episodes_s"),
                         squeeze=h.get("squeeze"), nic_missed=h.get("nic_missed"),
                         proc_us=h.get("proc_us_per_pkt_median"), deep_idle_pct=h.get("deep_idle_pct_median")))
    runs.sort(key=lambda r: (r["block"], ORDER[r["cfg"]], r["run"]))
    if not runs:
        print("no summaries found"); return

    keys = list(runs[0])
    with open(os.path.join(out, "runs.csv"), "w") as f:
        f.write(",".join(keys) + "\n")
        for r in runs:
            f.write(",".join("" if r[k] is None else str(r[k]) for k in keys) + "\n")

    rows = []
    for (block, cfg) in sorted({(r["block"], r["cfg"]) for r in runs}, key=lambda x: (x[0], ORDER[x[1]])):
        g = [r for r in runs if r["block"] == block and r["cfg"] == cfg]
        n = len(g)
        row = dict(block=block, cfg=cfg, runs=n)
        for k in ("mean_us", "median_us", "p95_us", "p99_us"):
            v = np.array([r[k] for r in g], float)
            mu = v.mean()
            hw = stats.t.ppf(0.975, n - 1) * v.std(ddof=1) / math.sqrt(n) if n > 1 else float("nan")
            row[k] = round(mu, 1); row[k + "_ci95"] = round(hw, 1)
            row[k + "_min"] = round(v.min(), 1); row[k + "_max"] = round(v.max(), 1)
            row[k + "_cv_pct"] = round(100 * v.std(ddof=1) / mu, 1) if n > 1 else float("nan")
        row["runs_with_episode"] = sum(1 for r in g if (r["episodes"] or 0) > 0)
        row["lost_inside_total"] = sum(r["lost_inside"] for r in g)
        row["lost_inside_max_run"] = max(r["lost_inside"] for r in g)
        rows.append(row)
    keys = list(rows[0])
    with open(os.path.join(out, "between.csv"), "w") as f:
        f.write(",".join(keys) + "\n")
        for r in rows:
            f.write(",".join(str(r[k]) for k in keys) + "\n")
    for r in rows:
        print(f"{r['block']:>8} {r['cfg']:>4}  n={r['runs']}  mean {r['mean_us']} ± {r['mean_us_ci95']}  "
              f"median {r['median_us']} ± {r['median_us_ci95']}  p99 {r['p99_us']} ± {r['p99_us_ci95']} "
              f"(runs {r['p99_us_min']}–{r['p99_us_max']})  episodes in {r['runs_with_episode']}/{r['runs']}")
    print("->", out)


if __name__ == "__main__":
    main()
