#!/usr/bin/env python3
"""scripts/bitrate_compare.py - compare DPMI bitrate output with stability_check.py (Table 3.7).

Usage (laptop, repo root):
  python3 scripts/bitrate_compare.py <bitrate folder> bench/testbed/ntas/stability_2k_rates.csv

For every file bitrate_<exp>_<iface>_<samples per s>.txt it takes the last number on each line
as the bit rate of that interval, leaves out the first second and the last partial interval
(as stability_check.py does), and computes CV = sd / mean. With 64 B packets the CV of the bit
rate equals the CV of the packet rate, so the two columns should agree.
"""
import csv, os, re, statistics as st, sys

folder, ref = sys.argv[1], sys.argv[2]
refcv = {}
for r in csv.DictReader(open(ref)):
    iv = float(r["interval_s"])
    refcv[(r["exp"], "d01", iv)] = float(r["in_cv_pct"])
    refcv[(r["exp"], "d00", iv)] = float(r["out_cv_pct"])
print(f"{'exp':>6} {'card':>4} {'interval':>8} {'DPMI CV %':>10} {'ours CV %':>10}")
for fn in sorted(os.listdir(folder)):
    m = re.match(r"bitrate_(\d+)_(d0[01])_(\d+)\.txt$", fn)
    if not m: continue
    exp, iface, sps = m.group(1), m.group(2), int(m.group(3))
    vals = []
    for line in open(os.path.join(folder, fn)):
        nums = re.findall(r"[-+]?\d*\.?\d+(?:[eE][-+]?\d+)?", line)
        if nums and not line.lstrip().startswith("#"):
            vals.append(float(nums[-1]))
    vals = vals[sps:-1]                         # drop the first second and the last partial interval
    if len(vals) < 10:
        print(f"{exp:>6} {iface:>4} {1/sps:8.3f}  too few lines - check the file format"); continue
    cv = st.pstdev(vals) / st.mean(vals) * 100
    ours = refcv.get((exp, iface, 1 / sps))
    print(f"{exp:>6} {iface:>4} {1/sps:8.3f} {cv:10.2f} {ours if ours is not None else float('nan'):10.2f}")
