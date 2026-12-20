#!/usr/bin/env python3
"""scripts/process_runs.py - analyse a list of NTAS runs in one go.

    python3 process_runs.py runs.txt --seq DIR --series DIR --out DIR

runs.txt, one run per line (lines starting with # are ignored):
    <exp>  <label>  <sent>  [<series file name>]
    41001  a_mix30k_r1   1800000  20261221_101530_a_mix_1000_30000.txt
    41002  b1_mix30k_r1  1800000  20261221_101702_b1_mix_1000_30000.txt
label = <config>_<block>_r<run> (see combine_runs.py); sent = packets pktgen sent (ntas.csv).
For every line: analyze_load.py on DIR/seq_<exp>.txt.gz (+ the series file), then
combine_runs.py on all of them.
"""
import argparse, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("runs"); ap.add_argument("--seq", default=".")
    ap.add_argument("--series", default="."); ap.add_argument("--out", default="load_results")
    ap.add_argument("--high-us", default="1000")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    for line in open(a.runs):
        p = line.split()
        if not p or p[0].startswith("#"):
            continue
        exp, label, sent = p[0], p[1], p[2]
        seq = os.path.join(a.seq, f"seq_{exp}.txt.gz")
        if not os.path.exists(seq):
            print(f"{exp}: {seq} missing, skipped"); continue
        cmd = [sys.executable, os.path.join(HERE, "analyze_load.py"), seq, "--label", label,
               "--sent", sent, "--out", a.out, "--high-us", a.high_us]
        if len(p) > 3:
            cmd += ["--series", os.path.join(a.series, p[3])]
        print(f"{exp} {label}: ", end="", flush=True)
        subprocess.run(cmd, check=False)
    subprocess.run([sys.executable, os.path.join(HERE, "combine_runs.py"), a.out], check=False)


if __name__ == "__main__":
    main()
