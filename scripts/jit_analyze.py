#!/usr/bin/env python3
"""scripts/jit_analyze.py - disassemble the JIT images saved by jit_dump.sh and count what matters.

Usage (laptop, repo root, needs objdump from binutils):
  python3 scripts/jit_analyze.py <jit folder copied from casual-lamb>

Per program: x86 instructions, conditional jumps (about one per field compared in a rule),
indirect jumps (tail calls are compiled to jmp), and memory accesses through %rdi/%rbp-based
addresses (stack and context: in B1 the hand-over of the packet fields goes through the skb
control block, i.e. context loads/stores). Writes <folder>/jit_analysis.csv.
"""
import csv, os, re, subprocess, sys

folder = sys.argv[1]
rows = []
for fn in sorted(os.listdir(folder)):
    if not fn.endswith(".bin"):
        continue
    out = subprocess.run(["objdump", "-D", "-b", "binary", "-mi386:x86-64", os.path.join(folder, fn)],
                         capture_output=True, text=True, check=True).stdout
    ins = [l for l in out.splitlines() if re.match(r"^\s+[0-9a-f]+:\t", l)]
    mn = [l.split("\t")[-1].split()[0] if "\t" in l and l.split("\t")[-1].split() else "" for l in ins]
    cond = sum(1 for m in mn if re.fullmatch(r"j(?!mp)[a-z]+", m))
    jmp_ind = sum(1 for l in ins if re.search(r"\tjmp\s+\*", l))
    calls = sum(1 for m in mn if m.startswith("call"))
    mem_rdi = sum(1 for l in ins if re.search(r"\(%rdi\)", l))
    mem_rbp = sum(1 for l in ins if re.search(r"\(%rbp\)", l))
    cfg, n, name = fn[:-4].split("_", 2)
    rows.append(dict(config=cfg, rules=n[1:], program=name, bytes=os.path.getsize(os.path.join(folder, fn)),
                     x86_insns=len(ins), cond_jumps=cond, indirect_jumps=jmp_ind, calls=calls,
                     ctx_accesses_rdi=mem_rdi, stack_accesses_rbp=mem_rbp))
cols = list(rows[0].keys())
with open(os.path.join(folder, "jit_analysis.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, cols); w.writeheader(); w.writerows(rows)
print(",".join(cols))
for r in rows:
    print(",".join(str(r[c]) for c in cols))
