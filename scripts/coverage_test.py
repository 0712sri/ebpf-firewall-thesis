#!/usr/bin/env python3
"""coverage_test.py - feature-coverage test of scripts/rule_compiler.py (RQ3).

For every supported feature, including its edges (negation, /0 and /32 networks,
port-range boundaries, open ranges, port lists, either-direction ports, fragments,
protocols without ports), one iptables rule is translated with the translator's own
function, compiled as C with the same macros the eBPF firewall uses (src/fw_common.h),
and evaluated on a grid of packets. The result is compared packet by packet with an
independent Python model of the iptables match semantics. Every refused feature is
checked to be refused with its line number.

Usage (repo root):  python3 coverage_test.py scripts/rule_compiler.py
"""
import importlib.util, ipaddress, itertools, os, subprocess, sys, tempfile, shlex

spec = importlib.util.spec_from_file_location("rc", sys.argv[1] if len(sys.argv) > 1 else "scripts/rule_compiler.py")
rc = importlib.util.module_from_spec(spec); spec.loader.exec_module(rc)

TCP, UDP, ICMP, GRE = 6, 17, 1, 47
PNAME = {"tcp": TCP, "udp": UDP, "icmp": ICMP}

# ---------- supported rules: (feature, iptables arguments) ----------
SUPPORTED = [
 ("protocol tcp",                "-p tcp"),
 ("protocol udp",                "-p udp"),
 ("protocol icmp",               "-p icmp"),
 ("source host /32",             "-s 10.1.2.3/32"),
 ("source host, no prefix",      "-s 10.1.2.3"),
 ("source network /24",          "-s 192.168.100.0/24"),
 ("source network /8",           "-s 10.0.0.0/8"),
 ("source network, host bits set", "-s 192.168.100.77/24"),
 ("source /0 (any)",             "-s 0.0.0.0/0"),
 ("negated source /24",          "! -s 192.168.100.0/24"),
 ("negated source /32",          "! -s 10.1.2.3/32"),
 ("negated source /0 (nothing)", "! -s 0.0.0.0/0"),
 ("destination /32",             "-d 10.35.4.4/32"),
 ("destination /16",             "-d 10.35.0.0/16"),
 ("negated destination /16",     "! -d 10.35.0.0/16"),
 ("dport single",                "-p udp -m udp --dport 80"),
 ("dport 0",                     "-p udp --dport 0"),
 ("dport 65535",                 "-p tcp --dport 65535"),
 ("dport range",                 "-p tcp -m tcp --dport 1000:2000"),
 ("dport open range N:",         "-p udp --dport 60000:"),
 ("dport open range :M",         "-p udp --dport :1023"),
 ("dport full range",            "-p tcp --dport 0:65535"),
 ("sport single",                "-p udp --sport 40000"),
 ("sport range",                 "-p tcp --sport 1024:65535"),
 ("multiport dports list",       "-p tcp -m multiport --dports 22,80,443"),
 ("multiport dports with range", "-p udp -m multiport --dports 53,6000:6010"),
 ("multiport sports list",       "-p udp -m multiport --sports 53,123"),
 ("multiport ports (either)",    "-p tcp -m multiport --ports 80,443,5201"),
 ("multiport ports with range",  "-p udp -m multiport --ports 5000:5010,9900"),
 ("src + dst + proto + dport",   "-p tcp -s 10.0.0.0/8 -d 10.35.4.4/32 --dport 22"),
 ("negated src + dport",         "-p udp ! -s 192.168.0.0/16 --dport 5500"),
 ("comment ignored",             "-p udp --dport 80 -m comment --comment \"web test\""),
 ("no match (always)",           ""),
]

# ---------- refused rules ----------
REFUSED = [
 ("connection tracking",   "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"),
 ("state",                 "-m state --state NEW -j ACCEPT"),
 ("rate limit",            "-m limit --limit 5/s -j ACCEPT"),
 ("input interface",       "-i eth0 -j ACCEPT"),
 ("output interface",      "-o eth1 -j ACCEPT"),
 ("REJECT target",         "-p tcp --dport 23 -j REJECT"),
 ("LOG target",            "-p tcp --dport 23 -j LOG"),
 ("negated protocol",      "! -p tcp -j ACCEPT"),
 ("other protocol (gre)",  "-p gre -j ACCEPT"),
 ("negated dport",         "-p tcp ! --dport 80 -j ACCEPT"),
 ("negated multiport",     "-p tcp -m multiport ! --dports 80,443 -j ACCEPT"),
 ("port without protocol", "--dport 80 -j ACCEPT"),
 ("icmp type",             "-p icmp --icmp-type echo-request -j ACCEPT"),
 ("mac match",             "-m mac --mac-source 00:11:22:33:44:55 -j ACCEPT"),
 ("bad port range",        "-p tcp --dport 2000:1000 -j ACCEPT"),
 ("jump to other chain",   "-p tcp -j MYCHAIN"),
]

# ---------- independent reference model of iptables matching ----------
def ref_match(args, pk):
    toks = shlex.split(args); i = 0; neg = False; proto = None
    while i < len(toks):
        a = toks[i]
        if a == "!": neg = True; i += 1; continue
        v = toks[i + 1] if i + 1 < len(toks) else None
        ok = True
        if a == "-p": proto = PNAME[v]; ok = pk["proto"] == proto
        elif a in ("-s", "-d"):
            net = ipaddress.ip_network(v, strict=False)
            addr = ipaddress.ip_address(pk["src"] if a == "-s" else pk["dst"])
            ok = addr in net
        elif a in ("-m", "--comment"): pass
        elif a in ("--dport", "--sport", "--dports", "--sports", "--ports"):
            if pk["frag"] or pk["proto"] not in (TCP, UDP):
                ok = False                     # port matches never match non-first fragments
            else:
                rngs = []
                for part in v.split(","):
                    lo, c, hi = part.partition(":")
                    lo = int(lo) if lo else 0; hi = int(hi) if hi else (65535 if c else lo)
                    rngs.append((lo, hi))
                inr = lambda x: any(lo <= x <= hi for lo, hi in rngs)
                if a in ("--dport", "--dports"): ok = inr(pk["dport"])
                elif a in ("--sport", "--sports"): ok = inr(pk["sport"])
                else: ok = inr(pk["dport"]) or inr(pk["sport"])
        else:
            raise ValueError(a)
        if neg: ok = not ok
        if not ok: return False
        neg = False; i += 2
    return True

# ---------- packet grid ----------
SRCS = ["10.1.2.3", "10.1.2.4", "10.0.0.0", "10.255.255.255", "11.0.0.0", "9.255.255.255",
        "192.168.100.0", "192.168.100.255", "192.168.101.0", "192.168.99.255", "10.35.5.203", "0.0.0.0", "255.255.255.255"]
DSTS = ["10.35.4.4", "10.35.4.5", "10.35.0.0", "10.35.255.255", "10.36.0.0", "10.34.255.255"]
PORTS = sorted({0, 1, 22, 23, 53, 79, 80, 81, 123, 443, 999, 1000, 1001, 1023, 1024, 1999, 2000, 2001,
                4999, 5000, 5010, 5011, 5201, 5500, 5999, 6000, 6010, 6011, 9900, 9999, 40000,
                59999, 60000, 65534, 65535})
def packets():
    for s, d in itertools.product(SRCS, DSTS):
        yield dict(src=s, dst=d, proto=ICMP, sport=0, dport=0, frag=0)
        yield dict(src=s, dst=d, proto=GRE, sport=0, dport=0, frag=0)
    for proto in (TCP, UDP):
        for s in ("10.1.2.3", "192.168.100.77", "11.0.0.0", "192.168.99.255"):
            for d in ("10.35.4.4", "10.36.0.0"):
                for sp, dp in itertools.product(PORTS, PORTS):
                    yield dict(src=s, dst=d, proto=proto, sport=sp, dport=dp, frag=0)
                yield dict(src=s, dst=d, proto=proto, sport=80, dport=80, frag=1)   # non-first fragment

def main():
    pk = list(packets())
    conds = []
    for name, args in SUPPORTED:
        cond, tgt = rc.translate_rule(shlex.split(args + " -j ACCEPT"))
        assert tgt == "ACCEPT"
        conds.append(cond)
    with tempfile.TemporaryDirectory() as tmp:
        c = ["#include <stdio.h>", "#include <stdint.h>",
             "struct pkt { uint32_t src, dst; uint16_t sport, dport; uint8_t proto, has_l4; };",
             "#define IPPROTO_TCP 6", "#define IPPROTO_UDP 17", "#define IPPROTO_ICMP 1",
             # macros copied from src/fw_common.h
             "#define IS_TCP(p)        ((p).proto == IPPROTO_TCP)",
             "#define IS_UDP(p)        ((p).proto == IPPROTO_UDP)",
             "#define IS_ICMP(p)       ((p).proto == IPPROTO_ICMP)",
             "#define DPORT(p, x)      ((p).has_l4 && (p).dport == (x))",
             "#define ANYPORT(p, x)    ((p).has_l4 && ((p).dport == (x) || (p).sport == (x)))",
             "#define SRC_NET(p, net, mask) (((p).src & (mask)) == (net))"]
        for k, cond in enumerate(conds):
            c.append(f"static int r{k}(struct pkt p) {{ return ({cond}) ? 1 : 0; }}")
        c.append(f"static int (*R[])(struct pkt) = {{{', '.join(f'r{k}' for k in range(len(conds)))}}};")
        c.append("int main(void){ unsigned s,d,sp,dp,pr,l4; while(scanf(\"%u %u %u %u %u %u\",&s,&d,&sp,&dp,&pr,&l4)==6){"
                 "struct pkt p={s,d,(uint16_t)sp,(uint16_t)dp,(uint8_t)pr,(uint8_t)l4};"
                 f"for(int k=0;k<{len(conds)};k++) putchar('0'+R[k](p)); putchar('\\n');}} return 0; }}")
        open(f"{tmp}/t.c", "w").write("\n".join(c))
        subprocess.run(["gcc", "-O1", "-o", f"{tmp}/t", f"{tmp}/t.c"], check=True)
        inp = "\n".join(f"{int(ipaddress.ip_address(p['src']))} {int(ipaddress.ip_address(p['dst']))} "
                        f"{p['sport']} {p['dport']} {p['proto']} {int(p['proto'] in (TCP, UDP) and not p['frag'])}" for p in pk)
        out = subprocess.run([f"{tmp}/t"], input=inp, capture_output=True, text=True, check=True).stdout.split()
    bad = 0
    print(f"{len(pk)} packets x {len(SUPPORTED)} supported rules = {len(pk) * len(SUPPORTED)} decisions\n")
    print(f"{'feature':34} {'matched':>8} {'mismatches':>10}")
    for k, (name, args) in enumerate(SUPPORTED):
        mm = 0; hits = 0
        for p, line in zip(pk, out):
            got = line[k] == "1"; exp = ref_match(args, p)
            hits += got; mm += got != exp
            if got != exp and mm <= 3:
                print(f"   MISMATCH {name}: {p} translator={got} iptables={exp}")
        bad += mm
        print(f"{name:34} {hits:8d} {mm:10d}")
    print()
    refused_ok = 0
    print(f"{'refused feature':34} result")
    for name, args in REFUSED:
        text = f"*filter\n:FW_FORWARD - [0:0]\n:FILTER_DROP - [0:0]\n:ALLOW - [0:0]\n-A ALLOW {args}\n" \
               "-A FW_FORWARD -j FILTER_DROP\n-A FW_FORWARD -j ALLOW\n-A FW_FORWARD -j DROP\nCOMMIT\n"
        try:
            rc.compile_file(text); res = "NOT REFUSED"
        except SystemExit as e:
            res = "refused: " + str(e); refused_ok += str(e).startswith("line 5")
        print(f"{name:34} {res}")
    print(f"\nsupported: {bad} mismatches;  refused with line number: {refused_ok}/{len(REFUSED)}")
    sys.exit(1 if bad or refused_ok != len(REFUSED) else 0)

if __name__ == "__main__":
    main()
