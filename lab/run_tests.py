#!/usr/bin/env python3
"""Run pq-doctor against faults at known places. It never sees the answer.
usage: run_tests.py [ROUNDS] [FILTER | -EXCLUDE]"""
import json, os, pathlib, platform, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
# what to test, as a command inside the container; the repository is /app
ARCH = {"x86_64": "amd64"}.get(platform.machine(), "arm64")
TOOL = os.environ.get("PQ_DOCTOR", f"dist/pq-doctor-linux-{ARCH}").split()
LAB = pathlib.Path(__file__).with_name("in-lab.sh")
# fault: (expected cause, true hop; None = must refuse to answer; "-" = no block)
CASES = {"none": ("none", "-")}
for k in (1, 2, 3, 4):
    CASES[f"rst-size@r{k}"] = ("size", k)
    CASES[f"drop-size@r{k}"] = ("size", k)
CASES |= {
    "rst-mlkem@r2": ("mlkem", 2), "drop-mlkem@r3": ("mlkem", 3), "drop-early@r3": ("size", 3),
    "server-single-read": ("no-reassembly", 5), "drop-noicmp@r3": ("size", None),
    "icmp-port@r3": ("size", 3), "icmp-admin@r3": ("size", None),
    # the routers of the faulty branch are mute: a wide answer is the honest one
    "drop-size@r3y+ecmp-long+rpfilter": ("size", 4),
    # packet loss, 2 % on each of the 5 links in each direction (about 18 % per round trip)
    "none+loss2": ("none", "-"), "rst-size@r2+loss2": ("size", 2), "rst-mlkem@r4+loss2": ("mlkem", 4),
    "drop-size@r3+loss2": ("size", 3), "drop-mlkem@r1+loss2": ("mlkem", 1),
    # load balancing: fault before the split, on one branch, on both, on branches of unequal length
    "none+ecmp": ("none", "-"), "rst-size@r1+ecmp": ("size", 1), "rst-size@r3+ecmp": ("size", 3),
    "drop-mlkem@r3+ecmp": ("mlkem", 3), "drop-size@r3,r3x+ecmp": ("size", 3),
    "rst-mlkem@r3+ecmp-long": ("mlkem", 3), "drop-size@r3y+ecmp-long": ("size", 4),
    "rst-size@r3+loss2+ecmp": ("size", 3), "drop-size@r3+loss2+ecmp-long": ("size", 3),
    # stress: 5 % per link and direction, about 40 % per round trip. "Unknown" is fine, wrong is not.
    "none+loss5": ("none", "-"), "rst-size@r3+loss5": ("size", 3), "drop-mlkem@r2+loss5": ("mlkem", 2),
}

def run(case):
    t = time.monotonic()
    p = subprocess.run([LAB, case, *TOOL, "10.0.4.2", "--max-hops", "9", "--json"],
                       capture_output=True, text=True, timeout=240)
    try:
        r = json.loads(p.stdout)
    except ValueError:
        return case, "CRASH", "crash: " + p.stderr[-400:], 0
    cause, hop = CASES[case]
    loc = r.get("location")
    where = f"hops {loc['low']}-{loc['high']} ({loc['evidence']})" if loc else r.get("note") or "-"
    good = r["cause"] == cause and (loc is None if hop in (None, "-") else bool(loc) and loc["low"] <= hop <= loc["high"])
    # a fault on one branch must be reported as partial, any other fault as total
    n = (r.get("flows") or {}).get("pq_blocked", 0)
    partial = "+ecmp" in case and "@r3" in case and "r3," not in case
    good &= n == 0 if hop == "-" else 0 < n < 12 if partial else n == 12
    wide = bool(loc) and loc["high"] - loc["low"] > 1
    if good and wide != ("rpfilter" in case):
        verdict = "WIDE"                        # right, but less precise than it should be
    elif hop == "-" or good:
        verdict = "PASS" if good else "WRONG"
    else:                                       # admitting ignorance is not lying
        verdict = "UNSURE" if r["cause"] == cause and loc is None else "WRONG"
    return case, verdict, f"cause={r['cause']:<14} {where}", time.monotonic() - t

rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 1
only = sys.argv[2] if len(sys.argv) > 2 else ""
with ThreadPoolExecutor(16) as ex:
    res = list(ex.map(run, [c for c in CASES if (only[1:] not in c if only[:1] == "-" else only in c)] * rounds))
for case, good, text, t in sorted(res):
    print(f"{good:<6} {case:<33} {text}  [{t:.0f}s]")
n = {v: sum(r[1] == v for r in res) for v in ("PASS", "UNSURE", "WIDE", "WRONG", "CRASH")}
print("\n" + "  ".join(f"{k} {v}" for k, v in n.items()))
sys.exit(bool(n["WIDE"] or n["WRONG"] or n["CRASH"]))
