#!/usr/bin/env python3
"""The gas of SLHDSA128s and of SLHDSA128sI, on signatures by OpenSSL (ref/slhdsa_openssl.py) of messages of 32
bytes with an empty context.

The gas does not depend on the answer, only on how many steps the chains of the seven one-time signatures run, which
the message and the signature give (`steps`). For each program the law gas = fixed + slope x steps is fitted by least
squares, and printed with what it gives at the mean number of steps of a signature (1,869.86)
and at the most (3,570: every digit 0).

Then the gas of the instructions of SLHDSA128s, the price of the precompile's calls left out, by part of the
verification, on the first of the signatures: what `evm run --trace` counts between the calls.

The script fails if a signature takes more than 80 gas away from the law that src/slhdsa/README.md states.

    python3 units/slhdsa2_gas.py [signatures, default 64]
"""

import collections
import concurrent.futures
import json
import os
import random
import statistics
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import slhdsa_openssl

MEAN, MOST = 1869.86, 3570
STATED = {"SLHDSA128s": (83770, 233.865), "SLHDSA128sI": (83755, 233.865)}        # the second does not test the value of the call: 15 less


def law(steps, gas):
    """gas = fixed + slope x steps, by least squares, and the residuals' bounds."""
    mx, my = statistics.mean(steps), statistics.mean(gas)
    slope = sum((x - mx) * (y - my) for x, y in zip(steps, gas)) / sum((x - mx) ** 2 for x in steps)
    fixed = my - slope * mx
    rest = [y - fixed - slope * x for x, y in zip(steps, gas)]
    return fixed, slope, min(rest), max(rest)


def traced(code, data):
    """Each instruction that a run executes at depth 1: (pc, opcode, gas it took)."""
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "code"), "w").write(code)
        open(os.path.join(tmp, "input"), "w").write("0x" + data.hex())
        out = subprocess.run([pq.EVM, "run", "--codefile", os.path.join(tmp, "code"), "--inputfile", os.path.join(tmp, "input"),
                              "--trace", "--trace.format", "json"], capture_output=True, text=True)
    steps = [json.loads(line) for line in (out.stderr + out.stdout).splitlines() if line.startswith("{") and '"pc"' in line]
    top = [s for s in steps if s.get("depth", 1) == 1]
    number = lambda v: int(v, 16) if isinstance(v, str) else v
    return [(a["pc"], a.get("opName", a["op"]), number(a["gas"]) - number(b["gas"])) for a, b in zip(top, top[1:])]


def parts(code, data):
    """The gas of the instructions of a run, the calls left out, by part of the verification. The parts are told
    by the calls: 2 for H_msg, 13 a FORS tree, T_k, then in each of the 7 layers the steps of the chains, T_len and
    9 of the path."""
    run = traced(code, data)
    count = collections.Counter(pc for pc, op, gas in run)
    calls = sorted(set(pc for pc, op, gas in run if op == "STATICCALL"))
    own = lambda low, high: sum(gas for pc, op, gas in run if low <= pc < high and op != "STATICCALL")
    looped = [pc for pc in count if count[pc] == 7]
    first, last = min(looped), max(looped)
    price = collections.Counter()
    for pc, op, gas in run:
        if op == "STATICCALL":
            price[pc] += gas
    t_k = next(pc for pc in calls if price[pc] == 280)
    t_len = next(pc for pc in calls if price[pc] == 7 * 412)
    before_t_k = max(pc for pc in calls if pc < t_k)
    step = min(pc for pc in calls if pc > first)
    entered = max(pc for pc, op, gas in run if pc < step and op == "JUMP")
    ended = max(pc for pc, op, gas in run if pc < t_len and op == "JUMPDEST" and count[pc] == 7)
    return [("the input, the first hash of H_msg", own(0, calls[0] + 1)), ("the second", own(calls[0] + 1, calls[1] + 1)),
            ("the digest, the regions, the first FORS leaf", own(calls[1] + 1, calls[2] + 1)), ("the FORS trees", own(calls[2] + 1, before_t_k + 1)),
            ("T_k, and what is before the layers", own(before_t_k + 1, first)), ("the layers' heads, to their first chain", own(first, entered + 1)),
            ("the 35 chains of each layer", own(entered + 1, ended + 1)), ("T_len, the paths, the layers' ends", own(ended + 1, last + 1)),
            ("the answer", own(last + 1, 1 << 24)), ("all the instructions", sum(gas for pc, op, gas in run if op != "STATICCALL")),
            ("the calls of the precompile", sum(gas for pc, op, gas in run if op == "STATICCALL"))]


def main(argv):
    rng = random.Random("gas of SLHDSA128s")
    asked = [(rng.randbytes(48), rng.randbytes(32)) for _ in range(int(argv[0]) if argv else 64)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        signatures = [(pk, sig, msg) for (seed, msg), (pk, sig) in zip(asked, pool.map(lambda a: slhdsa_openssl.sign(*a), asked))]
        steps = [slhdsa_openssl.steps(pk, sig, b"\x00\x00" + msg) for pk, sig, msg in signatures]
        print("%d signatures of a message of 32 bytes, an empty context, %d to %d steps:" % (len(steps), min(steps), max(steps)))
        for name, prefix in (("SLHDSA128s", b""), ("SLHDSA128sI", b"\x00\x00")):
            code = pq.code_of(name)
            runs = list(pool.map(lambda s: pq.run(code, s[0] + s[1] + prefix + s[2]), signatures))
            assert all(out == pq.ONE for out, gas in runs), "%s refuses a signature" % name
            fixed, slope, low, high = law(steps, [gas for out, gas in runs])
            print("  %-11s (%d bytes) %7.0f + %7.3f x steps (within %+.0f to %+.0f)   at %.2f: %7.0f   at %d: %7.0f" % (
                name, len(code) // 2, fixed, slope, low, high, MEAN, fixed + slope * MEAN, MOST, fixed + slope * MOST))
            away = max(abs(gas - STATED[name][0] - STATED[name][1] * x) for x, (out, gas) in zip(steps, runs))
            assert away <= 80, "%s: %.0f gas away from the law of src/slhdsa/README.md" % (name, away)
            print("  %-11s each within %.0f gas of the stated %d + %.3f x steps" % ("", away, *STATED[name]))
    pk, sig, msg = signatures[0]
    print("the instructions by part, on the first signature (%d steps):" % steps[0])
    for name, gas in parts(pq.code_of("SLHDSA128s"), pk + sig + msg):
        print("  %-46s %9d" % (name, gas))


if __name__ == "__main__":
    main(sys.argv[1:])
