"""SLHDSA128s and SLHDSA128sI: what is tested of them besides their vectors, NIST's ACVP file
(units/test_slhdsa_acvp.py) and the fuzz (units/fuzz_slhdsa2.py).

1. The ladders. Each of the 34 ladders that a computed jump enters has a JUMPDEST at FIRST_RUNG + 16 d after its
   PC for every digit d, 0 to 15, and the step d there writes the position d.
2. Other makers of signatures. NIST's ACVP sigGen file (every case of this set: internal, pure with contexts,
   pre-hash), and OpenSSL (ref/slhdsa_openssl.py: messages of 0 to 300 bytes, contexts of 0 to 255 bytes, each
   signature run with its context and without). Each is also run with a bit changed in the signature and with a
   signature of 7,855 and of 7,857 bytes. Each is run on SLHDSA128sI as pk || signature || M', and when M' starts
   with 0 || 0 and the signature has its length, on SLHDSA128s as pk || signature || message. The answer must be
   the one known beforehand, and ref/slhdsa_ref.py's.
3. Gas limits. A valid input and an invalid one, each at limits below what it takes: the run must fail. No
   limit gives an answer, so none gives a wrong one: a call of the precompile that fails for want of gas leaves
   too little for the program to end.
4. No precompile. The program assembled with another address than 2 for SHA-256, where there is no code (every
   call succeeds and returns nothing), or code that reverts, or that returns 31 bytes, or none: the answer is 0
   on valid inputs and on inputs made so that what the hashes do not write is what is compared (every 16 bytes
   of the signature are PK.root). On this `evm` the precompile itself cannot be taken away.

    python3 units/test_slhdsa2.py [limits for each input, default 150]
"""

import concurrent.futures
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import pq
import layout
import slhdsa_openssl
import slhdsa_ref as ref
import slhdsa_vectors
import test_slhdsa_acvp

P = ref.P128S
HEAD = 2 * P.n + P.sig
POOL = concurrent.futures.ThreadPoolExecutor(max_workers=8)
SIGGEN_URL = slhdsa_vectors.ACVP_URL.replace("sigVer", "sigGen")
SIGGEN_SHA256 = "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347"
SIGGEN_FILE = os.path.join(ROOT, ".scratch", "slhdsa", "dl", "sigGen-internalProjection.json")


def said(out, expected, what):
    assert out == (pq.ONE if expected else pq.REFUSED), "%s: %s, expected %d" % (what, out, expected)


def ladders(name):
    code = bytes.fromhex(pq.code_of(name))
    found, at = 0, 0
    while True:
        at = code.find(bytes.fromhex("580156"), at)         # PC ADD JUMP
        if at < 0:
            break
        for d in range(16):
            rung = at + 3 + 16 * d
            assert code[rung] == 0x5b, "%s: no JUMPDEST at the rung %d of the ladder at %d" % (name, d, at)
            if 2 <= d <= 14:
                assert code[rung + 1:rung + 5] == bytes([0x60, d, 0x60, 0x56]), "%s: the rung %d of the ladder at %d writes another position" % (name, d, at)
        assert code[at + 4:at + 9] == bytes.fromhex("5f61005653") and code[at + 20:at + 24] == bytes.fromhex("61005653"), "steps 0 and 1 of the ladder at %d" % at
        found, at = found + 1, at + 3
    assert found == 34, "%s: %d ladders" % (name, found)
    return found


def nist():
    """The signatures of this set in ACVP's sigGen file, which is downloaded once and must be the pinned one."""
    if not os.path.exists(SIGGEN_FILE):
        os.makedirs(os.path.dirname(SIGGEN_FILE), exist_ok=True)
        with urllib.request.urlopen(SIGGEN_URL) as page:
            open(SIGGEN_FILE, "wb").write(page.read())
    data = open(SIGGEN_FILE, "rb").read()
    assert hashlib.sha256(data).hexdigest() == SIGGEN_SHA256, "not the pinned ACVP file"
    return [("sigGen tgId %d tcId %d" % (group["tgId"], t["tcId"]), bytes.fromhex(t["pk"]), test_slhdsa_acvp.encoded(group, t), bytes.fromhex(t["signature"]), True)
            for group in json.loads(data)["testGroups"] if group["parameterSet"] == P.name for t in group["tests"]]


def openssl(count=48):
    """Signatures by OpenSSL, each with its context, and with none: valid then only if it was made with none."""
    rng = random.Random("OpenSSL SLHDSA128s")
    asked = [(rng.randbytes(48), rng.randbytes(32) if i % 3 == 0 else rng.randbytes(rng.randrange(301)),
              b"" if i % 2 else rng.randbytes(rng.choice((1, 19, 255)))) for i in range(count)]
    made = list(POOL.map(lambda a: slhdsa_openssl.sign(*a), asked))
    cases = []
    for i, ((seed, msg, context), (pk, sig)) in enumerate(zip(asked, made)):
        cases.append(("OpenSSL %d" % i, pk, bytes([0, len(context)]) + context + msg, sig, True))
        if context:
            cases.append(("OpenSSL %d, no context" % i, pk, b"\x00\x00" + msg, sig, False))
    return cases


def second_source():
    new, internal = pq.code_of("SLHDSA128s"), pq.code_of("SLHDSA128sI")
    for name, cases in {"NIST's ACVP sigGen": nist(), "OpenSSL": openssl()}.items():
        rng = random.Random(name)
        changed = []
        for what, pk, m, sig, valid in cases:
            other = bytearray(sig)
            other[rng.randrange(len(sig))] ^= 1 << rng.randrange(8)
            changed += [(what + ", a bit changed", pk, m, bytes(other), False), (what + ", a byte short", pk, m, sig[:-1], False),
                        (what + ", a byte more", pk, m, sig + b"\x00", False)]

        def one(case):
            what, pk, m, sig, valid = case
            data = pk + sig + m
            assert slhdsa_openssl.answer_internal(data) == valid, "%s: ref/slhdsa_ref.py says otherwise" % what
            said(pq.run(internal, data)[0], valid, "SLHDSA128sI, " + what)
            direct = 0
            if m[:2] == b"\x00\x00" and len(sig) == P.sig:
                said(pq.run(new, pk + sig + m[2:])[0], valid, "SLHDSA128s, " + what)
                direct = 1
            return valid, direct
        results = list(POOL.map(one, cases + changed))
        print("%s: %d signatures, %d cases, %d valid: SLHDSA128sI and the reference answer each as they must, %d also on SLHDSA128s" % (
            name, len(cases), len(results), sum(r[0] for r in results), sum(r[1] for r in results)))


def inputs():
    vectors = json.load(open(os.path.join(ROOT, "vectors", "SLHDSA128s.json")))
    valid = next(v for v in vectors if v["valid"] and "32 bytes" in v["name"])
    invalid = next(v for v in vectors if "PK.root, last bit" in v["name"])
    return [bytes.fromhex(v["pk"] + v["sig"] + v["msg"]) for v in (valid, invalid)]


def limits(count):
    rng = random.Random("limits")
    for name in ("SLHDSA128s", "SLHDSA128sI"):
        code = pq.code_of(name)
        for data in inputs():
            data = data[:HEAD] + b"\x00\x00" + data[HEAD:] if name.endswith("I") else data         # M' for the one that is given it
            out, full = pq.run(code, data)
            assert out in (pq.ONE, pq.REFUSED)
            tried = sorted(set(list(range(full - 60, full)) + [rng.randrange(full) for _ in range(count)] + [1, 20, 100, 400, 1000]))
            answers = list(POOL.map(lambda limit: pq.run(code, data, gas=limit)[0], tried))
            assert all(a is None for a in answers), "%s gives an answer with less gas than it takes: %s" % (name, [(l, a) for l, a in zip(tried, answers) if a is not None][:5])
            assert pq.run(code, data, gas=full)[0] == out
            print("%s: an input answered %s with %d gas fails at each of %d limits below it" % (name, out[-1], full, len(tried)))


def elsewhere(name, address):
    """The code of the program `name` with SHA256 = `address`."""
    with tempfile.TemporaryDirectory() as copy:
        layout.copy_geas(copy)
        core = os.path.join(copy, layout.geas_lib("SLHDSA128sCore") + ".eas")
        text, changed = re.subn(r"^#define SHA256 = 2 ", "#define SHA256 = %d " % address, open(core).read(), flags=re.M)
        assert changed == 1
        open(core, "w").write(text)
        run = subprocess.run([pq.GEAS, "-a", layout.geas(name) + ".eas"], capture_output=True, text=True, cwd=copy)
        assert run.returncode == 0 and not run.stderr, run.stderr
        return run.stdout.strip()


def no_precompile():
    address = 0xc8
    callees = {"no code": None, "code that reverts": "5f5ffd", "code that returns 31 bytes": "601f5ff3", "code that returns nothing": "5f5ff3"}
    valid, invalid = inputs()
    root = valid[P.n:2 * P.n]
    made = valid[:2 * P.n] + root * (P.sig // P.n) + valid[HEAD:]       # every hash value of the signature is PK.root
    zeros = bytes(HEAD + 32)
    for name in ("SLHDSA128s", "SLHDSA128sI"):
        code = elsewhere(name, address)
        assert len(code) == len(pq.code_of(name))
        for what, callee in callees.items():
            accounts = {"0x%040x" % address: callee} if callee is not None else {"0x%040x" % (address + 1): "00"}
            for data in (valid, invalid, made, zeros):
                out, gas = pq.run(code, data, accounts=accounts)
                assert out == pq.REFUSED, "%s with %s at the address of SHA-256: %s" % (name, what, out)
        print("%s: with no SHA-256 at the address it calls (%s), 4 inputs refused each" % (name, ", ".join(callees)))


def main(argv):
    for name in ("SLHDSA128s", "SLHDSA128sI"):
        print("%s: %d ladders, a JUMPDEST at each of their 16 entries" % (name, ladders(name)))
    second_source()
    limits(int(argv[0]) if argv else 150)
    no_precompile()


if __name__ == "__main__":
    main(sys.argv[1:])
