"""SLHDSA128s against ref/slhdsa_ref.py, this repository's reading of FIPS 205, on signatures made by the package
slh-dsa and on inputs made from them. Every answer of SLHDSA128s must be the reference's, and the signatures as they
are made must be accepted. SLHDSA128sI is run on the same inputs with the two bytes of an empty context before the
message, and must answer the same.

Keys are made from seeds (ref/slhdsa_vectors.py: `keygen`), messages are of 0 to 300 bytes or of 32, and each
(pk, sig, msg) is changed in ways drawn at random: those of units/fuzz_slhdsa.py (a bit anywhere, in the key, in
the message; bytes cut off the end or added; a hash value zeroed, copied, moved one step along its chain; the
signature of another message; 8 random bytes), and a bit flipped in one part of the signature, each part being
drawn as often: R, a FORS secret, a FORS sibling, the value of a chain of a layer, a sibling of a layer's path.
Nothing is random but by the seed.

    .venv/bin/python units/fuzz_slhdsa2.py [signatures, default 60] [changes of each, default 40]
"""

import concurrent.futures
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import pq
import slhdsa
import slhdsa_ref as ref
import slhdsa_vectors
import fuzz_slhdsa

P = ref.P128S
HEAD = 2 * P.n + P.sig


def part(rng, pk, sig, msg):
    """One bit flipped in a part of the signature."""
    n, k, a, ln, hp = P.n, P.k, P.a, P.len, P.hp
    kind = rng.randrange(5)
    if kind == 0:
        at = rng.randrange(n)
    elif kind == 1:
        at = n + rng.randrange(k) * (a + 1) * n + rng.randrange(n)
    elif kind == 2:
        at = n + rng.randrange(k) * (a + 1) * n + n * (1 + rng.randrange(a)) + rng.randrange(n)
    elif kind == 3:
        at = n * (1 + k * (a + 1)) + rng.randrange(P.d) * n * (ln + hp) + n * rng.randrange(ln) + rng.randrange(n)
    else:
        at = n * (1 + k * (a + 1)) + rng.randrange(P.d) * n * (ln + hp) + n * (ln + rng.randrange(hp)) + rng.randrange(n)
    out = bytearray(sig)
    out[at] ^= 1 << rng.randrange(8)
    return pk + bytes(out) + msg


def one(job):
    """The signature number i and `changes` inputs made from it: (inputs, those accepted)."""
    i, changes = job
    par, package = slhdsa_vectors.SETS["SLHDSA128s"]
    new, internal = pq.code_of("SLHDSA128s"), pq.code_of("SLHDSA128sI")
    rng = random.Random("fuzz SLHDSA128s %d" % i)
    pk, sk = slhdsa_vectors.keygen(par, rng.randbytes(16))
    secret = slhdsa.SecretKey(sk, package)
    msg = rng.randbytes(32) if i % 2 else rng.randbytes(rng.randrange(301))
    msg2 = rng.randbytes(len(msg) or 1)
    sig, other = secret.sign_pure(msg), secret.sign_pure(msg2)
    inputs = [(pk + sig + msg, True), (pk + other + msg2, True)]
    for j in range(changes):
        inputs.append((part(rng, pk, sig, msg) if j % 2 else fuzz_slhdsa.changed(rng, par, pk, sig, msg, other), None))
    accepted = 0
    for data, must in inputs:
        says = ref.answer(par, data)
        assert must is None or says == must, "the reference refuses a signature of the package"
        want = pq.ONE if says else pq.REFUSED
        assert pq.run(new, data)[0] == want, "SLHDSA128s differs from the reference on %s" % data.hex()
        assert pq.run(internal, data[:HEAD] + b"\x00\x00" + data[HEAD:])[0] == (want if len(data) >= HEAD else pq.REFUSED), "SLHDSA128sI differs on %s" % data.hex()
        accepted += says
    return len(inputs), accepted


def main(argv):
    count, changes = (int(argv[0]) if argv else 60), (int(argv[1]) if len(argv) > 1 else 40)
    with concurrent.futures.ProcessPoolExecutor(max_workers=min(12, os.cpu_count() or 1)) as pool:
        results = list(pool.map(one, [(i, changes) for i in range(count)]))
    print("%d inputs, %d accepted (%d signatures as they were made): SLHDSA128s and SLHDSA128sI answer every one as the reference does" % (
        sum(r[0] for r in results), sum(r[1] for r in results), 2 * count))


if __name__ == "__main__":
    main(sys.argv[1:])
