"""Trace SLHDSA128s and MLDSA65JC2 from fresh OpenSSL signatures to the calls of their deployed runtimes.

Run with Python 3, OpenSSL 3.5+ and Anvil with IPC and callTracer. Only the local, temporary chain is used.
The contracts are deployed from their creation code. The key contracts are created by MLDSA65Register
with exactly the gas returned by eth_estimateGas.
Send nonzero value to the verifiers and Register and check the reverts, balances and absence of child calls.
For each signature, also check a different message with the same signature, recomputing the junctions.
Check the decoder's bounds before the first kernel call and change each junction bit separately on one
valid call to the complete MLDSA65JC2.

    python3 units/test_verifier_traces.py [path/to/mldsa_65_verify_test.json]

The optional Wycheproof file also runs on go-ethereum's evm (EVM as for tools/pq.py).
"""

import argparse
from contextlib import contextmanager
from hashlib import sha256, shake_256
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "ref")]
import kernels
import mldsa
import mldsa_ckey
import mldsa_junctions
import mldsa_k2pk as k2
import mldsa_register
import pq
import slhdsa_ref as slh


def hex_data(data):
    return "0x" + data.hex()


def connect(node, sock, path):
    sock.settimeout(30)
    for _ in range(500):
        if node.poll() is not None:
            raise RuntimeError("Anvil exited during startup")
        try:
            sock.connect(str(path))
            return
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(.01)
    raise TimeoutError("Anvil IPC did not start")


@contextmanager
def anvil(hardfork="cancun"):
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as sock:
        path = Path(tmp) / "anvil.ipc"
        with subprocess.Popen(["anvil", "--quiet", "--hardfork", hardfork, "--host", "127.0.0.1",
                               "--port", "0", "--no-cors", "--ipc", str(path)]) as node:
            try:
                connect(node, sock, path)
                with sock.makefile("rb") as stream:
                    def rpc(method, *params):
                        request = dict(jsonrpc="2.0", id=1, method=method, params=params)
                        sock.sendall(json.dumps(request).encode() + b"\n")
                        response = json.loads(stream.readline())
                        if "error" in response:
                            raise RuntimeError(method, response["error"])
                        return response["result"]
                    yield rpc
            finally:
                node.terminate()


def transact(rpc, recipient, data, value=0, *, gas=None):
    """Use the node's estimate without a margin unless the caller supplies an explicit limit."""
    call = {"from": rpc("eth_accounts")[0], "to": hex_data(recipient), "data": hex_data(data), "value": hex(value)}
    call["gas"] = rpc("eth_estimateGas", call) if gas is None else hex(gas)
    tx = rpc("eth_sendTransaction", call)
    for _ in range(500):
        receipt = rpc("eth_getTransactionReceipt", tx)
        if receipt is not None:
            break
        time.sleep(.01)
    assert receipt, tx
    return receipt, rpc("debug_traceTransaction", tx, {"tracer": "callTracer"})


def refuse_value(rpc, recipient, data, expected):
    """Check that the value guard runs before the first precompile, kernel or CREATE2."""
    address = hex_data(recipient)
    before = rpc("eth_getBalance", address, "latest")
    for value in (1, 1 << 64):
        receipt, frame = transact(rpc, recipient, data, value, gas=15_000_000)
        assert receipt["status"] == "0x0" and frame.get("error") == "execution reverted", address
        assert int(frame["value"], 16) == value and frame.get("output", "0x") == expected, address
        assert not frame.get("calls") and not receipt["logs"], address
        assert rpc("eth_getBalance", address, "latest") == before, address


def create(rpc, creator, data, expected, code):
    """Send a real creation transaction, then compare its return value and the resulting runtime."""
    receipt, frame = transact(rpc, creator, data)
    assert receipt["status"] == "0x1" and frame["output"] == hex_data(expected), receipt["transactionHash"]
    assert rpc("eth_getCode", frame["output"], "latest") == hex_data(code), receipt["transactionHash"]
    return bytes.fromhex(frame["output"][2:])


def deploy(rpc, name):
    code = kernels.code(name)
    return create(rpc, kernels.DEPLOYER, kernels.SALT + kernels.creation(code), kernels.address(name), code)


def register(rpc, registrar, pk, xpk, *, test_value=False):
    addresses = []
    for i, code in enumerate(mldsa_ckey.codes("MLDSA65", xpk)):
        data = pk + bytes([i])
        expected = mldsa_register.registered(registrar, code)
        if test_value:
            refuse_value(rpc, registrar, data, "0x")
            assert rpc("eth_getCode", hex_data(expected), "latest") == "0x"
        addresses.append(create(rpc, registrar, data, expected, code))
        if test_value:
            refuse_value(rpc, registrar, data, "0x")
        again = rpc("eth_call", {"to": hex_data(registrar), "data": hex_data(data)}, "latest")
        assert again == hex_data(addresses[-1])
    return b"".join(addresses)


def trace(rpc, verifier, data, valid, *, top_only=False):
    call = {"to": hex_data(verifier), "data": hex_data(data)}
    config = {"tracer": "callTracer", "tracerConfig": {"onlyTopCall": top_only}}
    frame = rpc("debug_traceCall", call, "latest", config)
    assert frame.get("error") == (None if valid else "execution reverted"), frame.get("error")
    assert frame["output"] == (pq.ONE if valid else pq.ZERO)
    calls = frame.get("calls", [])
    for child in calls:
        assert child["type"] == "STATICCALL" and "error" not in child and not child.get("calls")
    return calls


def check_slh(rpc, verifier, pk, sig, msg, valid):
    """Compare every address, payload and full SHA-256 result, including both calls for H_msg."""
    calls = trace(rpc, verifier, pk + sig + msg, valid)
    seen = 0

    def digest(data):
        nonlocal seen
        child = calls[seen]
        result = sha256(data)
        assert int(child["to"], 16) == 2 and child["input"] == hex_data(data), ("SHA-256 input", seen)
        assert child["output"] == hex_data(result.digest()), ("SHA-256 output", seen)
        seen += 1
        return result

    # F reads hashlib.sha256 directly. H, T and H_msg use the function in the parameter set.
    with patch.object(slh, "hashlib") as hashes, patch.object(slh.P128S, "big", digest):
        hashes.sha256 = digest
        assert slh.verify(slh.P128S, pk, msg, sig) == valid
    assert seen == len(calls)
    return seen


def check_ml(rpc, addresses, chunks, pk, xpk, sig, msg, valid):
    """Use the full FIPS 204 transform to check the row results of the six-layer implementation."""
    reference = {}
    assert mldsa.verify_internal("MLDSA65", pk, b"\0\0" + msg, sig, reference) == valid
    junctions = mldsa_junctions.junctions("MLDSA65", xpk, sig, msg)
    assert len(junctions) == 600
    calls = trace(rpc, addresses["MLDSA65JC2"], chunks + sig + junctions + msg, valid)
    assert len(calls) == 12
    transforms = []
    for i, poly in enumerate(reference["z"] + [reference["c"]]):
        child = calls[i]
        assert child["to"] == hex_data(addresses["MLDSAForward2"])
        assert len(child["input"]) == len(child["output"]) == 2 + 2048 * 2
        given = k2.unlanes(bytes.fromhex(child["input"][2:]))
        result = k2.unlanes(bytes.fromhex(child["output"][2:]))
        assert max(given) < 2 * mldsa.Q and [x % mldsa.Q for x in given] == poly, ("input", i)
        assert max(result) < 1 << 27 and [x % mldsa.Q for x in result] == k2.six(poly), ("transform", i)
        transforms.append(result)
    matrix, t, tr = k2.unpack("MLDSA65", xpk)
    assert tr == reference["tr"]
    for i, child in enumerate(calls[6:]):
        assert child["to"] == hex_data(addresses["MLDSA65Matrix2"])
        row = k2.row_input(transforms, matrix[i] + [t[i]], reference["h"][i])
        assert child["input"] == hex_data(row), ("matrix input", i)
        assert child["output"] == hex_data(reference["enc"][128 * i:128 * (i + 1)]), ("w1", i)
    return len(calls)


def check_junction_bits(rpc, verifier, chunks, xpk, sig, msg):
    prefix = chunks + sig
    junctions = bytearray(mldsa_junctions.junctions("MLDSA65", xpk, sig, msg))
    assert len(junctions) == 600
    trace(rpc, verifier, prefix + junctions + msg, True, top_only=True)
    for i in range(4800):
        junctions[i // 8] ^= 1 << (i % 8)
        try:
            trace(rpc, verifier, prefix + junctions + msg, False, top_only=True)
        except AssertionError as error:
            raise AssertionError("Wrong result for junction bit %d" % i) from error
        junctions[i // 8] ^= 1 << (i % 8)
    trace(rpc, verifier, prefix + junctions + msg, True, top_only=True)
    print("MLDSA65JC2: 4800 single-bit junction changes reverted with the word 0")


def check_decoder(rpc, addresses, chunks, pk, xpk, sig, msg):
    """Distinguish a rejection by the decoder from a subsequent hash mismatch on the same input."""
    verifier = addresses["MLDSA65JC2"]
    ct, z, hints = sig[:48], sig[48:-61], sig[-61:]
    assert len(z) == 3200

    def rejected_early(modified, case):
        assert len(modified) == len(sig)
        calls = trace(rpc, verifier, chunks + modified + bytes(600) + msg, False)
        assert not calls, ("reached a kernel", case)

    # FIPS 204 Algorithms 8 and 27. Each 20-bit field encodes gamma1 - z[i] in little-endian order.
    # At both endpoints of the allowed range check all six transforms and all six rows. Then move a
    # single coefficient to the first excluded value, keeping all the other fields in range.
    gamma1, beta = 1 << 19, 196
    bound = gamma1 - beta
    for sign in (-1, 1):
        field = gamma1 - sign * (bound - 1)
        packed = (field | (field << 20)).to_bytes(5, "little") * 640
        check_ml(rpc, addresses, chunks, pk, xpk, ct + packed + hints, msg, False)
        word = int.from_bytes(packed, "little")
        for i in range(5 * 256):
            changed = (word - sign * (1 << (20 * i))).to_bytes(3200, "little")
            rejected_early(ct + changed + hints, ("z", i, sign * bound))

    # Algorithm 21. Put all 55 indices in each row in turn, including index 255. Exercise failures
    # of the ordering, cumulative row counts and unused padding independently.
    bad = []
    for row in range(6):
        counts = bytes(row) + bytes([55]) * (6 - row)
        indices = bytes(range(54)) + b"\xff"
        check_ml(rpc, addresses, chunks, pk, xpk, ct + z + indices + counts, msg, False)
        bad.append(indices[:-1] + bytes([53]) + counts)  # duplicate
        bad.append(indices[:-1] + bytes([52]) + counts)  # descending
        bad.append(indices + bytes(row) + bytes([56]) * (6 - row))
        if row:
            bad.append(indices + bytes([55]) * row + bytes([54]) * (6 - row))
    for i in range(55):
        bad.append(bytes(i) + b"\x01" + bytes(60 - i))
    for h in bad:
        assert mldsa.hint_unpack(h, 6, 55) is None
        rejected_early(ct + z + h, ("hints", h.hex()))
    print("MLDSA65JC2: 2560 out-of-range coefficients and %d malformed hint encodings rejected before the kernels" % len(bad))


def signatures(algorithm, lengths):
    """Use ephemeral keys. Check the SubjectPublicKeyInfo prefix before extracting the raw key."""
    if algorithm == "SLH-DSA-SHA2-128s":
        prefix, pk_len, sig_len = bytes.fromhex("3030300b0609608648016503040314032100"), 32, 7856
    else:
        assert algorithm == "ML-DSA-65"
        prefix, pk_len, sig_len = bytes.fromhex("308207b2300b0609608648016503040312038207a100"), 1952, 3309
    with tempfile.TemporaryDirectory() as tmp:
        key, pk_file, message, signature = [Path(tmp) / s for s in ("key", "pk", "msg", "sig")]
        subprocess.run(["openssl", "genpkey", "-algorithm", algorithm, "-out", key], check=True)
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pk_file], check=True)
        public = pk_file.read_bytes()
        assert public.startswith(prefix) and len(public) == len(prefix) + pk_len
        command = ["openssl", "pkeyutl", "-rawin", "-in", message]
        for n in lengths:
            msg = shake_256(algorithm.encode() + n.to_bytes(4, "big")).digest(n)
            message.write_bytes(msg)
            sig = subprocess.check_output(command + ["-sign", "-inkey", key])
            assert len(sig) == sig_len
            signature.write_bytes(sig)
            for data, valid in ((msg, True), (msg + b"\0", False)):
                message.write_bytes(data)
                result = subprocess.run(command + ["-verify", "-pubin", "-inkey", pk_file, "-sigfile", signature],
                                        capture_output=True)
                assert result.returncode == (0 if valid else 1), (algorithm, n, result.stderr)
                if not valid:
                    assert b"Verification Failure" in result.stdout + result.stderr, result.stderr
                yield public[len(prefix):], sig, data, valid


def wycheproof(rpc, addresses, path):
    """Only signatures with a standard length and empty context have a direct JC2 encoding."""
    data = path.read_bytes()
    vectors = json.loads(data)
    assert vectors["algorithm"] == "ML-DSA-65"
    code = pq.code_of("MLDSA65JC2")
    accounts = kernels.kernels("MLDSA65JC2")
    keys = {}
    accepted = refused = skipped = 0
    for group in vectors["testGroups"]:
        pk = bytes.fromhex(group["publicKey"])
        for case in group["tests"]:
            sig, msg = bytes.fromhex(case["sig"]), bytes.fromhex(case["msg"])
            if case.get("ctx") or (len(pk), len(sig)) != mldsa.sizes("MLDSA65"):
                skipped += 1
                continue
            if pk not in keys:
                xpk = k2.expand("MLDSA65", pk)
                chunks = register(rpc, addresses["MLDSA65Register"], pk, xpk)
                held = {}
                for i in (0, 20):
                    address = hex_data(chunks[i:i + 20])
                    held[address] = rpc("eth_getCode", address, "latest")[2:]
                keys[pk] = (xpk, chunks, held)
            xpk, chunks, held = keys[pk]
            assert case["result"] in ("valid", "invalid")
            valid = case["result"] == "valid"
            assert mldsa.verify("MLDSA65", pk, msg, sig) == valid, case["tcId"]
            # Malformed hints have no defined junctions and must be rejected before using them.
            junctions = mldsa_junctions.junctions("MLDSA65", xpk, sig, msg)
            given = chunks + sig + (junctions or bytes(600)) + msg
            calls = trace(rpc, addresses["MLDSA65JC2"], given, valid)
            if junctions is None:
                assert not valid and not calls, case["tcId"]
            out, _ = pq.run(code, given, accounts={**accounts, **held})
            assert out == (pq.ONE if valid else pq.REFUSED), case["tcId"]
            accepted += valid
            refused += not valid
    assert accepted and refused and accepted + refused + skipped == vectors["numberOfTests"]
    print("Wycheproof %s: %d keys, %d accepted, %d refused, %d outside the interface" % (
        sha256(data).hexdigest(), len(keys), accepted, refused, skipped))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wycheproof", type=Path, nargs="?")
    args = parser.parse_args()
    # SLH-DSA hashes 50 bytes before M. SHA-256 padding needs at least 9 bytes.
    # ML-DSA hashes 66 bytes before M. SHAKE256 absorbs 136 bytes per block.
    # Exercise every offset in a block, later padding boundaries and long messages.
    slh_lengths = [*range(64), 68, 69, 70, 71, 4096, 65536]
    ml_lengths = [*range(136), 204, 205, 206, 207, 340, 341, 342, 343, 4096, 65536]
    with anvil() as rpc:
        names = ["SLHDSA128s", "MLDSAForward2", "MLDSA65Matrix2", "MLDSA65Register", "MLDSA65JC2"]
        addresses = {name: deploy(rpc, name) for name in names}
        for name in ("SLHDSA128s", "MLDSA65JC2", "MLDSA65Register"):
            refuse_value(rpc, addresses[name], b"", "0x" if name == "MLDSA65Register" else pq.ZERO)
        count = 0
        for pk, sig, msg, valid in signatures("SLH-DSA-SHA2-128s", slh_lengths):
            if valid and len(msg) == 32:
                refuse_value(rpc, addresses["SLHDSA128s"], pk + sig + msg, pq.ZERO)
            count += check_slh(rpc, addresses["SLHDSA128s"], pk, sig, msg, valid)
        print("SLHDSA128s: %d signatures and %d changed messages, %d SHA-256 calls checked" % (
            len(slh_lengths), len(slh_lengths), count))

        count, key = 0, None
        for pk, sig, msg, valid in signatures("ML-DSA-65", ml_lengths):
            if key != pk:
                key, xpk = pk, k2.expand("MLDSA65", pk)
                chunks = register(rpc, addresses["MLDSA65Register"], pk, xpk, test_value=True)
            count += check_ml(rpc, addresses, chunks, pk, xpk, sig, msg, valid)
            if valid and len(msg) == 32:
                junctions = mldsa_junctions.junctions("MLDSA65", xpk, sig, msg)
                refuse_value(rpc, addresses["MLDSA65JC2"], chunks + sig + junctions + msg, pq.ZERO)
                check_decoder(rpc, addresses, chunks, pk, xpk, sig, msg)
                check_junction_bits(rpc, addresses["MLDSA65JC2"], chunks, xpk, sig, msg)
        print("MLDSA65JC2: %d signatures and %d changed messages, %d kernel calls checked" % (
            len(ml_lengths), len(ml_lengths), count))
        print("Both verifiers and MLDSA65Register refused 1 wei and 2^64 wei before any child call")
        if args.wycheproof:
            wycheproof(rpc, addresses, args.wycheproof)


if __name__ == "__main__":
    main()
