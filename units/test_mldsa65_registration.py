"""Run MLDSA65Register and MLDSA65 as transactions on a fresh Anvil chain.

For each chunk find the first gas limit that produces the address. Send a transaction with one
less, then retry with exactly eth_estimateGas. Check the code, the registration trace and the
effect on MLDSA65 after each transaction. Check both orders of creation and the dependency on each
kernel when the key is already registered.

    python3 units/test_mldsa65_registration.py [--hardfork cancun|prague|osaka]
"""

import argparse

from test_verifier_traces import anvil, deploy, hex_data, trace, transact
import kernels
import mldsa
import mldsa_ckey
import mldsa_junctions
import mldsa_k2pk as k2
import mldsa_register
import pq


def minimum(rpc, registrar, data, target):
    """Find the creation threshold independently of the estimate. A node may round its estimate up."""
    call = {"from": rpc("eth_accounts")[0], "to": hex_data(registrar), "data": hex_data(data)}
    config = {"tracer": "callTracer", "tracerConfig": {"onlyTopCall": True}}
    estimate = int(rpc("eth_estimateGas", call), 16)
    # 100,000 covers the intrinsic cost but cannot pay for code deposit on this chain.
    low, high = 100_000, 15_000_000
    while low + 1 < high:
        mid = (low + high) // 2
        frame = rpc("debug_traceCall", {**call, "gas": hex(mid)}, "latest", config)
        if "error" in frame:
            low = mid
        else:
            assert frame.get("output") == target, ("successful registration without the address", mid)
            high = mid
    assert estimate >= high, (estimate, high)
    return high, estimate


def check_transforms(pk, index, calls):
    """Only chunk 1 expands t1. Compare every polynomial with the public key's 10-bit fields."""
    assert len(calls) == (6 if index else 0)
    for row, child in enumerate(calls):
        assert child["type"] == "STATICCALL" and child["to"] == hex_data(kernels.address("MLDSAForward2"))
        assert "error" not in child and not child.get("calls")
        start = 32 + 320 * row
        t1 = mldsa.bits_le(pk[start:start + 320], 10, 256)
        poly = [mldsa.Q - (x << 13) for x in t1]
        assert child["input"] == hex_data(k2.lanes(poly))
        out = bytes.fromhex(child["output"][2:])
        assert len(out) == 2048
        values = k2.unlanes(out)
        assert max(values) < 1 << 27 and [x % mldsa.Q for x in values] == k2.six(poly)


def check_chunk(rpc, registrar, pk, index, code, target):
    data = pk + bytes([index])
    address = hex_data(target)

    def nonce():
        return int(rpc("eth_getTransactionCount", hex_data(registrar), "latest"), 16)

    before = nonce()
    # Exercise CREATE2 refusal independently of gas. An occupied address cannot be overwritten.
    for method, argument in (("anvil_setNonce", "0x1"), ("anvil_setCode", "0x00")):
        snapshot = rpc("evm_snapshot")
        try:
            rpc(method, address, argument)
            existing = rpc("eth_getCode", address, "latest")
            receipt, frame = transact(rpc, registrar, data, gas=15_000_000)
            assert receipt["status"] == "0x0" and frame.get("error") == "execution reverted"
            assert frame.get("output", "0x") == "0x" and frame["calls"][-1]["type"] == "CREATE2"
            assert nonce() == before and rpc("eth_getCode", address, "latest") == existing
        finally:
            restored = rpc("evm_revert", snapshot)
            assert restored

    least, estimate = minimum(rpc, registrar, data, address)
    receipt, frame = transact(rpc, registrar, data, gas=least - 1)
    assert receipt["status"] == "0x0" and frame.get("error") == "execution reverted"
    assert frame.get("output", "0x") == "0x" and not receipt["logs"]
    creation = frame["calls"][-1]
    assert creation["type"] == "CREATE2" and creation.get("error") == "out of gas"
    assert nonce() == before and rpc("eth_getCode", address, "latest") == "0x"

    receipt, frame = transact(rpc, registrar, data, gas=estimate)
    assert receipt["status"] == "0x1" and frame["output"] == address
    assert nonce() == before + 1 and rpc("eth_getCode", address, "latest") == hex_data(code)
    check_transforms(pk, index, frame["calls"][:-1])
    creation = frame["calls"][-1]
    assert creation["type"] == "CREATE2" and creation["to"] == address and "error" not in creation
    assert creation["input"] == hex_data(mldsa_ckey.creation(code)) and creation["output"] == hex_data(code)
    print("Chunk %d: minimum %d, estimate %d, used %d, code %d bytes" % (
        index, least, estimate, int(receipt["gasUsed"], 16), len(code)))

    # Re-registration may be a successful no-op. It must still return the address and avoid CREATE2.
    receipt, frame = transact(rpc, registrar, data)
    assert receipt["status"] == "0x1" and frame["output"] == address
    assert nonce() == before + 1 and rpc("eth_getCode", address, "latest") == hex_data(code)
    check_transforms(pk, index, frame.get("calls", []))


def check_dependencies(rpc, registrar, pk, verifier, valid, expected):
    """A missing kernel gives no answer. A missing key chunk gives a signature refusal."""
    for kernel in ("MLDSAForward2", "MLDSA65Matrix2"):
        snapshot = rpc("evm_snapshot")
        try:
            rpc("anvil_setCode", hex_data(kernels.address(kernel)), "0x")
            for i, target in enumerate(expected):
                # Even a repeat registration computes the chunk before checking its code hash.
                receipt, frame = transact(rpc, registrar, pk + bytes([i]), gas=3_000_000)
                if i == 1 and kernel == "MLDSAForward2":
                    assert receipt["status"] == "0x0" and frame.get("error") == "execution reverted"
                    assert frame.get("output", "0x") == "0x"
                else:
                    assert receipt["status"] == "0x1" and frame["output"] == hex_data(target)
                assert all(child["type"] != "CREATE2" for child in frame.get("calls", []))
            receipt, frame = transact(rpc, verifier, valid, gas=1_000_000)
            assert receipt["status"] == "0x0" and frame.get("error") == "execution reverted"
            assert frame.get("output", "0x") == "0x"
        finally:
            restored = rpc("evm_revert", snapshot)
            assert restored
        assert len(trace(rpc, verifier, valid, True)) == 12


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hardfork", choices=("cancun", "prague", "osaka"), default="cancun")
    args = parser.parse_args()
    vector = next(v for v in pq.vectors_of("MLDSA65Standalone") if v["name"] == "a message of 32 bytes")
    pk, sig, msg = (bytes.fromhex(vector[key]) for key in ("pk", "sig", "msg"))
    assert vector["valid"] and mldsa.verify("MLDSA65", pk, msg, sig)
    xpk = k2.expand("MLDSA65", pk)
    codes = mldsa_ckey.codes("MLDSA65", xpk)
    with anvil(args.hardfork) as rpc:
        print("Anvil fork", args.hardfork)
        deploy(rpc, "MLDSAForward2")
        deploy(rpc, "MLDSA65Matrix2")
        registrar = deploy(rpc, "MLDSA65Register")
        verifier = deploy(rpc, "MLDSA65")
        expected = [mldsa_register.registered(registrar, code) for code in codes]
        assert len(expected) == 2 and list(map(len, codes)) == [21121, 16993]
        for data in (b"", pk, pk + b"\x00\x00", pk + b"\x02", pk + b"\xff"):
            receipt, frame = transact(rpc, registrar, data)
            assert receipt["status"] == "0x1" and frame.get("output", "0x") == "0x" and not frame.get("calls")

        def request(message):
            junctions = mldsa_junctions.junctions("MLDSA65", xpk, sig, message)
            return b"".join(expected) + sig + junctions + message

        valid = request(msg)
        # A caller may register the chunks in either order. The order in the request to MLDSA65 is fixed.
        snapshot = rpc("evm_snapshot")
        for i in (1, 0):
            assert not trace(rpc, verifier, valid, False), "incomplete key reached a kernel"
            receipt, frame = transact(rpc, registrar, pk + bytes([i]))
            assert receipt["status"] == "0x1" and frame["output"] == hex_data(expected[i])
        assert len(trace(rpc, verifier, valid, True)) == 12
        assert not trace(rpc, verifier, expected[1] + expected[0] + valid[40:], False)
        restored = rpc("evm_revert", snapshot)
        assert restored

        for i, code in enumerate(codes):
            assert not trace(rpc, verifier, valid, False), "incomplete key reached a kernel"
            check_chunk(rpc, registrar, pk, i, code, expected[i])
        receipt, frame = transact(rpc, verifier, valid)
        assert receipt["status"] == "0x1" and frame["output"] == pq.ONE
        receipt, frame = transact(rpc, verifier, request(msg + b"\0"), gas=1_000_000)
        assert receipt["status"] == "0x0" and frame.get("error") == "execution reverted" and frame["output"] == pq.ZERO
        check_dependencies(rpc, registrar, pk, verifier, valid, expected)
        print("MLDSA65: both creation orders passed, incomplete and reversed keys refused")
        print("MLDSA65: valid signature accepted, changed message refused, both kernels required")


if __name__ == "__main__":
    main()
