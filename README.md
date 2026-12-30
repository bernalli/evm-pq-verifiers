# pq-evm-verifiers

EVM verifiers of signature schemes, written by hand in [geas](https://github.com/fjl/geas), the assembler of Ethereum's
system contracts: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and ECDSA on P-521 (FIPS 186-5); FN-DSA as Thomas Pornin's
fn-dsa anticipates FIPS 206, which is not published; and SHRINCS, a draft BIP. Each verifier is a contract with no
storage and no ABI.

## On Ethereum mainnet

Since 2026-12-30, the codes of this repository:

| Program | | Address | Transaction |
|---|---|---|---|
| SLHDSA128s | verifier, SLH-DSA-SHA2-128s | [`0x404425e154b6e2ad9502a1bb03df2e27d12313de`](https://etherscan.io/address/0x404425e154b6e2ad9502a1bb03df2e27d12313de) | [creation](https://etherscan.io/tx/0x754ff3391395580c31d2c5c8661caf602be4e3026d518e7c81a32d3a04455ddf) |
| MLDSA65JC2 | verifier, ML-DSA-65 | [`0x999f5435c4d9f9c09208520fdfe51a60654ac5da`](https://etherscan.io/address/0x999f5435c4d9f9c09208520fdfe51a60654ac5da) | [creation](https://etherscan.io/tx/0xd792beb9612c11e01ecc1e15af0a21559636a382b58bbf282b97baa835e9fc82) |
| MLDSA65Register | registers an ML-DSA-65 public key | [`0xaa22a11b469ff751f126988b4376a7c43901c5c4`](https://etherscan.io/address/0xaa22a11b469ff751f126988b4376a7c43901c5c4) | [creation](https://etherscan.io/tx/0x2f7741fb6e447ab4dc9f12e89afab7d4e628f4483c98c9a602e91484eccb0722) |
| MLDSAForward2 | kernel that MLDSA65JC2 and MLDSA65Register call | [`0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3`](https://etherscan.io/address/0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3) | [creation](https://etherscan.io/tx/0x7ff47107aadcf183d7c112a385475136e0790ae34c74a77b20166174fe088cac) |
| MLDSA65Matrix2 | kernel that MLDSA65JC2 calls | [`0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6`](https://etherscan.io/address/0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6) | [creation](https://etherscan.io/tx/0xef9feabe7d28b71253794d574f6d8cc40f8a956682e4f77219d364d543a4d117) |

A verification sent to each: [ML-DSA-65](https://etherscan.io/tx/0x9b57c449fd6faa4b4e2e8903097129c7b95651388842b9f092bc6591395915a7), 572,936 gas in all, and
[SLH-DSA-SHA2-128s](https://etherscan.io/tx/0x2544a63a5432b7f59bd02d9b030334d7698af38c06ac048c3b245c9237d00367), 665,583 gas.
[The record](research/deployments/README.md#ethereum-mainnet-2026-12-30) has the rest, and what is on the test networks:
other codes, some of which **answer a bad signature by a call that succeeds**.

## Gas

The execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork). Each scheme has a page with
its programs, their conditions and how they were measured.

| Scheme | Program | Gas | Page |
|---|---|---|---|
| ML-DSA-44, 65, 87 (FIPS 204), key in contract code | MLDSA44JC2, MLDSA65JC2, MLDSA87JC2 | 380k, 489k, 699k | [src/mldsa](src/mldsa/README.md) |
| SLH-DSA-SHA2-128s (FIPS 205) | SLHDSA128s | 0.50M to 0.53M | [src/slhdsa](src/slhdsa/README.md) |
| SLH-DSA-SHA2-192s (FIPS 205) | SLHDSA192s | 8.15M to 8.24M | [src/slhdsa](src/slhdsa/README.md) |
| FN-DSA-512, 1024 (not a standard yet) | FNDSA512, FNDSA1024 | 0.78M to 0.95M, 1.57M to 1.77M | [src/fndsa](src/fndsa/README.md) |
| SHRINCS (BIP 363, a draft) | SHRINCS | 64k to 156k stateful, 0.40M to 0.44M stateless | [src/shrincs](src/shrincs/README.md) |
| ECDSA P-521 (FIPS 186-5) | P521H, with hints in its input | 0.92M to 0.94M (1.53M to 1.83M as a transaction: 28 kB of input) | [src/p521](src/p521/README.md) |
| | P521 | 3.61M to 3.74M | |

### ML-DSA

The default is MLDSA44JC2, MLDSA65JC2 and MLDSA87JC2: ML-DSA.Verify of FIPS 204, with no assumption added.

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Verification, execution | 380k | 489k | 699k |
| Verification, all that a transaction pays | 446k | 570k | 803k |
| Registration of a key, once, execution | 5.9M | 10.6M | 18.9M |

An account gives its standard public key once to `MLDSA44Register` (65, 87), which expands it on chain and creates the
contracts that hold it (the figures are where code costs 200 gas a byte). A verification then takes the addresses of
those contracts, the signature, 600 bytes that anyone computes from the signature and that save hashing, and the
message.

[src/mldsa/README.md](src/mldsa/README.md) has how to use them, their conditions, and the other forms: without the 600
bytes, or with no registration.

## The call

The programs of the first table other than the ML-DSA ones take

    pk || sig || msg

the public key and the signature in the encoding of the scheme's standard, at their standard lengths, and the
message, which is the rest of the input (P521 takes a digest in place of the message, and P521H hints after it). The
ML-DSA families take the inputs that their page says.

| The call | Its data | Meaning |
|---|---|---|
| succeeds | the word 1 | a signature |
| reverts | the word 0 | not a signature |
| fails | nothing | no answer: too little gas, or a kernel that is absent or ran out of gas |

A caller should require success and exactly 32 returned bytes encoding the integer 1. A call to an address with no
code succeeds too and returns nothing. A caller that continues after a bad signature must handle the revert.
Check field lengths before concatenation. The input carries no separate signature length, so the verifier
takes the standard number of signature bytes and reads the following fields at fixed offsets.

Use `STATICCALL` for verification and send zero value to Register. On calls carrying ETH, `SLHDSA128s` and
`MLDSA65JC2` revert with the word 0 and `MLDSA65Register` reverts with empty data. Other programs, including
the kernels, can retain ETH sent to them in a successful call and have no way to send it back.

No input makes a verifier return 1 for a signature that the scheme refuses, in any of the tests; the page of each
scheme has the conditions of its programs.

**The contracts deployed so far are older codes, which return the word 0 in a call that succeeds.** A caller that
looks at nothing but the success of the call accepts every signature there, and a proof frame of EIP-8141 is such a
caller: [research/deployments/README.md](research/deployments/README.md) has the addresses and what they answer. No
program here is made to be the verifier of a proof frame, which gives its verifier other bytes.

## Layout

    src/SCHEME/geas/Name.eas     a verifier; Name.hex beside it is its runtime code, as geas v0.3.3 assembles it
    src/SCHEME/geas/lib/*.eas    what several verifiers include: constants and macros, no code of their own
    src/SCHEME/yul/Name.yul      the same verifier in Yul, for nine of them and their parts, to measure what geas
                                 gives (research/yul/README.md); Name.hex is its code, as solc 0.8.38 compiles it
    src/SCHEME/README.md         the programs of the scheme, their conditions and their figures
    units/                       parts run alone, and the tests (units/README.md)
    ref/                         reference code in Python, and what writes the vectors
    vectors/Name.json            the vectors of the program Name: {"name", "pk", "sig", "msg", "valid"}, in hexadecimal
    tools/pq.py                  build, check, run, test; tools/yul.py for the Yul; tools/layout.py says where files are
    research/                    measurements, what was tried, the audits and the deployments

SCHEME is `mldsa`, `fndsa`, `slhdsa`, `shrincs` or `p521`, and `keccak` for the permutation, which ML-DSA and FN-DSA
both use. ML-DSA has a folder for each parameter set, `src/mldsa/44/`, `65/` and `87/`, each with its own `geas/` and
`yul/`. A name says its scheme and its set, so the tools take a program by its name alone:

    python3 tools/pq.py build            # needs geas v0.3.3 (GEAS=path/to/geas)
    python3 tools/pq.py test MLDSA44     # needs go-ethereum's evm (EVM=path/to/evm); every program if none is named
    forge test -vv                       # deploys each code and runs the same vectors in Foundry

## Tests, audits, deployments

- [units/README.md](units/README.md): the tests, beyond the vectors, and what each one covers.
- [Audit of SLHDSA128s and MLDSA65JC2, 2026-12-30](research/AUDIT-2026-12-30.md) covers the current geas
  runtimes, registration, kernel calls and what a caller must check.
- [research/AUDITS.md](research/AUDITS.md): the audits of 2026-12-23 and 2026-12-24. No input was found on which a
  program accepts what it must not, refuses a valid signature or differs from its reference; a few properties are
  proved on the assembled codes. None of this is a proof of the verifiers.
- [research/deployments/README.md](research/deployments/README.md): what is on Ethereum mainnet (SLHDSA128s, MLDSA65JC2
  and MLDSA65Register, as they are here) and on Sepolia and hegota-devnet-0 (an earlier SLHDSA128s, SHRINCS, and ML-DSA
  with the key in code at the three levels), with the transactions.
- research/CLAIMS.md has the measurements, research/SYNTHESIS.md the options, and research/DEAD-LEVERS.md what was
  tried and does not work.

## Licence

MIT ([LICENSE](LICENSE)). The files ported from other projects name them in their headers.
