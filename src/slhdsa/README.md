# SLH-DSA (FIPS 205), the SHA2 sets

Gas is that of the execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork). The call and
its answer are in the [README](../../README.md) of the repository.

| Program | Scheme | pk, sig (bytes) | Code (bytes) | Gas |
|---|---|---|---|---|
| SLHDSA128s | FIPS 205 SLH-DSA-SHA2-128s | 32, 7856 | 16,517 | 0.50M to 0.53M |
| SLHDSA128sI | the same, given M' (slh_verify_internal) | 32, 7856 | 16,512 | 0.50M to 0.53M |
| SLHDSA192s | FIPS 205 SLH-DSA-SHA2-192s | 48, 16224 | 10,288 | 8.15M to 8.24M (short message) |

The input is `pk || sig || msg`.

The programs other than SLHDSA128sI are the pure function with an empty context string (M' = 0x00 || 0x00 || M).
Other contexts and the pre-hash variants are reached through the program that takes M' (SLHDSA128sI): the caller
builds M' as FIPS 205 says. The standard lets M' be built outside the module that verifies (10.3), but the pre-hash of
HashSLH-DSA must be computed in a FIPS 140-validated module, which a caller on the EVM is not: through these programs
the pre-hash variants are the caller's computation, checked by nothing. The constant PREFIX of the cores, set to 0,
gives the internal function (units/test_slhdsa_acvp.py). A longer message costs about 20k gas per 128 bytes for
SLHDSA192s.

These are the SHA2 sets: SHA-256 is the precompile, SHA-512 is src/slhdsa/geas/lib/Sha512.eas (about 19.6k gas a
block, 91% of the gas of 192s). The SHAKE sets would take a Keccak permutation for each of about 2,100 hashes.

## SLHDSA128s

It is written for gas: 83,770 + 233.87 gas a step of the chains, 521,065 at the mean of a signature (1,869.86 steps).
units/slhdsa2_gas.py measures this law and prints the instructions by part, and the header of
src/slhdsa/geas/lib/SLHDSA128sCore.eas says how the gas is saved. This program and SLHDSA128sI are under MIT only. The answer is 1 only if the first and last calls of the precompile
succeeded and bit 5 of the last return size is set. The standard SHA-256 precompile returns 32 bytes.
The value check adds 15 gas to a zero-value call. A call carrying ETH reverts with the word 0 after 31 gas
of execution, before the first hash.

SLHDSA128sI is the same program given M' in the place of the message (PREFIX = 0), without the refusal of ETH: NIST's ACVP cases of this set pass
on it, 42 of 42 (units/test_slhdsa_acvp.py). units/test_slhdsa2.py runs both on the signatures of
NIST's ACVP sigGen file and on signatures by OpenSSL, as they are and changed, each answer compared with
ref/slhdsa_ref.py, at gas limits below what a run takes, and assembled for an address where SHA-256 is not;
units/fuzz_slhdsa2.py compares both with the reference on thousands of tampered inputs;
units/slhdsa2_comments.py has geas check every stack comment.

Until 2026-12-30 this program was named SLHDSA128s2, and SLHDSA128s was this repository's first verifier of the set:
SLHDSACore.eas with n = 16, 1,129 bytes of code, 129,396 + 236 gas a step (0.55M to 0.58M). The two answered alike on
every input of the tests (the vectors, the 2,520 inputs of the fuzz, the 410 outside vectors of the audit), and the
first one was removed: its source is in the history, last at commit cd3aeea. It is the one on Sepolia and
hegota-devnet-0. The program of this page is on Ethereum mainnet, at 0x404425e154b6e2ad9502a1bb03df2e27d12313de
([deployments](../../deployments/README.md#ethereum-mainnet-2026-12-30)).

## The SHA-256 precompile

The SLH-DSA programs and SHRINCS call SHA-256 at address 2. Each answers 1 only if its last call returned a hash (the
test is the bit 5 of the size returned, which 32 bytes set: 32 to 63 bytes pass it): on a chain where address 2 has no
code, every call would succeed and compute nothing, and the signature is refused. If a call that hashes the message
fails for want of gas, SHRINCS executes INVALID, and SLHDSA128s and SLHDSA128sI go on with the 64th of the gas that is
left, which does not reach their end: the call fails with no data, and gives no answer, at every gas limit that a
chain has (111,673 limits tried in the audit of 2026-12-24). Two cases that no chain reaches do refuse a valid
signature: as the 1025th call of a stack, where every call fails (SLHDSA192s, SLHDSA128s, SLHDSA128sI; that takes
about 4 x 10^12 gas at the first call), and SLHDSA128s on a message of 100 MB at one gas limit near 19 x 10^9.

Until 2026-12-23 the first SLHDSA128s, SLHDSA192s and SHRINCS did neither: with no code at address 2 the first
SLHDSA128s accepted a signature of zeros and SLHDSA192s a forgery made from one valid signature, and the first
SLHDSA128s answered 0 to a valid signature of a 65,536-byte message at gas limits from 37,250 to 46,075 (findings of
the audit; units/test_slhdsa_env.py runs the first case on the four programs, with a forgery for each core, and the
second on the three that call the precompile for the message, SHRINCS on both its paths). The contracts deployed at
the "earlier code" addresses of deployments/README.md are that code.
