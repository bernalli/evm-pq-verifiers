# Deployments

## Ethereum mainnet (2026-12-30)

SLHDSA128s, and ML-DSA-65 with junctions and the key in code, as they are in src/ at commit f8d52b9. They were created
by the deterministic deployer with the salt 0, so each address is a function of the code. The verifiers revert with the
word 0 for what is not a signature. They and MLDSA65Register also refuse a call that sends ETH; the two kernels do not.

| what | address | gas | transaction |
|---|---|---|---|
| MLDSAForward2 (kernel) | `0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3` | 1,574,649 | `0x7ff47107aadcf183d7c112a385475136e0790ae34c74a77b20166174fe088cac` |
| MLDSA65Matrix2 (kernel) | `0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6` | 4,438,839 | `0xef9feabe7d28b71253794d574f6d8cc40f8a956682e4f77219d364d543a4d117` |
| MLDSA65 | `0x999f5435c4d9f9c09208520fdfe51a60654ac5da` | 5,252,493 | `0xd792beb9612c11e01ecc1e15af0a21559636a382b58bbf282b97baa835e9fc82` |
| MLDSA65Register | `0xaa22a11b469ff751f126988b4376a7c43901c5c4` | 3,176,091 | `0x2f7741fb6e447ab4dc9f12e89afab7d4e628f4483c98c9a602e91484eccb0722` |
| SLHDSA128s | `0x404425e154b6e2ad9502a1bb03df2e27d12313de` | 3,623,549 | `0x754ff3391395580c31d2c5c8661caf602be4e3026d518e7c81a32d3a04455ddf` |
| test key, ML-DSA-65, chunk 0 | `0x80ca439a36281fcc680ff8b3f15d7d0600abd66a` | 5,873,378 | `0xca9fcd298d316af61a0543e26fb5268345a13c600a9c79866df1f9fe89024627` |
| test key, ML-DSA-65, chunk 1 | `0x6c30e742361346b8614a4c685ed23c9b831f3051` | 4,781,592 | `0x72bfc99d200364fb139cc917773cccd46e75f1407f42a111d213ca49e034869b` |

- The code at each address is the program's `.hex`, compared after each creation and then on two other nodes.
- The test key is the public key that most vectors of vectors/MLDSA65Standalone.json use. **It is for tests: never keep
  these two addresses as the key of an account.** MLDSA65Register expanded it on chain; the code of each key contract
  is the reference's expansion (compared).
- `eth_call`, every answer as expected: 45 inputs of MLDSA65 on that key (11 signatures that hold), and the 50
  vectors of vectors/SLHDSA128s.json. A contract that calls SLHDSA128s with 37,250 or 46,075 gas on a valid signature
  of a 65,536-byte message gets a failed call, and the word 1 with 2,000,000 gas.
- One verification of each, sent as a transaction: **572,936** gas for MLDSA65 on a message of 32 bytes (tx
  `0x9b57c449fd6faa4b4e2e8903097129c7b95651388842b9f092bc6591395915a7`), of which 488,720 of execution, and
  **665,583** for SLHDSA128s on an empty message (tx
  `0x2544a63a5432b7f59bd02d9b030334d7698af38c06ac048c3b245c9237d00367`).
- In all: 9 transactions and 29,959,110 gas, of which 18,065,621 for the five programs and 10,654,970 for the key.
  [mainnet.json](mainnet.json) is the log of tools/deploy_mldsa.py and deploy_slhdsa.py; MLDSA65 has there the
  name that it had that day, MLDSA65JC2.
