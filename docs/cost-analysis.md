# Cost analysis

All numbers are testnet or local budget measurements. Testnet only, no real funds.

## `ctg estimate verify`

```
$ npx ctg estimate verify sanctions --network testnet
ℹ Estimates for verifying circuit "sanctions" with 5 public signal(s):
ℹ   CPU:     58,300,000 / 400,000,000 insn (14.6%)
ℹ   Memory:  294 KB / 40960 KB (0.7%)
ℹ Verifier contract: circom_verifier
```

The measured release with the real proof (below) is 55.1M, within 6% of the estimate. `ctg estimate verify` only models Circom verifiers, so the Midnight lane is measured directly.

## `ctg estimate deploy` (testnet, simulation only)

Run on 2026-11-30 against the PR #8 head with `npx ctg estimate deploy <contract> --network testnet --source dpo2u-escrow-testnet`. Nothing was signed or submitted.

| Contract | Estimated fee (stroops) | XLM |
| --- | --- | --- |
| compliance-gate | 86,761 | 0.0087 |
| compliance-escrow | 75,534 | 0.0076 |
| compliance-dvp | 58,761 | 0.0059 |
| midnight-verifier | 51,427 | 0.0051 |
| circom-verifier | estimate failed (wasm not uploaded yet, see friction log) | n/a |

These estimates cover only the create-contract call from an existing wasm hash, not the wasm upload, which is most of the real cost: the gate upload cost about 2.15 XLM on testnet against the 0.0087 estimate.

`ctg status --network testnet` shows all five contracts deployed, and `ctg smoke --network testnet` passes its three reads (gate.admin, escrow.gate, midnight_verifier.admin).

## Measured on testnet

| Transaction | CPU instructions | Share of the 400M cap | Fee |
| --- | --- | --- | --- |
| Phase 1 `release` (Groth16, Circom sanctions proof) | 55.1M (local budget) | 14% | 0.0029 XLM |
| Phase 3 `release_midnight` (real TravelRuleGate v12 proof), tx `ef3e413f…bf30` | 328,471,689 | 82% | 0.0162 XLM |
| Phase 4 `settle_midnight` (DvP, both legs), tx `18e0a415…68ed` | 328,713,978 | 82% | 0.0166 XLM |

Deploys are dominated by wasm upload: 0.70 XLM for the 11 phase 1 transactions and 9.995 XLM for phase 3 (the 91 KB Midnight verifier). The Midnight verifier alone is 313M of the 328M; the rest is the gate pins, the context check and the token transfers.

## Phase 1 measured (local budget, real proof)

`compliance-escrow.release` with a real 5-signal Groth16 proof (gate checks + circom-verifier + SAC transfer): **55,091,913 CPU instructions**, about 14% of the 400M cap.

## Phase 2 measured (real Midnight proof)

`midnight-verifier.verify` with a real midnight-zk-stdlib 2.4.0 proof (Poseidon preimage, k=6), through the release wasm: **149,011,495 CPU instructions** (37% of the cap), 2.67 MB memory. Details in `docs/midnight-verifier.md`.

## Measured building blocks (2026-11-23, soroban-sdk 27.0.6 budget, local)

| Operation | CPU instructions |
| --- | --- |
| G1 MSM, 44 points | 67,211,046 |
| G1 MSM, 64 points | 96,650,635 |
| G1 MSM, 100 points | 149,641,894 |
| Pairing check, 2 pairs | 24,063,381 |
| 1,000 Fr mul+add (host) | 16,278,756 |

Transaction cap: 400M instructions. Groth16 reference (Caatinga docs, testnet): 43.1M with 1 public signal, about +3.56M per extra signal; this circuit has 5.
