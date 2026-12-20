# State Guard on the real SHRINCS signer (round A3)

Offline. Throwaway test keys only (fresh key per run, deleted afterwards); the funded keys in `keys/` were not opened. Nothing was broadcast.

**Signatures are real SHRINCS signatures** made by the reference `shrincs_sign` from the vendored shrincsnet/bitcoin-dev test framework, commit `b3f02cbb89d73cabfd69ca3e81c2c145d735eb79`, and every one was verified with the reference `shrincs_verify` (93 of 93 verified). Reuse is read from the signature bytes (leaf index and height), not from the signers' bookkeeping.

The guard is `../state-guard/guard.py`, imported unchanged (sha256 `2a28da2d438ec8f469477f7e18c1d02da535b8c37565719eb958e9e62fed91ab`); `guard_real.py` swaps only its model for the reference leaf selection and signer. Primary and standby run as separate OS processes sharing one SQLite coordinator, each with its own local counter file and watermark.

| Scenario | One-time leaves reused WITHOUT guard | WITH guard |
|---|---|---|
| a) failover (standby takes over, primary still active) | 2 | 0 |
| b) signer local state restored from an earlier copy | 4 | 0 |
| c) coordinator restored from backup (hash-chain check) | 4 | 0 |
| &nbsp;&nbsp;known limit: coordinator, counter and watermark all restored | 2 | 2 |

Without guard: (a) and (b) use `real_signer.Key`'s own store-then-sign counter file; (c) is the guard with its log hash-chain check switched off. With guard: (a) the old primary is fenced (nothing signed, not even stateless) and the standby signs stateless only; (b) the exact-match check raises RESTORE_SUSPECTED and locks the key stateless-only; (c) the watermark/hash-chain check raises COORDINATOR_ROLLBACK (or exact-match catches a coordinator restored alone). The limit row (coordinator, counter and watermark all restored together) is the same known limit as in the simulation: it needs a rollback-resistant watermark (TPM/secure element or external witness).

Unit tests: 6 run, passed. Checks: 15/15 pass. Overall: **PASS**. Details: `results_real.json`.

Run: `python3 -I run_real.py`
