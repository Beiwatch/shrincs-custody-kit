# State Guard on the real SHRINCS signer

**Prototype. SHRINCSnet signet and test coins only. Not audited, not for production.**

## What this shows, in plain English

A SHRINCS key can make a small number of compact "stateful" signatures. Each one uses up a
one-time key chosen by a counter. If the same counter is ever used twice, on two different
messages, an attacker can start forging signatures. Ordinary custody habits cause exactly
this: a standby signer takes over while the primary is still running, or a signer is
restored from a backup.

[State Guard](../state-guard/) is a small layer that sits in front of the signer. Before any
stateful signature it checks with a shared coordinator: Does this signer hold the current
lease? Does its local counter match the coordinator's record exactly? Does the
coordinator's hash-chained log still extend the last entry this signer saw? If any answer is
no, it refuses the stateful path. The key can then still sign with the larger stateless
signature, but never with a counter that might already be used.

The first version of State Guard ran on a simulated model. This folder runs the **same guard
code, unchanged**, on the **real SHRINCS reference signer**:

1. **Offline**, with throwaway keys: before/after tests in which every signature is a real
   SHRINCS signature, checked by the reference verifier. Without the guard, failover and
   restores produce real counter reuse. With the guard there is none.
2. **On SHRINCSnet**: three real transactions, the last one signed after a live failover. The
   old primary was refused, and the standby could only sign statelessly, as the rules require.

## The three SHRINCSnet transactions

All three are confirmed. Explorer: <https://mempool.shrincsnet.com>

| Tx | What it shows |
|---|---|
| tx1 [`9c39171c…e0fb`](https://mempool.shrincsnet.com/tx/9c39171cfe192f8e065fd884c14919219773a39df3a707c22acc4fc0bc83e0fb) (block 6575) | A real SHRINCS **stateful** spend (548-byte signature, counter 0) from key 1 to key 2. It was signed with `real_signer.py` before the guard was added (`spend1.py`). |
| tx2 [`00fa0a16…ae0b`](https://mempool.shrincsnet.com/tx/00fa0a1691174b7dbb15e40042c8bc12270534eb7ed71e2dce74a3036a5fae0b) (block 6852) | The first spend **through State Guard** (`sign_tx2.py`). Primary and standby run as separate processes on a fresh coordinator. The primary holds the epoch-1 lease and signs **statefully** (548 bytes, counter 0, coordinator then at counter 1). It sends 5,000,000 sats back to key 2 and 4,998,000 to key 1. |
| tx3 [`fec0d42d…bf86`](https://mempool.shrincsnet.com/tx/fec0d42da5f69aee246a4bac078e202170853ecb197556c6eaeb3816f9c9bf86) (block 6855) | The **failover** (`a4_failover.py`). The standby takes the lease (epoch 2) while the old primary's lease is still valid. The old primary is refused and signs nothing. The standby can then only sign **statelessly** (5,777 bytes) and spends tx2's 5,000,000-sat output to key 1 (fee 4,686 sats, 3 sat/vB). |

The old primary's exact refusal, from `a4_failover_log.json`:

```
Fenced: stale epoch 1 for primary (current epoch 2 held by standby)
```

Its lease renewal was refused too (`cannot renew: stale epoch`), and its local state was left
unchanged. The coordinator log for the key reads `register, signature (stateful, tx2),
acquire (epoch 2), lock (STATEFUL_FORFEITED), signature (stateless, tx3)`.

## Offline before/after results

`run_real.py`: one-time leaves reused, counted from the signature bytes (leaf index and
height). Every run uses a fresh throwaway key. 93 of 93 signatures verified with the
reference `shrincs_verify`.

| Scenario | Reuse WITHOUT guard | WITH guard |
|---|---|---|
| a) Failover: standby takes over while the primary still thinks it is active | 2 | 0 |
| b) Signer's local state restored from an earlier copy (2 cases) | 4 | 0 |
| c) Coordinator restored from backup, hash-chain check (3 cases) | 4 | 0 |
| Known limit: coordinator, counter **and** watermark all restored at once | 2 | 2 |

"Without guard" means `real_signer.Key`'s own store-then-sign counter file for (a) and (b),
and the guard with its log hash-chain check switched off for (c). In (a), without the
guard, both processes made valid signatures on different messages with the same counter.
That is the forgery condition. With the guard, the old primary is fenced and the standby
signs stateless only. Details are in `RESULTS.md` and `results_real.json`.

## Rerun the offline tests

Needs Python 3.9+ and git. No network is used except the one-time fetch.

```
sh fetch_vendor.sh        # shallow sparse checkout of shrincsnet/bitcoin-dev @ b3f02cbb into ./vendor
python3 -I selftest.py    # real signer self-test (throwaway key)
python3 -I run_real.py    # unit tests + before/after scenarios; rewrites results_real.json, RESULTS.md
```

`run_real.py` uses the State Guard in the sibling folder `../state-guard/` and the custody
kit model one folder up, both unchanged. It takes about a minute: each stateless signature
takes several seconds in the pure-Python reference code. Its "funded keys not modified"
check is trivially true here, because this folder has no `keys/`.

`spend1.py`, `sign_tx2.py` and `a4_failover.py` are the exact scripts used for tx1-tx3. They
need the private test keys, which are not published, and they refuse to sign twice.
`sign_tx2.py --rehearse DIR` and `a4_failover.py --rehearse DIR` run the same path on
throwaway keys.

## Files

| File | Purpose |
|---|---|
| `guard_real.py` | Imports `../state-guard/guard.py` unchanged and swaps in the reference leaf selection and signer. Every signature is verified before release. Also the per-process signer worker. |
| `real_signer.py` | Real SHRINCS keys, store-then-sign counter file, P2MR output and witness. |
| `run_real.py`, `test_guard_real.py`, `selftest.py` | Offline scenarios, unit tests, signer self-test. |
| `spend1.py`, `sign_tx2.py`, `a4_failover.py`, `make_key.py` | Scripts used on SHRINCSnet. |
| `tx1/2/3.clean.hex` | The signed transactions as broadcast. |
| `a4_failover_log.json` | Failover log: coordinator log and alerts, both signers' states, refusal. |
| `results_real.json`, `RESULTS.md` | Offline results. |
| `fetch_vendor.sh` | Fetches the reference code (not included here). |

## Limits

- **Everything restored at once.** If the coordinator, the signer's counter **and** its
  watermark are all rolled back to the same consistent earlier point, nothing left can tell
  the difference, and counters are reused (the limit row above). Closing this needs a
  watermark in rollback-resistant storage (a TPM or secure-element monotonic counter) or an
  external append-only witness. The prototype keeps it in an ordinary file.
- **Failover forfeits the stateful budget.** A standby never inherits a counter: it may not
  be copied or restored (bip-XXXX L2988, L2990). After a takeover the key is
  stateless-only, so signatures become about 10x larger. Plan key rotation.
- **Prototype coordinator.** SQLite on one machine stands in for a replicated consensus
  store or an HSM. The guard is only as strong as the coordinator's consistency and its
  protection from rollback.
- **Reference code.** The vendored SHRINCS code calls itself test-only: slow, not
  constant-time. Keys here are SHRINCSnet test keys with no value.
- Not audited. Small scale: one key, two signers, a handful of real transactions.

## Prior art

None of the ideas here is new. Their need for stateful hash-based signatures is documented:

- **RFC 10033**, *Hash-Based Signatures: State and Backup Management* (T. Wiggers, K. Bashiri,
  S. Kölbl, J. Goodman, S. Kousidis; Informational, September 2026),
  <https://www.rfc-editor.org/rfc/rfc10033>. Section 1 already says that if a stateful
  private key "is distributed to multiple signers at the same time, implementers must ensure
  that they never use the same OTS key. This may require synchronization between all
  signers." It also says backups must not roll back to a state where used one-time keys
  are available again (Section 2.3). It covers alternatives such as sectorization, where
  each device gets its own disjoint range of one-time keys.
- **J. Kelsey, S. Lucks, N. Lang**, *Turning Hash-Based Signatures into Distributed
  Signatures and Threshold Signatures* ("Haystack"), IACR Communications in Cryptology, 2025,
  published by NIST at
  <https://csrc.nist.gov/pubs/journal/2025/07/turning-hash-based-signatures-into-distributed-sig/final>.
  It splits an LMS/XMSS key among multiple trustees, so that one-time-key reuse would need
  several of them to fail the same way.
- The SHRINCS specification's own "On Managing State" rules (bip-XXXX L2974-3000 at the
  older pin `7bfbd444`; BIP 363 L2998-3023 at `0e04c857`) are what
  the guard enforces.

**This work's contribution is applying these ideas to SHRINCS custody on SHRINCSnet.** That
means leases with epoch fencing, an exact-match counter check, a hash-chained log with a
per-signer watermark, and stateless-only failover, built on the real SHRINCS signer and
demonstrated with real signatures and real signet transactions. It does not invent them.

## License

MIT, as the rest of this repository. The fetched reference code keeps its own licenses
(`vendor/bitcoin-dev/COPYING`; `crypto/shrincs.py` is CC0-1.0 OR MIT upstream).
