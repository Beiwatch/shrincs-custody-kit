# SHRINCS State Guard (prototype)

> **Prototype. Simulated signing only.** The State Guard runs on the SHRINCS custody
> kit's structural model of the stateful path (`../shrincs_model.py`, in the parent
> folder). It does not use a real SHRINCS implementation, its signatures are not
> real SHRINCS signatures, and it is not production software. It has not been audited.

SHRINCS signs compactly on a **stateful** path, where a counter picks a one-time key for
each signature. If two different messages are ever signed with the same counter, the key
can be forged. Existing SHRINCS libraries already persist the counter before signing and
handle exhaustion (for example the `StateStore` in `bdk-dev`, the `CounterStore` in
`rue-shrincs` and the `StateIO` in `hashsig`). What none of them provides is a custody
layer above that:

- **cross-machine fencing**, so two machines can never sign with one key, including after
  failover;
- **restore detection** for both the signer's own state and the shared coordinator;
- **budget tracking that counts fee bumps and failed rounds**, with warnings and a
  projection of how many days are left.

The State Guard is a small prototype of that layer. It uses Python 3 and the standard
library only.

This folder sits inside the custody kit; the kit's files are in the parent folder.
Run from this folder:

```sh
python3 -I run_tests.py    # 27 unit tests + 7 like-for-like scenarios, about 1 minute
```

The output goes to `results.json`. All temporary files, including those of the kit
scenarios it reuses, are created in a fresh directory in the system temp folder and
deleted afterwards. Nothing else is written to the repository: the kit's modules are
imported read-only, with bytecode caching off.

## Design

```
                 +--------------------------- Coordinator ----------------------------+
                 | per key: epoch (fencing token), active signer, lease expiry,      |
  signer A  ---> | next counter, exhausted flag, stateless-only lock + reason        |
   counter file  | per-key HASH-CHAINED LOG: register, acquire, renew, every         |
   watermark     | signature (path, counter, epoch, signer, purpose), relabel, lock, |
                 | mark_exhausted; each entry commits to the previous hash + seq     |
  signer B  ---> | alerts; budget thresholds already fired                           |
   counter file  | one IMMEDIATE transaction per operation (serialised writes)       |
   watermark     +-------------------------------------------------------------------+
```

- **Coordinator (`guard.Coordinator`).** A shared store with strong consistency. In the
  prototype it is a SQLite file in WAL mode with `synchronous=FULL`, and each operation is
  one `BEGIN IMMEDIATE` transaction. Every operation also has a stepped form (a generator
  that yields at BEGIN, after the body and at COMMIT). The normal call runs exactly those
  steps, which lets the s6 scenario interleave operations in a chosen order. Production
  would use a consensus store (etcd-, ZooKeeper- or Spanner-class), or an HSM or secure
  element with a monotonic counter. Counters are stored as decimal text, because SQLite
  integers stop at 2^63 − 1 and SHRINCS counters reach 2^64 − 1.
- **Hash-chained log.** Entry *n* of a key stores `seq = n`,
  `prev = hash(entry n−1)` (32 zero bytes for entry 1), and
  `hash = SHA-256(prev ‖ canonical JSON [seq, key, kind, body])`. Entries are only ever
  appended. Relabelling a signature as `failed_round` appends a `relabel` entry instead of
  editing the old one.
- **Signer counter file (`guard.LocalState`)** holds `{key, signer, epoch, next, locked}`.
  Writes are atomic and fsynced. In production it would live in the signer's secure
  element or TPM NV index.
- **Signer watermark (`guard.Watermark`)** holds the highest log entry `(seq, hash)` this
  signer has seen *and verified*. It is kept apart from the counter file: a separate file
  in the prototype, a separate rollback-resistant medium or an external witness in
  production.
- **Guarded signer (`guard.GuardedSigner`).** This is the only path to a signature. Every
  `sign(message, purpose)` call:
  1. checks the counter file. It must exist, belong to this key, signer and epoch, hold a
     counter and not be locked; otherwise the key is locked to **stateless-only** and an
     alert is raised;
  2. checks the chain. The coordinator's log, read from the watermark upward, must still
     contain the watermark entry with the same hash, with intact links after it. A lower
     head sequence, or a different hash at the watermark sequence, means the coordinator
     was rolled back. The key is locked stateless-only on the coordinator *and* in the
     signer's own counter file, and a `COORDINATOR_ROLLBACK` alert is raised;
  3. runs one coordinator transaction: fence check (a stale epoch raises `Fenced`, and
     nothing is signed, not even statelessly); a check that the log head has not moved
     since step 2 (otherwise go back to step 2); a check that the counter equals the
     record; then the increment (or the exhaustion mark) is committed and the signature
     is logged with its purpose;
  4. writes and fsyncs the watermark and the counter file;
  5. only then computes and returns the signature.

### Design rules

| Rule | Where in the code | What it does |
|---|---|---|
| 1. Coordinator record | `Coordinator.SCHEMA`, `_reserve_body` | Per key: epoch, active signer, next counter, exhausted flag, stateless-only lock, plus a log of every signature with purpose `payment`, `fee_bump`, `failed_round` or `other`. |
| 2. Fencing | `Coordinator.acquire`, `_fence`, `renew` | Taking the lease always bumps the epoch. Every reservation carries the caller's epoch, and any stale epoch or expired lease is rejected. After a failover the old primary cannot reserve, renew or sign. Taking over a lease that is still live needs `force=True`. |
| 3. Restore detection (signer) | `GuardedSigner._local_counter`, `_reserve_body` | The counter must exactly match the coordinator's record for this epoch. A mismatch, missing state or doubt locks the key stateless-only for good (`RESTORE_SUSPECTED`, `LOCAL_STATE_DOUBT`). The coordinator's value is never handed back to a signer to resume from. |
| 4. Failover | `Coordinator.acquire`, `GuardedSigner.take_over` | The standby gets a new epoch and signs stateless-only, reporting *"stateful budget forfeited on failover; plan key rotation"* (`STATEFUL_FORFEITED`). Any replica it holds is ignored. |
| 5. Order | `_reserve_body`, then `GuardedSigner.sign_steps` | Coordinator commit, then watermark and counter file, then the signature. The exhaustion mark is committed in the same transaction that hands out the last counter. `mark_exhausted` takes the same write lock, and no code path clears the flag. |
| 6. Budget | `Coordinator.budget`, `_budget_warnings` | Used and remaining by purpose; warnings at 50%, 75% and 90%; days left projected from the last 7 days. |
| 7. Coordinator rollback detection | `verify_segment`, `Watermark`, `GuardedSigner.sign_steps` | Hash-chained log plus a per-signer watermark, checked before every reservation (`COORDINATOR_ROLLBACK`). |

## How the rules map to the specification

All spec lines are from the pinned review baseline **PIN-R4-bip**: `SHRINCS/bips` commit
`7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de`. The file is `bip-XXXX.md` (SHA-256
`79c808ad…1283615`) and the section is "On Managing State", L2974-3000;
`bip-XXXX/docs/state.md` (SHA-256 `bc3e2da0…eb641`) is at the same commit. Each line was
re-read at that commit for this table.

This is an older pin. The current draft is BIP 363 (`bip-0363.md`), pinned for the kit at
[`0e04c857`](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md),
where "On Managing State" is L2998-3023 and the same rules appear at L3012-3023
(backup/restore/export L3012-3014, concurrency L3015, increment before signing L3016,
exhaustion L3017, stateless-only without correct state L3023).

| Line | What it says (paraphrased) | Guard behaviour |
|---|---|---|
| bip-XXXX.md L2981 | The counter "must never decrement" | The coordinator only ever moves it forward. `register_key` refuses an existing key, so state is never reset. |
| L2988 | Counters must not be backed up and restored by any mechanism | A restored counter file (rule 3) or a restored coordinator (rule 7) is detected, and the key goes stateless-only. |
| L2989 | Counters must not live in unprotected storage | Not met by the prototype (plain files). See Limits. |
| L2990 | Counters must not be exported and imported into other software | A standby never imports the primary's counter; it forfeits the stateful path (rule 4). |
| L2991 | Implementations must not allow concurrent signing | Single active signer by epoch fencing. A fenced signer cannot sign at all (rule 2). |
| L2992 | Increment the counter in persistent storage *before returning* an FXMSS signature | The guard is stricter: it persists to the coordinator, then the watermark and counter file, *before computing* the signature (rule 5). |
| L2993 | Record exhaustion before signing with the last usable counter; later calls use the stateless path | The flag is set in the same transaction that reserves the last counter, including at 2^64 − 1 (rule 5). L3172-3175 repeat this for callers of `shrincs_sign`. |
| L2995 | The counter is not modified other than by the specified updates | All changes go through `reserve`. The only exception is a test-only fast-forward used to reach the u64 edge in tests. |
| L2996 | Rollback-resistant storage is highly encouraged | The coordinator and the watermark stand in for it. See Limits. |
| L2998 | If correct state is not available (for example after restoring from a static backup), refuse the stateful path | Any doubt, from rule 3, 4 or 7, locks the key to stateless-only. |
| L318 | If the counter is lost, corrupted or otherwise uncertain, refuse stateful signing | As for L2998: corrupt or missing counter files lock the key. |
| docs/state.md L161 | Commit the updated state into *all* storage media before creating the signature | Coordinator, watermark and counter file are all committed before signing. |

**Where this deliberately departs from `docs/state.md`.** In the state guide's
"Redundancy" section, L153-154 and L175 let a signer whose replicated counters disagree
resume statefully from the *highest* (authentic) counter. That conflicts with L2988, L2990
and L2998 of `bip-XXXX.md`. The public review records the conflict in null result
GRV-020152, building on finding FND-000010. Both were filed against the earlier R1
baseline, and the same passage is at the R4 lines above. GRV-020152 also notes that no
text says whether a restored key may ever return to the stateful path. **This prototype
takes the conservative, spec-conformant side:** it never resumes from a replica or a
backup, and a failover forfeits the key's remaining stateful budget. The operator rotates
to a new key instead.

## Results: like-for-like before and after

Each scenario defines **one case list**, and every case runs both ways. "Without guard"
runs the custody kit's own code for that case: its naive signer, its failover models and
its step model of the `bdk-dev` file store. "With guard" replays the same event through
the State Guard. Counts are reused one-time leaves (one key, two messages), summed over
the identical case list. For s9, "without" is the State Guard with the log-chain check
switched off.

| Scenario | Identical cases | Reused, without guard | Reused, with guard |
|---|---|---|---|
| s1 backup/restore (1 and 3 restores) | 2 | 2 | **0** |
| s2 failover (3 signing orders × 4 crash points × lag 0/1/2) | 36 | 17 (in 17 cases) | **0** |
| s3 two signers (independent, partitioned, forced takeover) | 3 | 10 (in 2 cases) | **0** |
| s6 `mark_exhausted` race with rollback (the kit's 2,002 schedules) | 2,002 | 3,726 (in 1,326 schedules) | **0** |
| s7 failover during exhaustion (2 trees × encodings × replica states) | 14 | 18 (in 10 cases) | **0** |
| s8 fee bumps and failed rounds (new) | 1 | 0, and **no warnings** | **0**; 3 warnings and an exhaustion alert |
| s9 coordinator restored from backup (new) | 3 | 10 (in 2 cases) | **0** |
| s9 known limit: coordinator, counter *and* watermark all restored | 1 | 5 | 5 (not detectable; see Limits) |

How each case set is matched:

- **s2.** The kit's crash point "X" means "crash just before step X". The guard ignores
  the requested signing order, because it always persists first, and crashes before the
  same-named step: before `persist` means before the coordinator reservation; before
  `sign` means after the counter file is written; before `release` means after signing.
  In every case the standby gets the same replica (synchronous, 1 behind or 2 behind),
  signs stateless, and the returning primary is fenced.
- **s3.** The three cases are: B starts from its own copy at counter 0; B starts at
  counter 16 (partitioned); B is forced on over A's live lease. A naive signer has no
  lease, so in the kit the forced case behaves like the independent one. With the guard,
  B is refused without force; with force, A is fenced and B signs stateless.
- **s6.** The kit's 2,002 interleavings of 9 `reserve` steps and 5 `mark_exhausted`
  steps are replayed as schedules of the guard's own steps. A process blocked on the
  other's write lock just yields; once a schedule runs out, the remaining steps are
  finished round-robin. Each schedule runs the kit's full chain: counters 0-9 used, the
  counter file rolled back to 3, one signature in flight against the mark, then 5 more
  signatures. The kit's mark-lost sweeps (start counters 7 and 12,345, 4,004 schedules)
  were also replayed. Without the guard the mark is silently lost in 1,064 of them; with
  the guard in 0, and no stateful signature follows a mark.
- **s7.** These are the kit's 14 cases. The guard has a single way of storing exhaustion
  (flag plus counter), so the kit's encoding label is only part of the case name.
- **s9.** Counters 0-4 are signed, the coordinator is snapshotted (with the SQLite backup
  API) together with the signer's counter file, counters 5-9 are signed, both are
  restored, and 5 more signatures are requested. The three cases differ in what happens
  next: (a) nothing, so the restored head is behind the watermark; (b) 8 lease renewals
  on the restored coordinator grow its log past the watermark sequence, so the hash at
  that sequence differs; (c) only the coordinator is restored. Cases (a) and (b) reuse
  counters 5-9 without the chain check and are locked with it. Case (c) is caught by the
  counter check alone, and by the chain check first.

**s8 in detail** (a 512-leaf key; 6 payments a day, rising to 9 after day 20; 35% need a
fee bump and 10% of those a second one; 8% of signing rounds fail after consuming a
counter):

| Day | Alert | Used | Payment / fee bump / failed round | Projected days left |
|---|---|---|---|---|
| 24 | BUDGET_50 | 51.0% | 165 / 68 / 28 | 18.7 |
| 33 | BUDGET_75 | 76.0% | 246 / 101 / 42 | 8.7 |
| 39 | BUDGET_90 | 91.6% | 300 / 121 / 48 | 3.1 |
| 43 | EXHAUSTED | 100% | 332 / 132 / 48 | 0 |

Fee bumps and failed rounds used 35.2% of the stateful budget. The projection made at 50%
(18.7 days) matched the actual end of the stateful path 19 days later. Without the guard,
the same workload ended the stateful path silently on day 43.

**Unit tests:** 27 of 27 pass, covering:
- fencing and lease expiry;
- restored, missing, corrupt and ahead counter files;
- failover forfeit;
- crash ordering;
- exhaustion before the last counter, the u64 edge, and the sticky exhausted mark;
- budget thresholds, projection and relabelling;
- hash-chain tampering, watermark tracking, rollback with the head behind, rollback after
  the log regrows, rollback with the check disabled, and the head moving between the
  check and the reservation.

## Limits

- **Prototype only.** Simulated signing on the custody kit's model, which uses simplified
  hashes and is not byte-compatible with SHRINCS. Not production software. Not audited.
- **Coordinator rollback is only detected relative to what a signer has seen.** The
  chain check catches a coordinator restored to a point *behind* a signer's watermark.
  Two cases slip through:
  - a coordinator rolled back to a point **no signer had yet moved past**. Under the
    guard's ordering that case loses no released signature, but it is not detected;
  - a restore that **also** rolls back the signer's watermark, for example a whole-site
    snapshot that holds the coordinator, the counter file and the watermark. The s9
    limit case shows this: 5 reused leaves with or without the check.

  Production should anchor the head outside anything that can be restored: an **HSM or
  secure-element monotonic counter**, or an **external append-only witness** (a
  transparency log or a separately operated notary) that each reservation's head is
  submitted to and checked against.
- **Local state is in plain files.** This breaks L2989 (no unprotected storage).
  Production would keep the counter file and the watermark in a TPM NV index or secure
  element bound to the signer, on a different medium from the coordinator.
- **No real distribution.** "Machines" are separate signer objects and SQLite connections
  in one process. Network partitions, clock skew across hosts and lease timing are not
  modelled; leases use an injected clock.
- **The signer verifies, but does not authenticate, the coordinator.** The hash chain
  detects a stale or rewritten log, not a malicious coordinator that forges a consistent
  extension. Signed entries or an external witness would be needed for that.
- **Failover is always costly.** By design, any takeover forfeits the key's remaining
  stateful budget. That is the spec-conformant choice, but planned maintenance also needs
  a key rotation, which the guard does not implement.
- **Purposes are declared by the caller.** The guard counts fee bumps and failed rounds as
  labelled; it does not inspect transactions.
- **Stateless signing still requires the lease.** The guard reads L2991 as covering all
  signing, so a fenced signer cannot sign even statelessly. GRV-020152 notes that the text
  does not settle whether this is intended.
