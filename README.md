# SHRINCS custody stress-test kit

## At a glance

| | |
|---|---|
| **Proposed** (not active on Bitcoin) | [SHRINCS](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md) is BIP 363, a **draft** signature scheme designed for post-quantum resistance (Status: Draft, L11). It specifies the scheme, not its activation. Waystone, which would let Bitcoin outputs use it, is an unactivated draft proposal. |
| **Tested here** | Counter-handling custody scenarios on a simulation model of the SHRINCS stateful path (`s1`-`s8`). [State Guard](state-guard/), a prototype that refuses the stateful path when state is doubtful, in simulation and then [on the real SHRINCS reference signer](state-guard-real/), including three confirmed spends on SHRINCSnet, a test network. A [recovery drill](recovery-drill/): a wallet rebuilt from its documented backup alone and successfully spent in this test, statelessly and without its old counter (confirmed on SHRINCSnet; not a guarantee across future spec changes, other wallet configurations, or Bitcoin mainnet). |
| **Still unverified before real funds** | Byte-compatibility of the simulation model with the spec (it isn't). Published SHRINCS test vectors (not run). The pinned wallet implementations (read, not built or run). Any deployment of replicated counters or split counter ranges (modeled scenarios only). Recovery of a multi-key (2-of-3) wallet from backups. An audit. Activation on Bitcoin. |

See [Evidence](#evidence) for what each result rests on, and
[How it works, and its limits](#how-it-works-and-its-limits).

**Spec pin.** Sizes and state rules in this revision are checked against the
[BIP 363 draft at `SHRINCS/bips` `0e04c857`](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md).
Earlier references used older pins, and their line numbers differ: State Guard cites
`bip-XXXX.md` at `7bfbd444` ("On Managing State" was L2974-3000 there; it is L2998-3023 at
`0e04c857`), and the scenarios below cite `SHRINCS.md` at `shrincs-bip` `aba7b302` /
`4a01ad55`.

An open test suite for post-quantum custody scenarios with
[SHRINCS](https://github.com/SHRINCS/shrincs-bip). SHRINCS is a hash-based signature
scheme proposed for Bitcoin. Its compact signatures come from a **stateful** path: every
signature uses a one-time key chosen by a counter. If the same one-time key ever signs two
different messages, anyone who sees both signatures can start forging. This kit turns
everyday custody operations into executable scenarios. Each one checks whether the
counter-handling patterns a signer might follow keep the stateful path safe, and shows
what happens when they don't.

**For custodians and auditors:** [CHECKLIST.md](CHECKLIST.md) is a yes/no custody readiness
checklist that maps each control to the spec lines and the kit scenario that tests it.

Plain Python 3, standard library only. Nothing to install.

```sh
python3 -I run_all.py           # all eight scenarios, about 10 seconds
python3 -I run_all.py --quick   # skip the real forgery search in scenario 1
```

The full output is written to `results.json`. Temporary state files are created in
`_run/` and deleted afterwards.

## How it works, and its limits

- **The models are written from the specification.**
  - **Exact:**
    - the parameters;
    - the leaf-selection function `shrincs_sf_leaf_select`;
    - the WOTS+C rules: the signer uses the smallest grinding counter, and the verifier
      accepts any counter that gives the required constant sum.

    These follow `SHRINCS.md` at `SHRINCS/shrincs-bip` commit `4a01ad55`.
  - **Simplified:** the hash functions are tagged SHA-256 truncated to 16 bytes. The model
    is therefore **not** byte-compatible with SHRINCS and cannot be checked against
    official test vectors.
  - **What the simplification doesn't affect:** the forgery odds are counted exactly from
    the spec's own rules. They don't depend on which hash function is used.
- **Implementations were analysed by reading their code at pinned commits. None was
  built or run.**
  - Scenario 6 is a step-by-step model of one function pair in the `bdk-dev` wallet. Each
    step makes the same system call as the cited source line, on your own filesystem. The
    wallet code itself is not executed.
- **Results are for the stated commits only.** Later versions may differ.
- **The stateless component uses FIPS 205 (SLH-DSA) algorithms with a non-standard
  parameter set** (BIP 363 L192-195). It is not one of the standardized SLH-DSA parameter
  sets.
- **Replicated counters and split counter ranges are modeled scenarios, not established
  compliant deployments.** Scenarios 2, 3 and 7 show what happens under these patterns in
  the model. The draft forbids backing up, restoring, exporting or importing counters, and
  forbids concurrent signing (BIP 363 L3012-3015). Whether a given replicated or
  range-split design meets those rules has to be argued for that design.
- **Stateful signature size is a range.** It runs from 548 to 4,615 bytes (BIP 363 L88,
  L462-463). An unbalanced tree grows with each use, while a balanced tree gives larger
  constant-size signatures (L62-63). The SHRINCSnet reference code at `b3f02cbb` uses a
  64-bit leaf index (maximum 4,619 bytes), while the pinned draft uses 32 bits (L433).
- **What the draft requires of a stateful signer** ("On Managing State", L2998-3023):
  persist the counter advance before computing a stateful signature (L3016), record
  exhaustion before using the last counter (L3017), never sign concurrently (L3015), and
  sign only on the stateless path if correct state is not available (L3023).
- **"Safe after a restore" means only that stateless signing doesn't depend on the old
  counter.** It does not mean a seed alone recovers a wallet. A restore also needs the
  original spending policy: the SHRINCS tree parameters and any co-signers. Check that the
  rebuilt locking script matches before relying on it.

## The eight scenarios

| # | Scenario | What goes wrong in a naive signer | What passes |
|---|---|---|---|
| 1 | **Restore from an old backup.** A signer's state is restored from yesterday's snapshot, and it then signs a new transaction (for example a fee bump). | The restored counter points to a one-time key that has already signed something else. Each restore adds another signature on that key. | A signer that checks its counter against rollback-resistant storage (for example a TPM counter) notices the restore and signs only on the stateless path. |
| 2 | **Failover mid-signing.** The primary machine crashes at each step of signing, and a standby takes over. | Releasing a signature before saving the counter, or a standby whose copy of the state is even one signature behind, reuses a key. | Save the incremented counter before any signature leaves the signer, and use synchronous replication or no replication. |
| 3 | **Two signers, one key.** The same seed is loaded on two machines, each with its own counter. | Leaf selection is a fixed function of the counter, so the two machines collide on their very first signatures. | Give each machine a disjoint counter range, or use one shared, locked counter. |
| 4 | **One key in two branches of a script tree.** | A counter kept per branch or per descriptor reuses a key, because the branches sign different messages. | One counter per public key, with the signed message committing to its branch. |
| 5 | **A high-volume signer reaches the end of its budget.** | A 64-bit counter that wraps at the largest tree size goes back to a key it has already used. | Record "exhausted" before using the last counter, then sign only on the stateless path. |
| 6 | **Race in `bdk-dev`'s file state store** between `reserve` (which takes a lock) and `mark_exhausted` (which doesn't, and shares the same temp file). | The emergency "stop stateful signing" mark can be silently undone. After a state rollback, that lets one-time keys keep being reused. | A known issue, already on file; see below. |
| 7 | **The key runs out during a failover.** The primary uses every stateful leaf and records "exhausted" before its last signature, then fails over to a standby. | A standby that is behind signs again on leaves the primary already used, one for each signature it is behind. If exhaustion is stored as a separate flag that doesn't reach the standby, the last leaf is signed twice. | The exhausted state is replicated synchronously before any further signing. Storing exhaustion as "counter past the end" means the mark always travels with the counter, except at the 64-bit limit. |
| 8 | **Cross-key state overwrite without `key_id` binding.** Two distinct keys (`K_A`, `K_B`) store or replicate bare counters with no key identifier. | A misrouted sync or swapped file with a lower counter rolls `K_A` back and silently reuses leaves. A higher or exhausted counter skips leaves or exhausts `K_B` early with no reuse alert; a monotonic-only merge (`max`) blocks rollback but still skips or exhausts `K_B`. | Bind every persisted and synced record to its `key_id` and reject mismatched or untagged records; if a key's own file on disk was swapped, refuse the stateful path. |

## Results

Run on the code in this repository.

| Check | Result |
|---|---|
| S1: naive signer, one restore | 2 messages on one one-time key |
| S1: spec-following signer, three restores | stateful path refused each time; no reuse |
| S1: forgery odds per hash attempt, 2 messages on one key | median 2^-38.9, range 2^-53.0 to 2^-26.1 (200 trials) |
| S1: forgery odds per hash attempt, 3 messages on one key | median 2^-25.0, range 2^-33.1 to 2^-16.5 (200 trials) |
| S1: forgery search, 4 messages on one key | an unsigned "pay attacker" message forged in 132,113 attempts; it verifies under the honest key in the model |
| S2: save the counter before signing, synchronous standby | no reuse at any crash point |
| S2: release before saving, or a standby 1-2 signatures behind | reuse |
| S3: two independent counter stores | 5 of 5 signature pairs reuse a key |
| S3: disjoint counter ranges | no reuse |
| S4: one counter per branch | reuse |
| S4: one counter per key | no reuse; a branch-X signature fails for branch Y |
| S5: leaf selection over every counter (unbalanced depths 1-255, balanced depths 1-16 checked exhaustively, depths 17-64 at the edges) | injective; no problems found |
| S5: 64-bit counter that wraps | reuses leaf 0 |
| S5: exhaustion recorded before the last counter | the last signature is stateful, every later one stateless |
| S6: all 2,002 orderings, counter 7 | 802 safe; **464 lose the mark silently**; 400 report an error; 336 fail closed (corrupt state file) |
| S6: all 2,002 orderings, counter 12345 | 802 safe; **600 lose the mark silently**; 600 report an error |
| S6: after rolling the state back to counter 3 (counters 0-9 already used), then 5 more signatures | no race: at most 1 key reused; race: 6 keys reused in 480 orderings (80 of them silent) |
| S7: synchronous standby (either way of storing exhaustion) | 0 leaves reused; all 5 standby signatures stateless |
| S7: standby 1, 2 or 4 signatures behind | exactly 1, 2 or 4 leaves reused, then stateless |
| S7: counter replicated but the separate "exhausted" flag lost | 1 leaf (the last) reused |
| S7: exhaustion stored as "counter past the end", flag-loss case | 0 reused: the mark is the counter itself |
| S7: balanced depth 64 with a 64-bit counter stored as "past the end" | the counter wraps to 0 on the primary itself, so leaf 0 is reused even with synchronous replication; a separate flag is needed there |
| S8: bare counter, `K_B` (`ctr=1`) overwrites `K_A` (`ctr=5`) | 4 leaves reused (counters 1-4; sample leaf per-try odds 2^-36.7) |
| S8: bare or monotonic-only counter, `K_A` (`ctr=5` or exhausted) overwrites `K_B` (`ctr=1`) | 0 reused, 4 leaves silently skipped (or premature stateless fallback when `K_A` is exhausted) |
| S8: key-bound `{key_id, ctr}` store (mismatched sync, untagged record, or swapped file on disk) | all cross-key/untagged syncs rejected; swapped file refused (`stateless-refused`); 0 reused, 0 skipped |

## Evidence

What each result rests on. "Simulated" results use a model, "test vectors" means
published SHRINCS vectors, and "spends" are real transactions on SHRINCSnet, a SHRINCS
test network (not Bitcoin mainnet, test coins only). Python 3.9.6.

| Kind | What | Spec pin | Software | Result |
|---|---|---|---|---|
| Simulated | Scenarios `s1`-`s8` (this folder) | `SHRINCS.md` at `shrincs-bip` `aba7b302` / `4a01ad55` | This kit's structural model (not byte-compatible) | See [Results](#results) |
| Simulated | [State Guard](state-guard/) `s1`-`s9`, before/after | `bip-XXXX.md` at `SHRINCS/bips` `7bfbd444` | This kit's model | Reuse eliminated in every scenario except the documented everything-restored-at-once limit |
| Real signatures, offline | [State Guard on the real signer](state-guard-real/): failover, local restore, coordinator restore | BIP 363 draft (code at `b3f02cbb`) | Reference SHRINCS code, `shrincsnet/bitcoin-dev` `b3f02cbb` (test framework) | 93 of 93 signatures verified by the reference verifier; reuse 10 without the guard, 0 with it (plus the same limit case) |
| Published test vectors | — | — | — | **Not run.** No published SHRINCS test-vector passes are claimed. |
| Spend | tx1 [`9c39171c…e0fb`](https://mempool.shrincsnet.com/tx/9c39171cfe192f8e065fd884c14919219773a39df3a707c22acc4fc0bc83e0fb), stateful, counter 0, 1 in / 1 out | as above | `b3f02cbb`, `real_signer.py` | Confirmed, block 6575. 255 vB (weight 1,017) |
| Spend | tx2 [`00fa0a16…ae0b`](https://mempool.shrincsnet.com/tx/00fa0a1691174b7dbb15e40042c8bc12270534eb7ed71e2dce74a3036a5fae0b), stateful through State Guard, counter 0, 1 in / 2 out | as above | `b3f02cbb`, `guard_real.py` | Confirmed, block 6852. 298 vB (weight 1,189); 548 B signature |
| Spend | tx3 [`fec0d42d…bf86`](https://mempool.shrincsnet.com/tx/fec0d42da5f69aee246a4bac078e202170853ecb197556c6eaeb3816f9c9bf86), stateless after failover, 1 in / 1 out | as above | `b3f02cbb`, `guard_real.py` | Confirmed, block 6855. 1,562 vB (weight 6,246); 5,777 B signature |
| Spend | [Recovery drill](recovery-drill/) [`64adc307…828f`](https://mempool.shrincsnet.com/tx/64adc3076cd5d35d00abec096984e450179438250f255da27a2a47d4498f828f): wallet rebuilt from backup (seed + policy) in an isolated folder, both outputs spent statelessly, no counter, 2 in / 1 out | as above | `b3f02cbb`, `recovery-drill/restore.py` | Confirmed, block 7748. 3,070 vB (weight 12,278); 2 × 5,777 B signatures |

All four spends use a two-leaf P2MR tree, because SHRINCSnet treats a single-leaf tree of
this leaf version as anyone-can-spend. That, an explicit hash-type byte and the output
count explain the difference from the single-leaf estimates on the
[Waystone page](index.html): see its whole-transaction section.

Stateful signature budgets go fast at custody volumes. At 10,000 signatures a day, a
2^16-leaf tree lasts about 6.6 days and a 2^20-leaf tree about 105 days. The stateless
2^40 budget lasts about 35 years even at 1,000 signatures per second.

## Known issues (already reported)

The `bdk-dev` results below concern `shrincsnet/bdk-dev` at commit `88a2202a`,
`src/shrincs/state.rs`. They were found and reported earlier in the public SHRINCS review
at [shrincsnet/shrincs.review](https://github.com/shrincsnet/shrincs.review). **This
kit makes no claim of new discoveries.** It reproduces and quantifies issues already on
record.

- **`mark_exhausted` race (scenario 6):** reported in
  [FND-000964](https://github.com/shrincsnet/shrincs.review/blob/main/findings/FND-000964/finding.md).
  See also
  [FND-046596](https://github.com/shrincsnet/shrincs.review/blob/main/findings/FND-046596/finding.md)
  and the fix-design study
  [GRV-002155](https://github.com/shrincsnet/shrincs.review/blob/main/graveyard/GRV-002155.md).
- **No rollback resistance in the file state store (scenario 1):** the store documents this
  itself (`state.rs` L230-237). The deployment consequence is reported in
  [FND-000160](https://github.com/shrincsnet/shrincs.review/blob/main/findings/FND-000160/finding.md),
  where the signet example keeps its counters next to the seeds, so backing up the seeds
  backs up the counters.
- **Spec guidance, not `bdk-dev` code:** the state guide (`docs/state.md`) recommends
  replicated and offloaded counters that `SHRINCS.md` forbids, which bears on scenarios
  1-3. Reported in
  [FND-000010](https://github.com/shrincsnet/shrincs.review/blob/main/findings/FND-000010/finding.md).

What `bdk-dev` does well, from reading the code at the same commit:
- saves the counter with fsync before signing (`signer.rs` L254-268);
- keeps state per public key, so script-tree branches share one counter (`state.rs` L126,
  L260-261);
- signs messages that commit to their branch (`src/shrincs/sighash.rs` L49-78);
- records exhaustion before the last counter, with a checked increment (`state.rs` L38-43,
  L335-345).

## Files

| File | Purpose |
|---|---|
| `shrincs_model.py` | Structural model of the stateful path, plus exact forgery-odds counting |
| `signers.py` | Model signers (naive and spec-following) with state saved to disk |
| `common.py` | Shared helpers |
| `s1_backup_restore.py` … `s8_cross_key_state_overwrite.py` | The eight scenarios; each lists its attack, pass condition and spec lines in its header |
| `run_all.py` | Runs everything and writes `results.json` |
| `CHECKLIST.md` | Custody readiness checklist: 15 yes/no controls with spec lines, kit scenarios and review records |

Spec line numbers refer to `SHRINCS.md` at `SHRINCS/shrincs-bip` `aba7b302` (review pin
PIN-R4-bip-src). The cited lines are at the same numbers in the earlier `4a01ad55`.

## License

MIT, see `LICENSE`. The leaf-selection function and the parameters are transcribed from
the SHRINCS specification, which is licensed `CC0-1.0 OR MIT`.
