# SHRINCS custody stress-test kit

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
