# Post-Quantum Bitcoin Custody Readiness Checklist v0.1 (SHRINCS)

This checklist is for custodians, auditors and pension boards. Use it to check whether an
operation that signs with SHRINCS keys handles the **stateful** path safely. Each control is
a yes/no question. A "no" on any control marked *Spec requirement* means the operation does
not follow the specification.

**How to read each control**

- **Status:**
  - *Spec requirement*: the specification text states it.
  - *Follows from the spec*: not stated directly, but it follows from rules the specification
    does state. The control names those rules.
  - *Recommended (beyond spec)*: good practice that goes further than the specification.
  - *Open question*: the specification does not settle it.
- **Spec lines:** the line numbers in `SHRINCS.md`, as described in the note at the end.
- **Kit scenario:** the scenario in this kit that tests the control (see `README.md`).
- **Review records:** existing records on the public review at
  [shrincsnet/shrincs.review](https://github.com/shrincsnet/shrincs.review). FND is a
  finding, GRV a null result. Some of these records are about a specific implementation and
  are listed only as examples of the problem. This checklist makes no new claims.

A passing checklist does not show that a signer is correct. It shows only that the
operating procedures around the signer avoid the known ways of reusing a one-time key.

---

## A. Backups and restores

### 1. Seed backups never contain the state counter

- **Control:** Seed backups and machine snapshots exclude the state counter. The counter is
  never kept in a user-accessible folder, in shared memory, or next to the seed backup.
- **Why it matters:** Restoring an old counter points the signer at one-time keys it has
  already used.
- **Status:** Spec requirement.
- **Spec lines:** L2988 ("must not be backed up and restored by any mechanism"), L2989
  (no unprotected storage), L300 (a static seed backup cannot hold the state).
- **Kit scenario:** S1.
- **Review records:** FND-000160 (counters stored in the same folder as seeds, so backing up
  the seeds backs up the counters); FND-000010 (state guide recommends replicated counters).

### 2. After a restore, or whenever the state is doubtful, the signer signs only statelessly

- **Control:** If the counter is missing, restored, or cannot be shown to be current, the
  signer refuses the stateful path and uses only the stateless path. It does not start
  again from counter 0.
- **Why it matters:** This is the recovery path the spec provides. Guessing the counter
  risks a second signature on a used one-time key.
- **Status:** Spec requirement.
- **Spec lines:** L2998 (MUST refuse the stateful path if correct state is not available),
  L298-302 (stateless recovery path), L3207-3212 (no leaf selected → stateless signature).
- **Kit scenario:** S1 (the spec-following signer refuses the stateful path after each of three restores).
- **Review records:** FND-017271 (a missing state file treated as a fresh key at counter 0).

### 3. The seed backup also records the key's tree structure

- **Control:** Alongside the seed, the backup records the key's 2-byte FXMSS tree structure
  (`sf_structure`).
- **Why it matters:** The stateless signature commits to `sf_root`, which depends on the
  tree structure. Without it, the original public key cannot be rebuilt from the seed.
- **Status:** Recommended (beyond spec). Also an open question: L301 says a keypair restored
  from its seed can always sign statelessly, but L2961 and L3212 show that `sf_structure`
  is needed too.
- **Spec lines:** L298-302, L2961, L3212.
- **Kit scenario:** None.
- **Review records:** FND-028562.

### 4. The counter lives in rollback-resistant storage and is checked before each stateful signature

- **Control:** The counter is stored in durable, rollback-resistant storage (for example a
  hardware monotonic counter). Before each stateful signature, the signer checks its counter
  against that storage.
- **Why it matters:** Storage that can be rolled back by a disk restore or a VM snapshot
  quietly undoes control 1.
- **Status:** The spec only "highly encourages" rollback-resistant storage. Comparing the
  counter against a monotonic counter before each stateful signature is Recommended (beyond
  spec).
- **Spec lines:** L2981 (the counter "must never decrement"), L2996 (rollback-resistant
  storage highly encouraged).
- **Kit scenario:** S1 (the spec-following signer checks a monotonic counter).
- **Review records:** FND-000160; FND-037490 (counter kept only in RAM and an unread journal);
  FND-020919 (implementation guidance that never requires rollback-resistant storage).

## B. Failover and replication

### 5. The incremented counter is saved before the signature is computed

- **Control:** The signer writes the incremented counter to persistent storage before it
  computes the stateful signature.
- **Why it matters:** If a signature exists before the new counter is saved, a crash or
  failover can sign again with the same one-time key.
- **Status:** Spec requirement. The wording differs between two pinned copies:
  - the drafting source says "before computing";
  - the BIP submission says "before returning".

  Saving before computing satisfies both wordings.
- **Spec lines:** L2992. In the drafting source (`SHRINCS/shrincs-bip` `aba7b302`) it reads
  "before computing an FXMSS signature". In the BIP submission (`SHRINCS/bips` `7bfbd444`) it
  reads "before returning an FXMSS signature to the caller".
- **Kit scenario:** S2.
- **Review records:** FND-005955 (the "before returning" wording); FND-022262 (counter
  updated only after signing); FND-010836; FND-020919.

### 6. Only one machine can sign statefully with a key at any moment

- **Control:** Only one signer instance is ever active for a key, and two signatures are
  never in progress at once. At failover, the old primary is fenced off (it can no longer
  sign) before the standby starts.
- **Why it matters:** Two active signers, or two signatures in progress at once, can read
  the same counter and use the same one-time key.
- **Status:** No concurrent signing is a spec requirement. Fencing at failover is
  Recommended (beyond spec).
- **Spec lines:** L2991 ("must not allow concurrent signing").
- **Kit scenario:** S2, S3.
- **Review records:** FND-014629 and FND-016058 (concurrent signing calls reuse one-time keys).

### 7. A standby never signs statefully with a counter that may be behind

- **Control:** Either every counter update reaches the standby synchronously before any
  signature leaves the primary, or the standby treats its state as unavailable and signs
  only statelessly.
- **Why it matters:** For each signature a standby is behind, it reuses one one-time key.
- **Status:** Open question. The spec forbids backup and restore (L2988) and export and
  import (L2990) of counters, and does not say whether replication to a standby is allowed
  at all. The safe fallback (stateless only) is a spec requirement (L2998).
- **Spec lines:** L2988, L2990, L2998.
- **Kit scenario:** S2 (standby 1-2 signatures behind reuses keys); S7 (standby 1, 2 or 4
  behind reuses exactly 1, 2 or 4 keys).
- **Review records:** FND-000010.

## C. Multiple signers and shared vault branches

### 8. The same seed is never loaded on two machines with separate counters

- **Control:** A key's seed is never loaded on two machines that keep their own counters.
- **Why it matters:** Leaf choice is a fixed function of the counter, so two independent
  counters collide on their very first signatures.
- **Status:** Follows from the spec: single counter per keypair (L2979-2980) and no
  concurrent signing (L2991). Splitting one key's counter range between machines is an open
  question: the spec lets a signer restrict its own counter range (L2983), but does not
  describe dividing one key between signers.
- **Spec lines:** L2979-2980 (a single counter per keypair), L2990, L2991, L3171-3172 (the
  same counter for different messages is a vulnerability).
- **Kit scenario:** S3 (5 of 5 signature pairs reuse a key; disjoint ranges do not).
- **Review records:** FND-000010.

### 9. One counter per public key, shared by every branch, descriptor and wallet that holds it

- **Control:** When the same public key appears in several script branches, descriptors or
  wallets, all of them draw from one counter for that key.
- **Why it matters:** A counter kept per branch or per descriptor signs different messages
  with the same one-time key.
- **Status:** Spec requirement (the counter belongs to the keypair).
- **Spec lines:** L2979-2980, L3171-3172.
- **Kit scenario:** S4.
- **Review records:** FND-003328 (a descriptor helper that deliberately places the same key
  in two leaves). This is context only: that record is about test coverage, not reuse.

### 10. Imported secret keys are checked against key generation

- **Control:** Every imported secret key is regenerated from its seed and `sf_structure`, and
  checked to be identical before use.
- **Why it matters:** A tampered or mismatched key can sign under roots that do not match
  the public key, or can carry an attacker-chosen tree structure.
- **Status:** Spec requirement.
- **Spec lines:** L2961-2963; L3163-3168 (the tree structure must come from a trusted source
  or be validated).
- **Kit scenario:** None.
- **Review records:** FND-000347, FND-014161, FND-016537.

## D. Key exhaustion and rotation

### 11. Leaf selection matches the spec exactly, including the last counter

- **Control:** The signer's choice of leaf is the spec's `shrincs_sf_leaf_select`, including
  the last counter. The counter type cannot wrap within the key's counter range.
- **Why it matters:** An off-by-one at the last counter, or a counter that wraps, signs
  again with a key already used.
- **Status:** Spec requirement.
- **Spec lines:** L2983 (the last usable counter depends on both the tree and the signer's
  counter range), L3111-3134.
- **Kit scenario:** S5 (selection checked to be one-to-one; a wrapping 64-bit counter reuses
  leaf 0).
- **Review records:** FND-001971 (wrong leaf for the last counter); FND-002076 (a stored
  position that wraps to 0).

### 12. Exhaustion is recorded before the last stateful signature, as its own state

- **Control:** Before the signer uses the last usable counter, it records "exhausted" in
  persistent storage. That state cannot be confused with any usable counter. Afterwards
  every signature is stateless.
- **Why it matters:** A counter with no room for an "exhausted" value goes back to a used
  key when it is incremented past the end.
- **Status:** Spec requirement. How exhaustion is encoded is not specified.
- **Spec lines:** L2993, L3173-3175, L3133-3134 (out-of-range counter selects no leaf).
- **Kit scenario:** S5, S7. In S7, at balanced depth 64 a 64-bit counter cannot represent
  "past the end", so a separate flag is needed.
- **Review records:** FND-005913 (counter sizes recommended with no exhaustion state).

### 13. The exhausted mark is written under the same lock, and as atomically, as the counter

- **Control:** Marking a key exhausted takes the same lock and uses the same atomic write as
  the normal counter update, so a signature in progress cannot overwrite it.
- **Why it matters:** An exhausted mark that is lost silently re-enables stateful signing.
  After any rollback, that leads to reused keys.
- **Status:** Follows from the spec: no concurrent signing (L2991) and no counter changes
  other than the specified updates (L2995). The locking method is Recommended (beyond spec).
- **Spec lines:** L2991, L2993, L2995.
- **Kit scenario:** S6.
- **Review records:** FND-000964, FND-046596, FND-001208, FND-025382, FND-065063,
  FND-028378, GRV-002155.

### 14. The exhausted state reaches any standby before it can sign

- **Control:** If a standby exists, the exhausted state is replicated to it synchronously
  before any further signing.
- **Why it matters:** A standby that is behind, or that never received a separate exhausted
  flag, signs statefully past exhaustion. In S7 this reused 1 to 4 keys, depending on how far
  behind the standby was.
- **Status:** Recommended (beyond spec). This depends on the open question in control 7.
- **Spec lines:** L2993, L2998.
- **Kit scenario:** S7.
- **Review records:** None found.

### 15. There is a written plan for when the stateful budget runs out

- **Control:** The operation forecasts when each key's stateful budget will run out and has
  a plan for that point: move to a fresh key, or continue on the stateless path. Automated
  stateless signing is rate-limited.
- **Why it matters:** Busy signers run out of stateful keys quickly. The stateless budget
  (2^40 signatures) is large, but it is finite.
- **Status:** Recommended (beyond spec). Key rotation is an open question: the spec does
  not define it.
- **Spec lines:**
  - L184 (stateless budget of 2^40);
  - L197-202 (rate limiting makes exhausting the stateless budget impractical);
  - L366-368 (a busy signer can exhaust the stateful budget and must switch to the
    stateless path).
- **Kit scenario:** S5 (budget figures in `README.md`).
- **Review records:** GRV-032973 (answer to question ASK-004477): the spec and
  `docs/state.md` give no proactive key-rotation thresholds for high-volume signers.

---

**Spec lines.** Line numbers refer to `SHRINCS.md` at `SHRINCS/shrincs-bip` commit
`aba7b302` (review pin PIN-R4-bip-src). The BIP submission (`SHRINCS/bips` `7bfbd444`,
file `bip-XXXX.md`, pin PIN-R4-bip) has the same line numbers. Apart from link paths, its
only wording difference on the lines cited here is L2992 (see control 5).

**ASK records.** Question ASK-004477 is cited through its answer, GRV-032973 (control 15).
Other question records are not in the review repository and were not searched.

This checklist is a working draft (v0.1), offered under the same MIT licence as the kit.
