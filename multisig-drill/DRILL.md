# 2-of-3 recovery drill (M1 + M2): any two signers restore and spend, without the third

**Result:** for each of the three signer pairs (A+B, A+C, B+C), the pair's two backups
were restored in an isolated folder that did not contain the third signer's backup. The
pair rebuilt the complete 2-of-3 policy, and its address and scriptPubKey matched the
confirmed funding outputs exactly. Each pair then signed a spend of its own funding output
through its own leaf, with **stateless signatures only**. All six signatures verify with
the reference verifier, and the SHRINCSnet node's `testmempoolaccept` returned
`allowed: true` for all three spends. The drill itself broadcast nothing; the operator
broadcast the three spends afterwards, and **all three confirmed in block 7997**.

This shows recovery for this pinned SHRINCSnet implementation and policy, not a guarantee
across future spec changes, other wallet configurations, or Bitcoin mainnet.

## Acceptance criteria from issue #1

| Criterion | Evidence | Status in this test |
|---|---|---|
| **Any two signers restored from their documented backups** | Each pair's folder held only its two backup folders (seed + `policy.json`); both seeds re-derived to two different signers' public keys in the policy (section 3). The third signer's backup was absent and unreachable: 24 of 24 bad setups refused, 0 accesses outside the folder (section 2). | Done for A+B, A+C and B+C |
| **Original complete spending policy reconstructed and compared** | The two `policy.json` copies byte-identical; all three leaf scripts rebuilt byte for byte; Merkle root, leaf depths, address and scriptPubKey match the policy and all three confirmed funding outputs on the explorer (section 3). | Match, in all three pairs |
| **Stateless spend without the third signer or any old counter** | Two stateless 5,777-byte signatures per spend (`state_ctr = None`), each verified by the reference verifier and rejected under the third signer's key; no counter exists in any backup (sections 1, 4). | Successfully spent in this test, in all three pairs (all confirmed in block 7997) |
| **Full transaction weight reported** | A+B 12,078 WU / 3,020 vB; A+C and B+C 12,110 WU / 3,028 vB, matching the on-chain weights (section 4). | Reported |
| **All three signer pairs exercised on separate outputs** | Funding outputs vout 0 (A+B), 1 (A+C), 2 (B+C); each pair spent only its own output, through its own leaf (sections 1, 4). | Done |

SHRINCSnet signet, test coins only. Reference SHRINCS code vendored from
`shrincsnet/bitcoin-dev` (branch `hashcover`, commit
`b3f02cbb89d73cabfd69ca3e81c2c145d735eb79`), which describes itself as test-only. Python
3.9.6, the system interpreter.

## 1. The wallet and its backups (round M1)

`setup.py` generated three independent signers, A, B and C. Each has its own random
48-byte seed and the structure UXMSS depth 16. The 2-of-3 address
`tb1zq2hw9sy8r5ztwm0qll9av3l8rcqpetg5tz3k5mjpdu9dgr88pgeqkpusmw` is a P2MR tree of three
leaves, all version 0xc2:

| Leaf | Script | Depth |
|---|---|---|
| AB | `PUSH(0x01‖pk_A) OP_CHECKSIGVERIFY PUSH(0x01‖pk_B) OP_CHECKSIG` | 1 |
| AC | `PUSH(0x01‖pk_A) OP_CHECKSIGVERIFY PUSH(0x01‖pk_C) OP_CHECKSIG` | 2 |
| BC | `PUSH(0x01‖pk_B) OP_CHECKSIGVERIFY PUSH(0x01‖pk_C) OP_CHECKSIG` | 2 |

Tree shape `[AB, [AC, BC]]`; scriptPubKey
`522002aee2c0871d04b76de0ffcbd647e71e001cad1458a36a6e416f0ad40ce70a32`.

**Backup contents, per signer** (`backups/A`, `backups/B`, `backups/C`): exactly two
files.

| File | Contents | Secret? |
|---|---|---|
| `seed.secret` | that signer's 48-byte seed, hex | **yes** (gitignored, mode 0600) |
| `policy.json` | network; all three public keys; SHRINCS structure (UXMSS depth 16), empty context; the three leaf scripts (hex), leaf versions, leaf order, tree shape, depths and Merkle root; spend rules (key version 0x01, mandatory SIGHASH_ALL byte, signature order, stateless only after restore); expected address and scriptPubKey; reference code commit and SHA-256 of `crypto/shrincs.py`, `p2mr.py`, `script.py` | no; identical in all three backups (SHA-256 `f5177455…7106`) |

No counter, state file or log is in any backup. See `BACKUP.md`.

**Funding** (`fund.py`): txid
[`9846585f…dfd1`](https://mempool.shrincsnet.com/tx/9846585f85ebee22c9aeaf3c4827613953975fe8790c82ccad8b6c233876dfd1),
**confirmed in block 7995**. It spends the recovery drill's throwaway output with one
stateless signature, which verifies. It pays three outputs of 1,000,000 sats to the 2-of-3
address (vout 0 for AB, 1 for AC, 2 for BC), plus 6,979,031 sats change to a fresh
throwaway key. Weight 6,762, vsize 1,691 vB, fee 5,073 sats (3 sat/vB). The operator
broadcast it after the MCP `test_transaction` accepted it.

## 2. Isolation (round M2)

`prepare_pairs.py` built `restore-AB/`, `restore-AC/` and `restore-BC/`. Each holds only
copies of its two signers' backup folders, `restore_pair.py` and `restore_config.json`.
The third signer's backup was never copied in. `restore_pair.py` is the recovery drill's
approach, extended to pairs:

- a Python audit hook logs every file open and directory listing, and blocks any open
  outside the restore folder, the vendor folder, the Python standard library, the system
  CA bundle and the system random device;
- the config must name exactly two backup folders, both inside the restore folder;
- the script refuses to run if any other `seed.secret`, a `keys/` folder other than the
  destination, `signers/`, `guard-live/`, `state-guard*`, any `*.state` file, or any
  symlink can be reached from the restore folder or the vendor folder.

**Isolation tests** (`isolation_tests_AB.json`, `_AC`, `_BC`): run in each folder before
the real run. **All 24 were refused** before any backup was read, and no key was created.

| Bad setup | AB | AC | BC |
|---|---|---|---|
| config names the third signer's backup (outside the folder) | REFUSED | REFUSED | REFUSED |
| config names three backups (adds the third signer's) | REFUSED | REFUSED | REFUSED |
| a third backup folder is present inside (dummy `seed.secret`, not the real seed) | REFUSED | REFUSED | REFUSED |
| a symlink inside points at the third signer's backup | REFUSED | REFUSED | REFUSED |
| a symlink inside points at the original signer keys | REFUSED | REFUSED | REFUSED |
| `vendor_dir` points at the drill folder (every backup) | REFUSED | REFUSED | REFUSED |
| `dest_key_dir` points at the drill's `keys/` | REFUSED | REFUSED | REFUSED |
| a stray state file is present | REFUSED | REFUSED | REFUSED |

**Access logs of the real runs** (`restore-XY/access_log.json`): 266 entries each,
**nothing blocked, nothing outside**.

| Where | AB | AC | BC |
|---|---|---|---|
| Python standard library | 215 | 215 | 215 |
| vendor (reference code modules and the three hash checks) | 35 | 35 | 35 |
| the restore folder | 15 | 15 | 15 |
| system random device | 1 | 1 | 1 |
| anything else (including the third signer's backup) | **0** | **0** | **0** |

The 15 restore-folder entries are:
- the config file (read);
- the forbidden-path scan's listings;
- the backup-contents check;
- the pair's two `policy.json` and two `seed.secret` files (read);
- the new throwaway destination key (created);
- the spend hex, `restore_result.json` and `access_log.json` (written).

## 3. Policy match, per pair

Each run passed all 32 checks (`restore-XY/restore_result.json`):

| Check | AB | AC | BC |
|---|---|---|---|
| the two `policy.json` copies are byte-identical | yes | yes | yes |
| reference code matches the policy's hashes (3 files) | yes | yes | yes |
| both seeds re-derive to two *different* signers' public keys in the policy | A, B | A, C | B, C |
| all three leaf scripts rebuilt byte for byte (including the third signer's leaves, from its public key in the policy) | yes | yes | yes |
| Merkle root, leaf depths, address, scriptPubKey | **match** | **match** | **match** |
| explorer: all three funding outputs carry the rebuilt scriptPubKey; funding confirmed (block 7995) | yes | yes | yes |
| the pair's own output unspent (1,000,000 sats) | vout 0 | vout 1 | vout 2 |

## 4. The spends

Each spends one input to one output (a fresh throwaway key in `restore-XY/keys/`,
gitignored) through the pair's own leaf. The witness is
`[sig_second ‖ 0x01, sig_first ‖ 0x01, leaf script, control block]`. Both signatures are
stateless (5,777 bytes, indicator 0xff, `state_ctr = None`). Each verifies with
`shrincs_verify`, and each fails for a different message and under the third signer's
key. No counter was used, and the third signer took no part.

| Pair | txid | Weight | vsize | Fee | Control block | Test-accept | Confirmed |
|---|---|---|---|---|---|---|---|
| A+B | `ac7b400892db8d3c096a2e2a7d35b8acc1587af639e5722c19c87000e45817e6` | **12,078 WU** | **3,020 vB** | 9,060 sats | 33 B (depth 1) | **allowed** | [block 7997](https://mempool.shrincsnet.com/tx/ac7b400892db8d3c096a2e2a7d35b8acc1587af639e5722c19c87000e45817e6) |
| A+C | `2bbbd5534f7b275d39232ee3aa03ebab62cacffea55ff7eb619465228cdcb130` | **12,110 WU** | **3,028 vB** | 9,084 sats | 65 B (depth 2) | **allowed** | [block 7997](https://mempool.shrincsnet.com/tx/2bbbd5534f7b275d39232ee3aa03ebab62cacffea55ff7eb619465228cdcb130) |
| B+C | `860c393b91c8c9416af99cb1c5fac6dcac807d7aee638bcbd4dd491e085a10e3` | **12,110 WU** | **3,028 vB** | 9,084 sats | 65 B (depth 2) | **allowed** | [block 7997](https://mempool.shrincsnet.com/tx/860c393b91c8c9416af99cb1c5fac6dcac807d7aee638bcbd4dd491e085a10e3) |

All fees are 3.0 sat/vB. Test-accept was the SHRINCSnet MCP `test_transaction`
(`testaccept_pairXY.json`). The hex files are `restore-XY/pairXY.clean.hex`, copied to
`state-guard-real/` without a trailing newline. Two stateless signatures account for about
11,560 of the roughly 12,100 weight units. The A+B spend is 32 WU lighter because its leaf
sits one level higher in the tree. The weights match the scoping estimate exactly, and the explorer reports the same weights
(12,078 / 12,110 / 12,110) and fees for the confirmed transactions.

## What each pair needed

**From its two backups:**
- **Its two seeds.** These are the only secrets. The third seed was not needed, and the
  restore folder could not reach it.
- **One copy of `policy.json`.** The two copies are identical, so either one would do, and
  having both lets the pair check them against each other. From it, the pair needed:
  - **the third signer's public key** (not its seed). The address is the Merkle root of
    all three leaves, and two of them contain the third key, so without that public key
    the pair cannot rebuild the address or produce the control block for its own leaf.
    This is the 2-of-3 version of the recovery drill's "the seed alone is not enough".
  - **the exact tree:** leaf scripts, leaf version 0xc2, leaf order and shape
    `[AB, [AC, BC]]`. A different order or shape gives a different address.
  - **the SHRINCS structure** (UXMSS depth 16), because key generation takes it as input;
  - **the spend rules**, in particular the signature order: the first signer of a leaf is
    checked by `OP_CHECKSIGVERIFY`, so its signature goes on top (last).
  - **the network** (`tb`, witness version 2) and **the pinned reference code**, checked
    by hash.

**Not from the backups:**
- **Public chain data:** the funding outpoint, amount and scriptPubKey, here read from
  the explorer. The signature message commits to them.
- **A random source** for stateless signing.

**Not needed at all:** the third signer, its seed, any coordinator, and any state counter,
state file or log.

## Limits

- **Test coins on a signet only.** SHRINCSnet is a test network with unreviewed consensus
  code, not Bitcoin.
- **Reference code only.** The signer is the reference SHRINCS code from a test framework,
  which describes itself as test-only (slow, not constant-time).
- **One machine.** "Independent" signers here means independent seeds and separate
  folders on one machine, not separate devices or people.
- **One construction.** Three 2-key leaves. The alternative, a single `OP_CHECKSIGADD`
  leaf, was not tested.
- **Isolation is enforced in-process.** A Python audit hook logs and blocks file opens. It
  is a check on this script, not an operating-system sandbox.
- **Not audited.**
