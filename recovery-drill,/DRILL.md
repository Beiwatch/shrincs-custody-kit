# Recovery drill D1: rebuild a SHRINCS wallet from its backup and spend statelessly

**Result:** the wallet was rebuilt from the backup alone (plus the pinned reference code
and public chain data). The rebuilt address and scriptPubKey match exactly. One
transaction spending both funded outputs was signed on the **stateless path only**. Both
signatures verify with the reference verifier, and the SHRINCSnet node's
`testmempoolaccept` returned `allowed: true`. The drill itself broadcast nothing; the
operator broadcast the signed transaction afterwards, and it **confirmed in block 7748**:
[`64adc307…828f`](https://mempool.shrincsnet.com/tx/64adc3076cd5d35d00abec096984e450179438250f255da27a2a47d4498f828f).

This is a SHRINCSnet signet test wallet (test coins only). It uses the reference SHRINCS
code vendored from `shrincsnet/bitcoin-dev` (branch `hashcover`, commit
`b3f02cbb89d73cabfd69ca3e81c2c145d735eb79`), which describes itself as test-only. Python
3.9.6, the system interpreter.

## 1. What was in the backup

The backup was written by `make_backup.py`, the custodian step, while the original key
file still existed. It is in `backup/`, with copies in `clean/`.

| File | Contents | Secret? |
|---|---|---|
| `secret.backup` | the 48-byte SHRINCS seed, hex | **yes** (gitignored, mode 0600) |
| `policy.json` | network (SHRINCSnet signet, `tb`, P2MR witness v2); SHRINCS tree structure UXMSS depth 16 (bytes `[0, 16]`, 17 stateful signatures), empty signing context, expected public key; the P2MR tree: `pqc` leaf `PUSH(0x01‖pubkey) OP_CHECKSIG` and `burn` leaf `OP_RETURN "unspendable"`, both leaf version 0xc2, with script hex and Merkle root; spend rules (key_version 0x01, mandatory SIGHASH_ALL byte, witness layout, stateless only after restore); expected address and scriptPubKey; reference code repository, commit and SHA-256 of `crypto/shrincs.py` and `p2mr.py` | no |
| `BACKUP.md` | plain-English description of each item | no |

**Not in the backup, on purpose:** the state counter, the state file and any logs
(bip-XXXX.md L2988: counters must not be backed up and restored). Key 1 had used counter
0 (tx1) and was later managed by the State Guard. None of that state was copied or read.

## 2. Lost-device isolation

`clean/` holds only `secret.backup`, `policy.json`, `restore_config.json` and
`restore.py`. The restore script:

- installs a Python audit hook before importing anything else. Every file `open`,
  `os.listdir` and `os.scandir` is logged to `clean/access_log.json`. Any open outside
  `clean/`, the configured vendor folder, the Python standard library, the system CA
  bundle or the system random device **raises an error**;
- refuses to run if the config points outside `clean/` or away from the vendor folder,
  or if a forbidden path can be reached from a configured folder: a `keys/` folder other
  than `clean/keys`, `guard-live/`, `state-guard*`, any `*.state` file, or a symlink
  leading outside.

These refusal tests were run before the real run, and every one refused before any key
was touched (re-run afterwards with the same result; output in `isolation_tests.json`):

| Config change | Result |
|---|---|
| `vendor_dir` = the old signer folder | REFUSED |
| `vendor_dir` = `vendor/../state-guard-real/keys` | REFUSED |
| `vendor_dir` = the whole project folder | REFUSED |
| `dest_key_dir` = the old `keys/` folder | REFUSED |
| a symlink in `clean/` to the old `keys/` folder | REFUSED |

**File-access log of the real run** (259 entries; full log in `clean/access_log.json`;
nothing blocked, nothing outside):

| Where | Entries |
|---|---|
| Python standard library (module imports) | 215 |
| vendor (the reference code's modules, and the hash check of `crypto/shrincs.py` and `p2mr.py`) | 34 |
| clean/ | 9 |
| system random device (`os.urandom`) | 1 |
| anything else | **0** |

The nine `clean/` entries are: `restore_config.json` (read); a listing of `clean/` and
`clean/keys` (the forbidden-path scan); `policy.json` and `secret.backup` (read);
`keys/dest-throwaway.json` (new throwaway key, created); and `recovery_tx.clean.hex`,
`restore_result.json` and `access_log.json` (written). The system CA bundle was never
opened.

The first real attempt stopped at the hook: `os.urandom` on this Python opens
`/dev/urandom`, which was not yet on the allow-list. It was added as a named, logged
entry and the run was repeated. That stop came after the address and explorer checks and
before any signature or key file was written.

## 3. Rebuild: address and script match

| Check | Result |
|---|---|
| reference code files match the backup's SHA-256 | yes (both) |
| re-derived public key equals the backup's | yes |
| `pqc` and `burn` leaf scripts rebuilt byte for byte | yes |
| address | `tb1zj9jylsevgs9m0zycq7qs53kr86q5gejedlhzqhdjuvun420z5pmqhvytqv`, **exact match** |
| scriptPubKey | `522091644fc32c440bb7889807810a46c33e814466596fee205db2e3393aa9e2a076`, **matches** |
| explorer: `00fa0a16…ae0b:1`, 4,998,000 sats, block 6852 | scriptPubKey and value **match** |
| explorer: `fec0d42d…bf86:0`, 4,995,314 sats, block 6855 | scriptPubKey and value **match** |

## 4. The stateless spend

| | |
|---|---|
| txid | `64adc3076cd5d35d00abec096984e450179438250f255da27a2a47d4498f828f` |
| inputs | `fec0d42d…bf86:0` and `00fa0a16…ae0b:1` (9,993,314 sats) |
| output | 9,984,104 sats to `tb1zltn7gwt2qv4asctyfwap7afxuv80jzkjprahz87ljgfm24zqyklsrrshrk` (new throwaway test key in `clean/keys/`, gitignored) |
| signatures | 2 × 5,777 bytes, indicator byte 0xff (stateless), `state_ctr = None`; each verifies with `shrincs_verify` and fails for a different message |
| counter used | **none**: the old counter was never read or imported |
| **weight** | **12,278 WU** |
| **vsize** | **3,070 vB** (the fee was computed from the exact stateless witness sizes before signing; the final size matches) |
| fee | 9,210 sats = 3.0 sat/vB |
| test-accept | SHRINCSnet MCP `test_transaction` (`testmempoolaccept`): **allowed: true**, vsize 3,070 (`testaccept.json`) |
| confirmed | **block 7748** (hash `000001ab1a78f2c5cc5c2bd3554bb895935668b2f79f698bdf57c1552390f3d0`), broadcast by the operator; on-chain weight 12,278 and fee 9,210 sats match the drill. [Explorer](https://mempool.shrincsnet.com/tx/64adc3076cd5d35d00abec096984e450179438250f255da27a2a47d4498f828f) |
| hex | `clean/recovery_tx.clean.hex`, copied to `state-guard-real/recovery_tx.clean.hex` (no trailing newline) |

For comparison, tx1 (one input, stateful counter 0) was 255 vB. Each stateless input
costs about 1,470 vB, about 6 times a stateful one.

## Was the seed alone enough?

**No.** The 48-byte seed is the only *secret*, but on its own it does not rebuild this
wallet. The restore also needed:

1. **The stateful tree structure (UXMSS, depth 16).** `shrincs_keygen` takes it as an
   input, and the public key commits to the stateful root, so the same seed with another
   depth gives a different public key and a different address.
2. **The exact P2MR tree layout**, including the unspendable `burn` leaf's script bytes
   and both leaf versions. The address is the Merkle root of both leaves; without the
   burn script byte for byte, it cannot be recomputed.
3. **The network and output conventions:** SHRINCSnet signet, `tb`, witness version 2,
   key type byte 0x01, and the spend rules (key_version 0x01, mandatory hash type byte,
   empty signing context).
4. **The exact reference software.** SHRINCS and P2MR are drafts; a later version of key
   generation or tree construction could derive a different key. The backup pins the
   commit and file hashes, and the restore checks them.
5. **Public chain data at spend time:** the outpoints, amounts and scriptPubKeys of the
   funded outputs, here from the explorer. The signature message commits to the amounts
   and scripts of every input. This is not secret and does not belong in a backup, but a
   restore needs a trustworthy source for it.
6. **A random source** for stateless signing (`opt_rand`), and accepting much larger
   transactions: about 6 times the size of a stateful input.

**Not needed:** the state counter, any state file or log. That is the point of the drill:
this wallet, restored from a seed-plus-policy backup, was successfully spent in this test
on the stateless path, without needing or using its old counter.
This shows recovery for this pinned SHRINCSnet implementation and policy,
not a guarantee across future spec changes,
other wallet configurations, or Bitcoin mainnet.
