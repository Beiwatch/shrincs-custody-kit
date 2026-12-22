# Recovery drill: rebuild a SHRINCS wallet from its backup, spend without the old counter

**What it shows.** A SHRINCS test wallet was rebuilt on a clean folder from its
documented backup alone: a 48-byte seed plus a non-secret `policy.json`. The rebuilt
address and locking script matched the funded outputs exactly. Both outputs were then
spent in one transaction with **stateless** SHRINCS signatures, without reading,
restoring or importing the wallet's old state counter. The SHRINCS specification
requires exactly this after a restore: counters must never be backed up or restored, and
a restored signer must use only the stateless path. Both outputs were successfully spent
in this test. This shows recovery for this pinned SHRINCSnet implementation and policy, not a
guarantee across future spec changes, other wallet configurations, or Bitcoin mainnet.

**Confirmed spend:** [`64adc307…828f`](https://mempool.shrincsnet.com/tx/64adc3076cd5d35d00abec096984e450179438250f255da27a2a47d4498f828f)
on SHRINCSnet, block 7748. It has 2 inputs and 1 output, two 5,777-byte stateless
signatures, weight 12,278, 3,070 vB, and a fee of 9,210 sats (3 sat/vB).

**Was the seed alone enough? No.** The seed is the only secret, but the restore also
needed:
- the stateful tree shape and depth (it changes the derived key);
- the exact two-leaf P2MR layout, including the unspendable second leaf;
- the network and spend rules;
- the pinned reference code.

To sign, it also needed the funded outputs' amounts and scripts from the chain. All of
that is in `policy.json` or public. See [DRILL.md](DRILL.md) for the full answer.

## Files

| File | What it is |
|---|---|
| [DRILL.md](DRILL.md) | The full drill report: backup contents, isolation, match results, the spend, the seed-alone answer |
| [BACKUP.md](BACKUP.md) | What a custodian keeps, and why each item is needed |
| [policy.json](policy.json) | The non-secret half of the backup (network, tree shape, both leaf scripts, spend rules, expected address, pinned code) |
| [restore.py](restore.py) | Restore and spend: rebuilds the key, script and address, checks them against the explorer, signs one stateless spend. Logs and restricts every file it opens |
| [restore_config.json](restore_config.json) | Its configuration (vendor folder, key folder, explorer, fee rate) |
| [access_log.json](access_log.json) | The file-access log of the real run: 259 opens, none outside the restore folder, the reference code, the Python standard library and the system random device |
| [isolation_tests.json](isolation_tests.json) | Five deliberate bad setups (config or a symlink reaching the old key or state folders); all refused before any key was read |
| [recovery_tx.clean.hex](recovery_tx.clean.hex) | The signed transaction |
| [fetch_vendor.sh](fetch_vendor.sh) | Fetches the pinned reference code (`shrincsnet/bitcoin-dev` `b3f02cbb`) into `vendor/` |

**Not included, on purpose:** the seed (`secret.backup`), any key file, the throwaway
destination key, and the fetched reference code.

To repeat the drill with your own test wallet:
1. Run `sh fetch_vendor.sh`.
2. Put a `secret.backup` and a matching `policy.json` in this folder.
3. Run `python3 -I restore.py`.

Nothing is broadcast. The script refuses to run if a destination key already exists in
`keys/`.

## Limits

- **Test coins on a signet only.** SHRINCSnet is a test network with unreviewed consensus
  code, not Bitcoin.
- **Reference code only.** The signer is the reference SHRINCS code from a test framework,
  which describes itself as test-only (slow, not constant-time).
- **Single-wallet only.** One single-key wallet. A **2-of-3** (multi-key) recovery drill
  has not been done yet.
- **Isolation is enforced in-process.** A Python audit hook logs and blocks file opens. It
  is a check on this script, not an operating-system sandbox.
- **Not audited.**
