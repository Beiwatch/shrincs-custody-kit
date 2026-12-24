# 2-of-3 wallet backups: what each signer keeps and why

Three independent SHRINCS test signers, A, B and C, share one 2-of-3 wallet on SHRINCSnet
(a signet; test coins only). Any two of them can spend; the third is not needed.

Each signer keeps its own backup folder, `backups/A`, `backups/B` or `backups/C`, with
exactly two files.

## seed.secret (secret, one per signer, never commit)

The signer's 48-byte SHRINCS seed, in hex. With the parameters in `policy.json` it
re-derives that signer's secret and public key. Each seed was generated independently.
No signer's backup contains another signer's seed. Anyone holding two seeds can spend
the wallet.

## policy.json (not secret, identical in all three backups)

Everything else needed to rebuild the wallet:

- **network**: SHRINCSnet signet parameters and the address prefix (`tb`). P2MR outputs are
  witness version 2 (`tb1z...`).
- **signers**: the three public keys. A signer restoring alone can re-derive only its own
  key; the other two public keys come from here. Without them, the address cannot be
  rebuilt.
- **shrincs**: the tree structure used by all three keys (UXMSS, depth 16). Key generation
  takes it as input, so a different depth gives a different key.
- **p2mr_tree**: the three leaves (A+B, A+C, B+C). Each is
  `kX OP_CHECKSIGVERIFY kY OP_CHECKSIG`, leaf version 0xc2. Also the leaf order and tree
  shape (`[AB, [AC, BC]]`) and the Merkle root. The address is the Merkle root of this
  exact tree, so changing the order or shape changes the address.
- **spend_rules**: signature message, key version 0x01, mandatory SIGHASH_ALL byte, and
  signature order. The first signer of a leaf is checked by OP_CHECKSIGVERIFY, so its
  signature is the second witness element. After a restore, only the stateless path may
  be used.
- **expected**: the address and scriptPubKey a rebuild must reproduce exactly.
- **reference_code**: the exact software (repository, commit, file hashes) whose key
  generation and tree construction this relies on.

Because the policy is in every backup, any two signers can rebuild and check the complete
policy on their own. Neither needs the third signer or a coordinator.

## What is NOT here, on purpose

No state counter, state file or log for any signer. The SHRINCS specification
(bip-XXXX.md L2988) forbids backing up and restoring counters. Restored signers sign on
the stateless path only (L2998).

The originals each signer would hold on its own device are in `signers/` (gitignored).
They are not part of the backup.
