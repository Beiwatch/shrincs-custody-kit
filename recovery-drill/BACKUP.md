# Wallet backup: what each item is and why it is needed

This is the complete backup of one SHRINCS test wallet on SHRINCSnet (a signet; test coins
only). It is everything needed to rebuild the wallet and spend from it on the stateless
path. It deliberately contains **no signing state**: no counter, no state file, no logs.

## secret.backup (secret, keep offline, never commit)

The 48-byte seed the SHRINCS key was generated from, in hex. With the parameters in
`policy.json`, it re-derives the whole secret key and public key. Anyone holding it can
spend the wallet.

## policy.json (not secret, but required)

Everything else needed to turn the seed back into the exact locking script:

- **network**: SHRINCSnet signet parameters and the address prefix (`tb`). P2MR outputs are
  witness version 2 (`tb1z...`).
- **shrincs**: the stateful tree shape and depth (UXMSS, depth 16; 17 stateful
  signatures). Key generation takes these as input, so the same seed under a different
  depth gives a *different* key. Also the signing context (empty) and the public key
  expected after re-derivation, as a check.
- **p2mr_tree**: the two leaves and how they are combined. The `pqc` leaf (version 0xc2)
  checks a SHRINCS signature for the key. The `burn` leaf (`OP_RETURN "unspendable"`, also
  0xc2) can never be satisfied. It exists only because a one-leaf tree is
  anyone-can-spend on SHRINCSnet. Without the exact burn script, the address cannot be
  recomputed.
- **spend_rules**: how a spend must be signed (signature message, key version 0x01,
  mandatory SIGHASH_ALL byte, witness layout). After a restore the stateful path is
  forbidden: sign statelessly only.
- **expected**: the address and scriptPubKey the rebuild must reproduce exactly.
- **reference_code**: the exact software (repository, commit, file hashes) whose key
  generation and tree construction this backup relies on.

## What is NOT here, on purpose

The state counter. The SHRINCS specification (bip-XXXX.md L2988) says counters must never
be backed up or restored. A restored wallet signs only on the stateless path (L2998), so
no counter is needed.
