# 2-of-3 recovery drill: any two signers restore from backup and spend, without the third

**What it shows.** Three independent SHRINCS test signers, A, B and C, share a 2-of-3
wallet on SHRINCSnet. For each of the three possible pairs, only that pair's two backups
were restored, in an isolated folder that did not contain the third signer's backup. Each
backup is a seed plus a shared, non-secret `policy.json`. Each pair:
- rebuilt the complete 2-of-3 policy;
- matched the address and script of the confirmed funding outputs exactly;
- spent its own output with **stateless** SHRINCS signatures, without the third signer and
  without any state counter.

All three spends were successfully spent in this test. This shows recovery for this pinned
SHRINCSnet implementation and policy, not a guarantee across future spec changes, other
wallet configurations, or Bitcoin mainnet.

**The wallet.** A P2MR tree of three leaves, one per pair. Each leaf is
`kX OP_CHECKSIGVERIFY kY OP_CHECKSIG`, leaf version 0xc2. The tree shape is
`[AB, [AC, BC]]`. Each leaf names only its two signers, so a pair's spend never involves
the third key. Address `tb1zq2hw9sy8r5ztwm0qll9av3l8rcqpetg5tz3k5mjpdu9dgr88pgeqkpusmw`.
Funded by
[`9846585f…dfd1`](https://mempool.shrincsnet.com/tx/9846585f85ebee22c9aeaf3c4827613953975fe8790c82ccad8b6c233876dfd1)
(block 7995), with one output of 0.01 test coins per pair.

## Results

| Pair | Spend | Block | Weight | vsize |
|---|---|---|---|---|
| A+B | [`ac7b4008…17e6`](https://mempool.shrincsnet.com/tx/ac7b400892db8d3c096a2e2a7d35b8acc1587af639e5722c19c87000e45817e6) | 7997 | 12,078 WU | 3,020 vB |
| A+C | [`2bbbd553…b130`](https://mempool.shrincsnet.com/tx/2bbbd5534f7b275d39232ee3aa03ebab62cacffea55ff7eb619465228cdcb130) | 7997 | 12,110 WU | 3,028 vB |
| B+C | [`860c393b…10e3`](https://mempool.shrincsnet.com/tx/860c393b91c8c9416af99cb1c5fac6dcac807d7aee638bcbd4dd491e085a10e3) | 7997 | 12,110 WU | 3,028 vB |

Each spend has two stateless 5,777-byte signatures, both verified by the reference
verifier. Each pair's policy matched exactly. In every pair folder, all 8 deliberate bad
setups were refused, including pointing the script at the third signer's backup. The
access logs show no file read outside the pair's folder and the reference code.

**What each pair needed.** Its two seeds (the only secrets) and the policy. The policy
supplies:
- the third signer's **public** key: two of the three leaves contain it, so the address
  cannot be rebuilt without it;
- the exact leaf scripts, order and tree shape;
- the SHRINCS tree structure;
- the signature order;
- the pinned reference code.

To sign, each pair also needed the funding output's amount and script from the chain. Not
needed: the third signer, its seed, a coordinator, or any state counter. See
[DRILL.md](DRILL.md), which also maps each acceptance criterion of the issue to the
evidence.

## Files

| File | What it is |
|---|---|
| [DRILL.md](DRILL.md) | Full report: acceptance criteria, backups, isolation, policy match, spends, what each pair needed |
| [BACKUP.md](BACKUP.md) | What each signer keeps, and why |
| [policy.json](policy.json) | The shared, non-secret policy (identical in every backup) |
| [setup.py](setup.py) | Creates the three signers, their backups and the policy |
| [fund.py](fund.py) | Builds the funding transaction (one output per pair) |
| [prepare_pairs.py](prepare_pairs.py) | Builds one isolated folder per pair and runs the isolation tests |
| [restore_pair.py](restore_pair.py) | Restores one pair, checks the policy, signs the pair's stateless spend. Logs and restricts every file it opens |
| `funding.clean.hex`, `pairAB.clean.hex`, `pairAC.clean.hex`, `pairBC.clean.hex` | The signed transactions |
| [logs/](logs/) | Per-pair access logs, isolation-test results, restore results and configs; test-accept results; the funding result |
| [fetch_vendor.sh](fetch_vendor.sh) | Fetches the pinned reference code (`shrincsnet/bitcoin-dev` `b3f02cbb`) into `vendor/` |

**Not included, on purpose:** any seed or key file, the backups' secret files, the
per-pair restore folders, and the fetched reference code. The published scripts import
the reference code from `vendor/` in this folder. In this drill it lived one level up.

## Limits

- **Test coins on a signet only.** SHRINCSnet is a test network with unreviewed consensus
  code, not Bitcoin.
- **Reference signer only.** The SHRINCS code is the reference implementation from a test
  framework, which describes itself as test-only (slow, not constant-time).
- **Isolation is enforced in-process.** A Python audit hook logs and blocks file opens. It
  is a check on this script, not an operating-system sandbox. "Independent" signers here
  means independent seeds and separate folders on one machine, not separate devices or
  people.
- **One construction.** Three 2-key leaves. A single `OP_CHECKSIGADD` leaf was not tested.
- **Not audited.**
