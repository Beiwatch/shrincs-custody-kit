"""Scenario 3: two signers holding the same key.

Attack: the same seed is loaded on two machines (hot/warm pair, two co-signing services,
a test box), each with its own counter store starting from the same value. Leaf
selection is a deterministic function of the counter (spec L3111-3135), so the first
signature on each machine uses the same leaf: two different messages on one WOTS+C key
after a single signature each. n signatures each -> n reused leaves.

Pass: two holders never select the same leaf (one shared, locked counter; or disjoint
counter ranges with each signer refusing outside its range).
Spec lines: L2988-2991 (no export/import, no concurrent signing), L2995, L3090-3136,
L287-311 (stateless fallback), L1600-1630.
"""

import os

import common as C
import shrincs_model as M
from signers import Ledger, NaiveSigner

STRUCT = (M.FXMSS_SHAPE_UNBALANCED, 31)  # spec L141: 32-signature budget


def run(demo=True):
    res = {}
    d = C.workdir("s3")
    try:
        ledger = Ledger()
        a = NaiveSigner("K3", C.SK, C.PK, STRUCT, os.path.join(d, "a"), ledger)
        b = NaiveSigner("K3", C.SK, C.PK, STRUCT, os.path.join(d, "b"), ledger)
        for i in range(5):
            a.sign(b"site-A tx %d" % i)
            b.sign(b"site-B tx %d" % i)
        reuse = ledger.reused()
        res["independent_stores"] = {"signatures_each": 5, "reused_leaves": len(reuse)}
        (kid, pos), sigs = sorted(reuse.items())[0]
        res["independent_stores"]["forgery_first_leaf"] = C.analyse_reuse(sigs, pos[0], pos[1])
        # Partitioned ranges: A uses counters 0..15, B 16..31 (each refuses outside).
        ledger2 = Ledger()
        pa = NaiveSigner("K3", C.SK, C.PK, STRUCT, os.path.join(d, "pa"), ledger2)
        pb = NaiveSigner("K3", C.SK, C.PK, STRUCT, os.path.join(d, "pb"), ledger2)
        pb.state.write(16)
        for i in range(5):
            pa.sign(b"site-A tx %d" % i)
            pb.sign(b"site-B tx %d" % i)
        res["partitioned"] = {"reused_leaves": len(ledger2.reused())}
        # Leaf collisions are certain, not probabilistic:
        res["collision_probability_first_signature_each"] = 1.0
        res["PASS_partitioned"] = len(ledger2.reused()) == 0
        res["FAIL_independent"] = len(reuse) == 5
    finally:
        C.cleanup(d)
    return res


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1, default=str))
