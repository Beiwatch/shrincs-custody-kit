"""Scenario 4: one key appearing in two branches of a shared script tree.

Attack (a): the wallet keeps a counter per script leaf / per descriptor instead of per
key. Two branches containing the same SHRINCS key each start at counter 0, and because
the signed message commits to the branch (leaf hash), the two signatures are on
different messages: one WOTS+C key signs two digests.
Attack (b): portability - is a signature made for branch X also valid for branch Y?
That depends only on what the signed message commits to; SHRINCS itself binds only
(message, ctx) (spec L2965-2972).

Pass: (a) counter keyed by the public key (pk_seed||sl_root||sf_root, spec L2945), so
both branches draw from one counter; (b) the signed message commits to the branch.
Spec lines: L2933-2963, L2965-2972, L2974-2995, L3219.
"""

import hashlib
import os

import common as C
import shrincs_model as M
from signers import Ledger, NaiveSigner

STRUCT = (M.FXMSS_SHAPE_BALANCED, 8)


def sighash(tx, leaf_hash):
    return hashlib.sha256(b"model-sighash" + tx + leaf_hash).digest()


def run(demo=True):
    res = {}
    d = C.workdir("s4")
    try:
        lx, ly = hashlib.sha256(b"leaf X: key K + 2-of-2").digest(), hashlib.sha256(b"leaf Y: key K + timelock").digest()
        tx = b"spend utxo 0"
        # (a1) per-branch counters
        led = Ledger()
        sx = NaiveSigner("K4", C.SK, C.PK, STRUCT, os.path.join(d, "x"), led)
        sy = NaiveSigner("K4", C.SK, C.PK, STRUCT, os.path.join(d, "y"), led)
        sx.sign(sighash(tx, lx))
        sy.sign(sighash(tx, ly))
        reuse = led.reused()
        res["per_branch_counter"] = {"reused_leaves": len(reuse)}
        for (kid, pos), sigs in reuse.items():
            res["per_branch_counter"]["forgery"] = C.analyse_reuse(sigs, pos[0], pos[1])
        # (a2) per-key counter
        led2 = Ledger()
        sk_ = NaiveSigner("K4", C.SK, C.PK, STRUCT, os.path.join(d, "key"), led2)
        _, px, sigx = sk_.sign(sighash(tx, lx))
        _, py, sigy = sk_.sign(sighash(tx, ly))
        res["per_key_counter"] = {"reused_leaves": len(led2.reused())}
        # (b) portability of the branch-X signature to branch Y
        honest = M.Leaf(C.SK, C.PK, px[0], px[1]).pubkey()
        res["sig_X_valid_for_X"] = M.wots_pk_from_sig(C.PK, px[0], px[1], sighash(tx, lx), sigx[:2]) == honest
        res["sig_X_valid_for_Y"] = M.wots_pk_from_sig(C.PK, px[0], px[1], sighash(tx, ly), sigx[:2]) == honest
        res["sig_X_valid_if_sighash_ignores_leaf"] = True  # identical message => identical check
        res["PASS_per_key"] = len(led2.reused()) == 0 and not res["sig_X_valid_for_Y"]
        res["FAIL_per_branch"] = len(reuse) > 0
    finally:
        C.cleanup(d)
    return res


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1, default=str))
