import math
import os
import shutil
import tempfile

import shrincs_model as M

KIT = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(KIT, "_run")

SK = bytes(range(16))
PK = bytes(range(16, 32))


def workdir(name):
    os.makedirs(RUN, exist_ok=True)
    d = tempfile.mkdtemp(prefix=name + "-", dir=RUN)
    return d


def cleanup(d):
    shutil.rmtree(d, ignore_errors=True)


def lg(p):
    return "2^%.1f" % math.log2(p) if p > 0 else "0"


def analyse_reuse(sigs_on_leaf, index, height, demo_budget=0, tag=b"forged"):
    """sigs_on_leaf: list of (message, sig) released on one leaf.
    Returns a dict with the exact per-try forgery probability and, if demo_budget>0,
    the result of an actual forgery attempt checked with the model verifier."""
    sigs = [s for _, s in sigs_on_leaf]
    revealed = M.revealed_from(sigs)
    p = M.forge_probability([r[0] for r in revealed])
    out = {"signatures_on_leaf": len(sigs), "per_try": p, "expected_tries": (1 / p) if p else float("inf")}
    if demo_budget:
        msg, sig, tries = M.forge(PK, index, height, revealed, demo_budget, tag)
        out["demo_tries"] = tries
        if msg is not None:
            honest_pk = M.Leaf(SK, PK, index, height).pubkey()
            ok = M.wots_pk_from_sig(PK, index, height, msg, sig) == honest_pk
            out["forged_message"] = msg.decode()
            out["forgery_verifies"] = ok
            out["forged_message_was_signed"] = any(m == msg for m, _ in sigs_on_leaf)
    return out


def k_reuse_stats(k, trials=200, seed=b"stats"):
    """Distribution of log2(per-try forgery probability) after k distinct messages on one
    leaf. Exact counting per trial; trials differ only in the messages signed."""
    vals = []
    leaf = M.Leaf(SK, PK, 1, 254)
    for t in range(trials):
        sigs = [M.wots_sign(leaf, seed + b"%d-%d" % (t, j)) for j in range(k)]
        low = [min(s[2][i] for s in sigs) for i in range(32)]
        vals.append(math.log2(M.forge_probability(low)))
    vals.sort()
    return {"k": k, "trials": trials, "min": vals[0], "median": vals[len(vals) // 2], "max": vals[-1]}
