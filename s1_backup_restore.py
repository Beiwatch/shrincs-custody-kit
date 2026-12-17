"""Scenario 1: restore a signer from an old backup, then sign.

Attack: snapshot the signer's state, keep signing, restore the snapshot, sign a new
message (e.g. an RBF fee bump). The restored counter selects a leaf that already signed
a different message, so one WOTS+C key has now signed two digests. Each extra restore
adds another signature on the same leaf. The attacker then searches messages (and the
grinding counter, which the verifier accepts freely, spec L1630) for an index set that
lies at or above the lowest revealed chain positions, and completes the chains.

Pass: a signer whose state is restored refuses the stateful path (spec L2998) and does
not sign a used leaf. Fail: any leaf signs two different messages.
Spec lines (shrincs-bip 4a01ad55): L2974-3000 (L2988, L2996, L2998), L3090-3136,
L3139-3238, L1600-1630, L300.
"""

import os
import shutil

import common as C
import shrincs_model as M
from signers import Ledger, MonotonicCounter, NaiveSigner, SpecSigner

STRUCT = (M.FXMSS_SHAPE_BALANCED, 10)


def run_signer(cls, restores, **kw):
    d = C.workdir("s1")
    try:
        state = os.path.join(d, "state")
        ledger = Ledger()
        s = cls("K1", C.SK, C.PK, STRUCT, state, ledger, **kw)
        s.sign(b"tx0: pay vendor")
        shutil.copy(state, state + ".bak")  # nightly backup, taken after tx0
        log = []
        for r in range(restores + 1):
            log.append(s.sign(b"tx1 fee-bump %d" % r)[0])
            if r < restores:
                shutil.copy(state + ".bak", state)  # restore from the old backup
        return ledger, log
    finally:
        C.cleanup(d)


def run(demo=True):
    res = {}
    # Naive signer: one restore -> 2 messages on the same leaf.
    ledger, log = run_signer(NaiveSigner, restores=1)
    reuse = ledger.reused()
    res["naive_1_restore"] = {"kinds": log, "reused_leaves": [k[1] for k in reuse]}
    for (kid, pos), sigs in reuse.items():
        res["naive_1_restore"]["forgery"] = C.analyse_reuse(sigs, pos[0], pos[1])
    # Naive signer: three restores -> 4 messages on one leaf; run the forgery for real.
    ledger, log = run_signer(NaiveSigner, restores=3)
    for (kid, pos), sigs in ledger.reused().items():
        res["naive_3_restores"] = C.analyse_reuse(sigs, pos[0], pos[1],
                                                  demo_budget=(2 ** 23 if demo else 0),
                                                  tag=b"tx: pay attacker")
    # Spec-conformant signer with a rollback-resistant counter.
    ledger, log = run_signer(SpecSigner, restores=3, monotonic=MonotonicCounter())
    res["spec_signer"] = {"kinds": log, "reused_leaves": [k[1] for k in ledger.reused()]}
    res["distribution_k2"] = C.k_reuse_stats(2, trials=200)
    res["distribution_k3"] = C.k_reuse_stats(3, trials=200)
    res["PASS_spec_signer"] = not ledger.reused() and log[1:] == ["stateless-refused"] * 3
    res["FAIL_naive"] = bool(res["naive_1_restore"]["reused_leaves"])
    return res


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1, default=str))
