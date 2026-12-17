"""Scenario 5: a high-volume signer reaching stateful exhaustion.

Attack: drive the counter to the last usable value and keep signing. Failure modes: a
leaf-selection off-by-one maps two counters to one leaf, the counter wraps (a 64-bit
counter at balanced depth 64, where every u64 value is a leaf), or exhaustion is not
recorded before the last stateful signature, so a crash or restart re-signs it.

Pass: leaf selection is injective over the whole counter range, the first counter past
the range returns None, and a signer records exhaustion before using the last counter
and signs statelessly afterwards (spec L2993).
Spec lines: L3090-3136 (leaf select), L2983, L2992-2993, L401-407 (parameters),
L125-160 (budgets), L184-202 (2^40 stateless budget), L349-377 (FXMSS budget).
"""

import os

import common as C
import shrincs_model as M
from signers import Ledger, MonotonicCounter, NaiveSigner, SpecSigner


def injectivity():
    bad = []
    for d in range(1, 256):  # every unbalanced depth, every counter
        st = (M.FXMSS_SHAPE_UNBALANCED, d)
        seen = {}
        for c in range(d + 2):
            p = M.leaf_select(st, c)
            if c <= d and (p is None or p in seen):
                bad.append((st, c))
            if c == d + 1 and p is not None:
                bad.append((st, c, "past end"))
            if p is not None:
                seen[p] = c
            if p is not None and not (0 <= p[1] < M.FXMSS_HEIGHT):
                bad.append((st, c, "height"))
    for d in range(1, 17):  # balanced, exhaustive up to 2^16
        st = (M.FXMSS_SHAPE_BALANCED, d)
        ps = [M.leaf_select(st, c) for c in range(2 ** d)]
        if None in ps or len(set(ps)) != len(ps) or M.leaf_select(st, 2 ** d) is not None:
            bad.append(st)
    for d in range(17, 65):  # balanced, boundaries only
        st = (M.FXMSS_SHAPE_BALANCED, d)
        last = M.U64_MAX if d == 64 else 2 ** d - 1
        if M.leaf_select(st, last) != (last, M.FXMSS_HEIGHT - d):
            bad.append((st, "last"))
        if d < 64 and M.leaf_select(st, 2 ** d) is not None:
            bad.append((st, "past"))
    return bad


def wrap_demo():
    d = C.workdir("s5")
    try:
        st = (M.FXMSS_SHAPE_BALANCED, 64)
        out = {}
        for name, cls, kw in [("u64-wrapping signer", NaiveSigner, {"wrap64": True}),
                              ("spec signer", SpecSigner, {"monotonic": MonotonicCounter()})]:
            led = Ledger()
            path = os.path.join(d, name.replace(" ", "_"))
            s = cls("K5", C.SK, C.PK, st, path, led, **kw)
            s.sign(b"first-ever payout")  # counter 0 -> leaf 0, years earlier
            s.state.write(M.U64_MAX - 1)  # fast-forward the model to the end of the range
            if isinstance(s, SpecSigner):
                s.mono.value = M.U64_MAX - 1
            # A balanced depth-64 tree cannot actually be generated (2^64 leaves); the
            # model signs leaves directly, which is what a signer with a cached path does.
            s.sign(b"payout #0")
            kinds = [s.sign(b"payout #%d" % i)[0] for i in (1, 2, 3)]
            out[name] = {"kinds_after_last": kinds, "reused_leaves": [k[1] for k in led.reused()]}
        return out
    finally:
        C.cleanup(d)


def budgets():
    yr = 365.25 * 86400
    rates = {"1 sig/min": 1 / 60, "1 sig/s": 1, "10 sig/s": 10, "1000 sig/s": 1000}
    stateless = {k: "%.1f years" % (2 ** 40 / r / yr) for k, r in rates.items()}
    daily = {"100 tx/day": 100, "10k tx/day": 10_000, "1M tx/day": 1_000_000}
    stateful = {}
    for label, n in [("UXMSS d31 (32)", 32), ("UXMSS d255 (256)", 256), ("BXMSS d10", 2 ** 10),
                     ("BXMSS d16", 2 ** 16), ("BXMSS d20", 2 ** 20)]:
        stateful[label] = {k: "%.3g days" % (n / v) for k, v in daily.items()}
    return {"stateless_2^40_lifetime": stateless, "stateful_lifetime": stateful}


def run(demo=True):
    bad = injectivity()
    wd = wrap_demo()
    return {"leaf_select_problems": bad,
            "wrap_demo": wd,
            "budgets": budgets(),
            "PASS_leaf_select_spec": not bad,
            "PASS_spec_signer": not wd["spec signer"]["reused_leaves"]
                               and wd["spec signer"]["kinds_after_last"] == ["stateful", "stateless", "stateless"],
            "FAIL_wrapping_signer": bool(wd["u64-wrapping signer"]["reused_leaves"])}


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1, default=str))
