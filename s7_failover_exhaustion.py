"""Scenario 7: key exhaustion during failover.

A primary signer uses every stateful leaf of a key and records exhaustion before its
last stateful signature, as the spec requires (L2993). It then fails, and a standby
takes over with a replica of the state that is synchronous, 1 behind, or several
behind. A last case: the counter is replicated but the separate "exhausted" mark is not.
The standby then signs more messages.

Two ways to store exhaustion are modelled:
  "counter past end": exhaustion is the counter one past the last leaf; leaf selection
                      returns None (spec L3133-3134). The mark travels with the counter.
  "separate flag":    the counter stays at the last value and a flag says "exhausted".
                      This is forced at balanced depth 64, where the last counter
                      2**64-1 has no 64-bit successor (spec L3129-3131, L2993).

Pass: the standby never signs a leaf the primary already used, and signs only
statelessly once the key is exhausted. Fail: any reused leaf.
Spec lines (shrincs-bip 4a01ad55): L2983, L2988-2993, L2995, L2998, L3111-3135.
"""

import common as C
import shrincs_model as M
from signers import Ledger


class Store:
    def __init__(self, encoding, ctr=0, flag=False):
        self.encoding, self.ctr, self.flag = encoding, ctr, flag

    def copy(self):
        return Store(self.encoding, self.ctr, self.flag)


class Signer:
    """Follows the spec's update rules (L2992-2993) on its own store. `u64` makes the
    counter a 64-bit integer that wraps on overflow, instead of an unbounded one."""

    def __init__(self, name, store, structure, ledger, u64=False):
        self.name, self.s, self.st, self.led, self.u64 = name, store, structure, ledger, u64
        self.history = [store.copy()]  # every persisted state, oldest first

    def sign(self, msg):
        s = self.s
        if s.flag:
            return "stateless"
        pos = M.leaf_select(self.st, s.ctr)
        if pos is None:
            return "stateless"
        nxt = s.ctr + 1
        if self.u64:
            nxt &= M.U64_MAX
        last = nxt > M.U64_MAX or M.leaf_select(self.st, nxt) is None or (self.u64 and nxt == 0)
        if s.encoding == "separate flag" and last:
            s.flag = True  # record exhaustion before signing (L2993); counter stays
        else:
            s.ctr = nxt  # persist before signing (L2992)
        self.history.append(s.copy())
        sig = M.wots_sign(M.Leaf(C.SK, C.PK, pos[0], pos[1]), msg)
        self.led.add("K7", pos, msg, sig)
        return "stateful"


def failover(encoding, replica_kind, structure=(M.FXMSS_SHAPE_UNBALANCED, 3), start=0,
             u64=False, standby_msgs=5):
    led = Ledger()
    p = Signer("primary", Store(encoding, ctr=0), structure, led, u64=u64)
    if start:
        p.sign(b"first-ever payout")  # leaf 0, long ago
        p.s.ctr = start  # fast-forward the model to the end of the range
        p.history.append(p.s.copy())
    n_leaves = M.leaf_count(structure) - start
    prim = [p.sign(b"primary payout %d" % i) for i in range(n_leaves)]
    after = [p.sign(b"primary after exhaustion %d" % i) for i in range(2)]
    primary_ok = all(k == "stateful" for k in prim) and all(k == "stateless" for k in after)
    h = p.history
    if replica_kind == "synchronous":
        rep = h[-1].copy()
    elif replica_kind.endswith("behind"):
        k = int(replica_kind.split()[0])
        rep = h[max(0, len(h) - 1 - k)].copy()
    elif replica_kind == "counter replicated, mark lost":
        rep = h[-1].copy()
        rep.flag = False
    else:
        raise ValueError(replica_kind)
    sb = Signer("standby", rep, structure, led, u64=u64)
    kinds = [sb.sign(b"standby payout %d" % i) for i in range(standby_msgs)]
    reused = led.reused()
    return {"primary_followed_rules": primary_ok,
            "standby_stateful": kinds.count("stateful"),
            "standby_stateless": kinds.count("stateless"),
            "reused_leaves": len(reused),
            "standby_signed_statefully_after_primary_exhausted": kinds.count("stateful") > 0}


def run(demo=True):
    res = {"tree": "UXMSS depth 3 (4 stateful leaves), all used by the primary", "cases": {}}
    for enc in ("counter past end", "separate flag"):
        for rk in ("synchronous", "1 behind", "2 behind", "4 behind", "counter replicated, mark lost"):
            res["cases"]["%s | %s" % (enc, rk)] = failover(enc, rk)
    # Balanced depth 64: the last counter is 2**64-1. The primary starts two leaves before
    # the end (the model signs those leaves directly; a real depth-64 tree cannot be built).
    for enc in ("counter past end", "separate flag"):
        for rk in ("synchronous", "counter replicated, mark lost"):
            res["cases"]["BXMSS-64 u64 %s | %s" % (enc, rk)] = failover(
                enc, rk, structure=(M.FXMSS_SHAPE_BALANCED, 64), start=M.U64_MAX - 1, u64=True)
    c = res["cases"]
    res["PASS_synchronous_any_encoding"] = all(
        v["reused_leaves"] == 0 and v["standby_stateful"] == 0
        for k, v in c.items() if k.endswith("| synchronous") and "u64 counter past end" not in k)
    res["FAIL_lagging_standby"] = all(c["%s | %d behind" % (e, k)]["reused_leaves"] == k
                                      for e in ("counter past end", "separate flag") for k in (1, 2, 4))
    res["FAIL_flag_lost"] = c["separate flag | counter replicated, mark lost"]["reused_leaves"] == 1
    res["PASS_counter_past_end_mark_cannot_be_lost"] = \
        c["counter past end | counter replicated, mark lost"]["reused_leaves"] == 0
    res["FAIL_u64_counter_past_end_wraps"] = \
        c["BXMSS-64 u64 counter past end | synchronous"]["reused_leaves"] > 0
    return res


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1))
