"""Scenario 2: fail over to a standby machine in the middle of signing.

Attack: the primary crashes at each step of its signing routine. The standby takes over
with a replica of the state that is either synchronous (a copy of the primary's
persisted state at the crash) or lagging by L stateful signatures (asynchronous
replication or periodic copy). The standby then signs a different message. Reuse occurs
if the standby selects a leaf whose signature the primary already released.

Pass: no released signature shares a leaf with another message, for every crash point.
Required (spec L2992): persist the incremented counter before returning a signature, and
(L2988-2991) no copying of state between machines and no concurrent signers.
Spec lines: L2974-3000, L3343-3355, L3357-3364.
"""

import itertools
import os
import shutil

import common as C
import shrincs_model as M
from signers import Crash, Ledger, NaiveSigner, StateFile

STRUCT = (M.FXMSS_SHAPE_BALANCED, 8)
ORDERS = ["persist-first", "sign-persist-release", "release-then-persist"]
STEPS = ["persist", "sign", "release", None]  # None = crash after the call returned


def one(order, crash_at, lag):
    d = C.workdir("s2")
    try:
        prim, stby = os.path.join(d, "primary"), os.path.join(d, "standby")
        ledger = Ledger()
        p = NaiveSigner("K2", C.SK, C.PK, STRUCT, prim, ledger, order=order)
        history = []
        for i in range(3):  # three normal signatures before the incident
            p.sign(b"payout %d" % i)
            history.append(StateFile(prim).read())
        try:
            p.sign(b"payout 3", crash_at=crash_at)
        except Crash:
            pass
        persisted = StateFile(prim).read()
        replica = persisted if lag == 0 else (history[-lag] if lag <= len(history) else 0)
        StateFile(stby).write(replica)
        s = NaiveSigner("K2", C.SK, C.PK, STRUCT, stby, ledger, order=order)
        s.sign(b"standby payout A")
        reuse = ledger.reused()
        return len(reuse)
    finally:
        C.cleanup(d)


def run(demo=True):
    table = {}
    for order, step, lag in itertools.product(ORDERS, STEPS, [0, 1, 2]):
        table["%s | crash@%s | lag=%d" % (order, step, lag)] = one(order, step, lag)
    safe = {k: v for k, v in table.items() if v == 0}
    res = {"cases": table,
           "safe_cases": sorted(safe),
           "PASS_persist_first_sync": all(table["persist-first | crash@%s | lag=0" % s] == 0 for s in STEPS),
           "FAIL_release_then_persist_sync": table["release-then-persist | crash@persist | lag=0"] > 0,
           "FAIL_any_lag": all(table["%s | crash@%s | lag=%d" % (o, s, l)] > 0
                               for o in ORDERS for s in [None] for l in [1, 2])}
    return res


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1))
