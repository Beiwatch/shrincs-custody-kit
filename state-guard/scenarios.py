"""Like-for-like before/after scenarios.

Each scenario defines ONE list of cases. Every case is run twice: "without guard" runs
the custody kit's own code for that case (its NaiveSigner, its failover model, its
bdk-dev step model), and "with guard" replays the same custody event through
GuardedSigner. Reuse counts are summed over the identical case list. A reused leaf is
one one-time key that signed two different messages.

s9 is new: its "without" column is the guard with the log-chain check switched off.
Simulation only (custody kit model, not real SHRINCS signing)."""

import atexit
import itertools
import os
import random
import shutil
import sqlite3
import tempfile

import guard as G  # also puts the custody kit on sys.path, without writing bytecode
import common as KC  # custody kit helpers (read-only)
import shrincs_model as M
from signers import Ledger, NaiveSigner

import s1_backup_restore as K1
import s2_failover as K2
import s3_two_signers as K3
import s6_bdk_mark_exhausted_race as K6
import s7_failover_exhaustion as K7

# All temporary files (ours and the kit scenarios') go to a fresh directory in the system
# temp folder, never into the repository. run_tests.py deletes it at the end.
RUN = tempfile.mkdtemp(prefix="state-guard-")
KC.RUN = RUN
atexit.register(shutil.rmtree, RUN, True)  # also when the tests are run alone
SK, PK = KC.SK, KC.PK


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class Env:
    """A temp dir with one coordinator, a ledger and a clock."""

    def __init__(self, name):
        os.makedirs(RUN, exist_ok=True)
        self.dir = tempfile.mkdtemp(prefix=name + "-", dir=RUN)
        self.coord = G.Coordinator(os.path.join(self.dir, "coordinator.sqlite"))
        self.ledger = Ledger()
        self.clock = Clock()

    def signer(self, sid, key="K", **kw):
        return G.GuardedSigner(sid, key, self.coord, os.path.join(self.dir, "%s-%s.local" % (sid, key)),
                               SK, PK, self.ledger, clock=self.clock, **kw)

    def reused(self, key=None):
        return sum(1 for (k, _), _v in self.ledger.reused().items() if key is None or k == key)

    def close(self):
        self.coord.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def summarise(cases):
    """cases: {name: {"without": n, "with": n, ...}} -> totals over the identical set."""
    return {"cases": len(cases),
            "reused_without_guard": sum(c["without"] for c in cases.values()),
            "cases_with_reuse_without_guard": sum(1 for c in cases.values() if c["without"]),
            "reused_with_guard": sum(c["with"] for c in cases.values()),
            "cases_with_reuse_with_guard": sum(1 for c in cases.values() if c["with"])}


# ================================================================ S1 backup / restore
S1_CASES = [1, 3]  # number of restores, as in the kit


def _s1_guard(restores):
    e = Env("s1")
    try:
        a = e.signer("A")
        a.register(K1.STRUCT)
        a.sign(b"tx0: pay vendor")
        backup = a.local.path + ".bak"
        shutil.copy(a.local.path, backup)  # nightly backup, taken after tx0
        log = []
        for r in range(restores + 1):
            log.append(a.sign(b"tx1 fee-bump %d" % r, purpose="fee_bump")[0])
            if r < restores:
                shutil.copy(backup, a.local.path)  # restore from the old backup
        return {"reused": e.reused(), "kinds": log,
                "alerts": [x["code"] for x in e.coord.alerts("K")]}
    finally:
        e.close()


def s1():
    cases = {}
    for r in S1_CASES:
        ledger, log = K1.run_signer(NaiveSigner, restores=r)
        g = _s1_guard(r)
        cases["%d restore(s)" % r] = {"without": len(ledger.reused()), "with": g["reused"],
                                      "without_kinds": log, "with_kinds": g["kinds"],
                                      "with_alerts": g["alerts"]}
    s = summarise(cases)
    s["PASS"] = s["reused_with_guard"] == 0 and all(
        c["with_kinds"][0] == "stateful" and set(c["with_kinds"][1:]) == {"stateless"}
        and "RESTORE_SUSPECTED" in c["with_alerts"] for c in cases.values())
    return {"summary": s, "cases": cases}


# ================================================================ S2 failover
# The kit's case set: requested signing order x crash point x standby lag.
# The kit's crash point "X" means "crash just before step X". The guard ignores the
# requested order (it always persists first) and crashes before the same-named step:
GUARD_CRASH = {"persist": "before_reserve", "sign": "after_local", "release": "after_sign",
               None: None}


def _s2_guard(crash_step, lag):
    e = Env("s2")
    try:
        p = e.signer("primary")
        p.register(K2.STRUCT)
        history = []
        for i in range(3):
            p.sign(b"payout %d" % i)
            history.append(p.local.read())
        try:
            p.sign(b"payout 3", crash_at=GUARD_CRASH[crash_step])
        except G.Crash:
            pass
        sb = e.signer("standby")
        replica = p.local.read() if lag == 0 else history[-lag]
        sb.local.write("K", "standby", replica["epoch"], replica["next"])
        sb.take_over(force=True)
        r = sb.sign(b"standby payout A")[0]
        try:
            p.sign(b"primary returns")
            old = "signed"
        except G.Fenced:
            old = "fenced"
        return {"reused": e.reused(), "standby": r, "old_primary": old}
    finally:
        e.close()


def s2():
    cases = {}
    for order, step, lag in itertools.product(K2.ORDERS, K2.STEPS, [0, 1, 2]):
        g = _s2_guard(step, lag)
        cases["%s | crash before %s | lag=%d" % (order, step, lag)] = {
            "without": K2.one(order, step, lag), "with": g["reused"],
            "with_standby": g["standby"], "with_old_primary": g["old_primary"]}
    s = summarise(cases)
    s["PASS"] = s["reused_with_guard"] == 0 and all(
        c["with_standby"] == "stateless" and c["with_old_primary"] == "fenced"
        for c in cases.values())
    return {"summary": s, "cases": cases, "notice": G.FORFEIT_MSG}


# ================================================================ S3 two signers
S3_CASES = ["independent stores", "partitioned ranges (B from 16)", "independent, B forced on"]


def _s3_kit(case):
    d = KC.workdir("s3")
    try:
        led = Ledger()
        a = NaiveSigner("K3", SK, PK, K3.STRUCT, os.path.join(d, "a"), led)
        b = NaiveSigner("K3", SK, PK, K3.STRUCT, os.path.join(d, "b"), led)
        if case.startswith("partitioned"):
            b.state.write(16)
        for i in range(5):  # a naive signer has no lease: "forced" changes nothing
            a.sign(b"site-A tx %d" % i)
            b.sign(b"site-B tx %d" % i)
        return len(led.reused())
    finally:
        KC.cleanup(d)


def _s3_guard(case):
    e = Env("s3")
    try:
        a, b = e.signer("site-A"), e.signer("site-B")
        a.register(K3.STRUCT)
        st = a.local.read()
        b.local.write("K", "site-B", st["epoch"], 16 if case.startswith("partitioned") else 0)
        try:
            b.take_over(force=case.endswith("forced on"))
            b_start = "took over"
        except G.LeaseHeld:
            b_start = "refused: lease held"
        ra, rb = [], []
        for i in range(5):
            for who, res in ((a, ra), (b, rb)):
                try:
                    if who is b and b_start != "took over":
                        raise G.Fenced("no lease")
                    res.append(who.sign(b"%s tx %d" % (who.id.encode(), i))[0])
                except G.Fenced:
                    res.append("fenced")
        return {"reused": e.reused(), "B_start": b_start, "A": ra, "B": rb}
    finally:
        e.close()


def s3():
    cases = {}
    for c in S3_CASES:
        g = _s3_guard(c)
        cases[c] = {"without": _s3_kit(c), "with": g["reused"], "with_B_start": g["B_start"],
                    "with_A": g["A"], "with_B": g["B"]}
    s = summarise(cases)
    forced = cases["independent, B forced on"]
    s["PASS"] = s["reused_with_guard"] == 0 and set(forced["with_A"]) == {"fenced"} and \
        set(forced["with_B"]) == {"stateless"} and \
        cases["independent stores"]["with_B_start"].startswith("refused")
    return {"summary": s, "cases": cases}


# ================================================================ S6 mark_exhausted race
def _run_schedule(order, gens):
    """Follow the kit's schedule ('R'/'M' per step), then finish round-robin (a process
    waiting for the other's write lock just yields 'wait')."""
    out = {}
    live = dict(gens)
    for who in order:
        g = live.get(who)
        if g is None:
            continue
        try:
            next(g)
        except StopIteration as s:
            out[who] = s.value
            live[who] = None
        except Exception as ex:  # noqa: BLE001
            out[who] = "Err(%s)" % type(ex).__name__
            live[who] = None
    while any(live.values()):
        for who in ("R", "M"):
            g = live.get(who)
            if g is None:
                continue
            try:
                next(g)
            except StopIteration as s:
                out[who] = s.value
                live[who] = None
            except Exception as ex:  # noqa: BLE001
                out[who] = "Err(%s)" % type(ex).__name__
                live[who] = None
    return out


def _kit_chain_totals():
    """The kit's 2002-schedule rollback chain: total reused counters and per-k counts."""
    dist = K6.chain()["distribution over 2002 orders"]
    total, with_reuse, n = 0, 0, 0
    for k, v in dist.items():
        r = int(k.split()[0])
        total += r * v
        with_reuse += v if r else 0
        n += v
    return total, with_reuse, n


def _kit_sweep_lost(start):
    counts, _ = K6.sweep(start)
    return sum(v for k, v in counts.items() if k.startswith("LOST")), sum(counts.values())


def s6():
    schedules = list(K6.all_orders())  # the kit's 2002 schedules (9 R steps, 5 M steps)
    e = Env("s6")
    try:
        cm = e.coord.connect_again()  # the operator's process
        # (a) Rollback chain: counters 0..9 used, local state rolled back to next=3, an
        #     in-flight signature races mark_exhausted, then 5 more signatures.
        chain_reused, chain_cases = 0, 0
        for i, order in enumerate(schedules):
            key = "C%d" % i
            a = e.signer("A", key=key)
            a.register((M.FXMSS_SHAPE_BALANCED, 20))
            for j in range(10):
                a.sign(b"used %d" % j)
            a.local.write(key, "A", a.epoch, 3)
            ca = e.coord.connect_again()
            _run_schedule(order, {"R": a.sign_steps(b"in flight", coord=ca),
                                  "M": cm.mark_exhausted_steps(key, e.clock())})
            ca.close()
            for j in range(5):
                a.sign(b"later %d" % j)
            r = e.reused(key)
            chain_reused += r
            chain_cases += 1 if r else 0
        # (b) The kit's mark-lost sweeps: start next=7 and next=12345, no rollback.
        lost_guard, stateful_after_mark = {}, 0
        for start in (7, 12345):
            lost = 0
            for i, order in enumerate(schedules):
                key = "W%d-%d" % (start, i)
                a = e.signer("A", key=key)
                a.register((M.FXMSS_SHAPE_BALANCED, 20))
                e.coord._test_fast_forward(key, start)
                a.local.write(key, "A", a.epoch, start)
                ca = e.coord.connect_again()
                out = _run_schedule(order, {"R": a.sign_steps(b"in flight", coord=ca),
                                            "M": cm.mark_exhausted_steps(key, e.clock())})
                ca.close()
                if out.get("M") == "Ok" and not e.coord.state(key)["exhausted"]:
                    lost += 1
                if a.sign(b"after mark")[0] != "stateless":
                    stateful_after_mark += 1
            lost_guard[start] = lost
        cm.close()
    finally:
        e.close()
    k_total, k_cases, n = _kit_chain_totals()
    lost_kit = {s: _kit_sweep_lost(s)[0] for s in (7, 12345)}
    s = {"cases": n, "reused_without_guard": k_total, "cases_with_reuse_without_guard": k_cases,
         "reused_with_guard": chain_reused, "cases_with_reuse_with_guard": chain_cases,
         "mark_lost_without_guard": sum(lost_kit.values()),
         "mark_lost_with_guard": sum(lost_guard.values()),
         "mark_sweep_schedules": 2 * len(schedules),
         "stateful_signature_after_mark_with_guard": stateful_after_mark}
    s["PASS"] = chain_reused == 0 and s["mark_lost_with_guard"] == 0 and stateful_after_mark == 0
    return {"summary": s, "mark_lost_by_start": {"without": lost_kit, "with": lost_guard}}


# ================================================================ S7 failover at exhaustion
S7_CASES = ([("counter past end", rk, "UXMSS-3") for rk in
             ("synchronous", "1 behind", "2 behind", "4 behind", "counter replicated, mark lost")] +
            [("separate flag", rk, "UXMSS-3") for rk in
             ("synchronous", "1 behind", "2 behind", "4 behind", "counter replicated, mark lost")] +
            [(enc, rk, "BXMSS-64") for enc in ("counter past end", "separate flag")
             for rk in ("synchronous", "counter replicated, mark lost")])


def _s7_kw(tree):
    if tree == "BXMSS-64":
        return {"structure": (M.FXMSS_SHAPE_BALANCED, 64), "start": M.U64_MAX - 1, "u64": True}
    return {}


def _s7_guard(replica_kind, structure=(M.FXMSS_SHAPE_UNBALANCED, 3), start=0, u64=False):
    e = Env("s7")
    try:
        p = e.signer("primary")
        p.register(structure)
        if start:
            p.sign(b"first-ever payout")  # leaf 0, long ago
            e.coord._test_fast_forward("K", start)
            p.local.write("K", "primary", p.epoch, start)
        n = 2 if start else M.leaf_count(structure)  # leaves left to the end of the tree
        hist = [p.local.read()]
        prim = []
        for i in range(n):
            prim.append(p.sign(b"primary payout %d" % i)[0])
            hist.append(p.local.read())
        after = [p.sign(b"primary after exhaustion %d" % i)[0] for i in range(2)]
        if replica_kind == "synchronous" or replica_kind.startswith("counter replicated"):
            rep = hist[-1]  # the guard keeps no separate flag in local state to lose
        else:
            rep = hist[max(0, len(hist) - 1 - int(replica_kind.split()[0]))]
        sb = e.signer("standby")
        sb.local.write("K", "standby", rep["epoch"], rep["next"])
        sb.take_over(force=True)
        sk = [sb.sign(b"standby payout %d" % i)[0] for i in range(5)]
        return {"reused": e.reused(), "primary_after": after, "standby": sk}
    finally:
        e.close()


def s7():
    cases = {}
    for enc, rk, tree in S7_CASES:
        kw = _s7_kw(tree)
        without = K7.failover(enc, rk, **kw)["reused_leaves"]
        g = _s7_guard(rk, **kw)
        cases["%s | %s | %s" % (tree, enc, rk)] = {"without": without, "with": g["reused"],
                                                    "with_standby": g["standby"],
                                                    "with_primary_after": g["primary_after"]}
    s = summarise(cases)
    s["PASS"] = s["reused_with_guard"] == 0 and all(
        set(c["with_standby"]) == {"stateless"} and c["with_primary_after"] == ["stateless"] * 2
        for c in cases.values())
    return {"summary": s, "cases": cases,
            "note": "the guard has one exhaustion encoding (flag + counter); the kit's encoding "
                    "label is part of the case name only"}


# ================================================================ S8 budget (new)
def _workload(seed=7, days=60):
    """Deterministic custody day: payments; 35% need a fee bump (10% a second one);
    8% of signing rounds fail after consuming a counter and are retried."""
    rng = random.Random(seed)
    for day in range(days):
        n = 6 if day < 20 else 9  # volume rises after day 20
        events = []
        for _ in range(n):
            events.append("payment")
            if rng.random() < 0.35:
                events.append("fee_bump")
                if rng.random() < 0.10:
                    events.append("fee_bump")
        out = []
        for ev in events:
            while rng.random() < 0.08:
                out.append("failed_round")
            out.append(ev)
        yield day, out


def s8():
    structure = (M.FXMSS_SHAPE_BALANCED, 9)  # 512 stateful signatures
    os.makedirs(RUN, exist_ok=True)
    d = tempfile.mkdtemp(prefix="s8n-", dir=RUN)
    try:
        led = Ledger()
        n = NaiveSigner("K8", SK, PK, structure, os.path.join(d, "state"), led)
        first_stateless, i = None, 0
        for day, evs in _workload():
            for purpose in evs:
                if n.sign(b"%d %s %d" % (day, purpose.encode(), i))[0] == "stateless" \
                        and first_stateless is None:
                    first_stateless = day
                i += 1
        without = {"reused": len(led.reused()), "warnings": 0, "stateful_ended_day": first_stateless}
    finally:
        shutil.rmtree(d, ignore_errors=True)
    e = Env("s8")
    try:
        a = e.signer("A")
        a.register(structure)
        timeline, seen, i = [], set(), 0
        for day, evs in _workload():
            for purpose in evs:
                a.sign(b"%d %s %d" % (day, purpose.encode(), i), purpose=purpose)
                i += 1
            b = e.coord.budget("K", e.clock())
            for x in e.coord.alerts("K"):
                if x["code"] not in seen:
                    seen.add(x["code"])
                    timeline.append({"day": day, "alert": x["code"], "message": x["message"],
                                     "used_pct": b["used_pct"],
                                     "days_left_projection": b["days_left"],
                                     "by_purpose": dict(b["stateful_by_purpose"])})
            e.clock.advance(86400)
            a.renew()
        final = e.coord.budget("K", e.clock())
        budget_codes = [t["alert"] for t in timeline if t["alert"].startswith("BUDGET_")]
        withg = {"reused": e.reused(), "warnings": len(budget_codes), "timeline": timeline,
                 "final": final}
    finally:
        e.close()
    s = {"cases": 1, "reused_without_guard": without["reused"], "reused_with_guard": withg["reused"],
         "warnings_without_guard": 0, "warnings_with_guard": withg["warnings"],
         "PASS": withg["reused"] == 0 and budget_codes == ["BUDGET_50", "BUDGET_75", "BUDGET_90"]
         and any(t["alert"] == "EXHAUSTED" for t in timeline)
         and final["stateful_by_purpose"]["fee_bump"] > 0
         and final["stateful_by_purpose"]["failed_round"] > 0}
    return {"summary": s, "without": without, "with": withg}


# ================================================================ S9 coordinator restore (new)
S9_CASES = ["coordinator + signer counter restored, head behind",
            "coordinator + signer counter restored, log regrown past the watermark",
            "coordinator restored alone",
            "LIMIT: coordinator, counter and watermark all restored"]


def _snapshot(coord, path):
    dst = sqlite3.connect(path)
    coord.db.backup(dst)
    dst.close()


def _restore(coord, path):
    src = sqlite3.connect(path)
    src.backup(coord.db)  # overwrite the live coordinator from the snapshot
    src.close()


def _s9(case, chain_check):
    e = Env("s9")
    try:
        a = e.signer("A", chain_check=chain_check)
        a.register((M.FXMSS_SHAPE_BALANCED, 6))
        for i in range(5):
            a.sign(b"before backup %d" % i)  # counters 0..4
        snap = os.path.join(e.dir, "coordinator.snapshot")
        _snapshot(e.coord, snap)
        shutil.copy(a.local.path, a.local.path + ".bak")
        shutil.copy(a.wm.path, a.wm.path + ".bak")
        for i in range(5):
            a.sign(b"after backup %d" % i)  # counters 5..9
        _restore(e.coord, snap)
        if not case.startswith("coordinator restored alone"):
            shutil.copy(a.local.path + ".bak", a.local.path)
        if case.startswith("LIMIT"):
            shutil.copy(a.wm.path + ".bak", a.wm.path)
        if "regrown" in case:
            for _ in range(8):  # heartbeats on the restored coordinator grow its log
                a.renew()
        kinds = [a.sign(b"after restore %d" % i)[0] for i in range(5)]
        return {"reused": e.reused(), "kinds": kinds,
                "alerts": [x["code"] for x in e.coord.alerts("K")]}
    finally:
        e.close()


def s9():
    cases = {}
    for c in S9_CASES:
        w, g = _s9(c, False), _s9(c, True)
        cases[c] = {"without": w["reused"], "with": g["reused"], "without_kinds": w["kinds"],
                    "with_kinds": g["kinds"], "with_alerts": g["alerts"]}
    main = {k: v for k, v in cases.items() if not k.startswith("LIMIT")}
    lim = {k: v for k, v in cases.items() if k.startswith("LIMIT")}
    # Totals count every case, the documented limit case included, consistently with the
    # limit_case sub-entry; excluding_limit_case holds the totals the PASS criterion uses.
    s = summarise(cases)
    s["totals_include_limit_case"] = True
    s["excluding_limit_case"] = ex = summarise(main)
    s["limit_case"] = summarise(lim)
    s["PASS"] = ex["reused_with_guard"] == 0 and ex["reused_without_guard"] > 0 and all(
        "COORDINATOR_ROLLBACK" in v["with_alerts"] for k, v in main.items() if "alone" not in k)
    s["pass_criterion"] = ("no reuse with the guard outside the documented limit case "
                           "(excluding_limit_case.reused_with_guard == 0), reuse without the check "
                           "> 0, and COORDINATOR_ROLLBACK raised in the restored-counter cases; the "
                           "limit case is expected to reuse with and without the guard")
    return {"summary": s, "cases": cases,
            "note": "without = guard with the log-chain check off; with = check on"}


ALL = [("s1_backup_restore", s1), ("s2_failover", s2), ("s3_two_signers", s3),
       ("s6_mark_exhausted_race", s6), ("s7_failover_exhaustion", s7),
       ("s8_budget_fee_bumps", s8), ("s9_coordinator_restore", s9)]
