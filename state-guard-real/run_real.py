"""A3: before/after scenarios for State Guard on the REAL SHRINCS signer. OFFLINE.

Every signer runs as its own OS process (guard_real.py worker); primary and standby share
one coordinator (SQLite) and each has its own local counter file and watermark. Each run
uses a fresh THROWAWAY key generated in a scratch folder (.run-a3/, deleted at the end);
the funded keys in keys/ are never opened. Every released signature is verified again here
with the reference shrincs_verify, and one-time-key reuse is read from the signature bytes
(leaf index + height), not from the signers' own bookkeeping.

Usage: python3 -I run_real.py      Writes results_real.json and RESULTS.md. Exit 0 if all pass.
"""

import concurrent.futures as CF
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import guard_real as GR  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut  # noqa: E402

S, R = GR.S, GR.R
P = R.P
RUN = os.path.join(HERE, ".run-a3")
STRUCTURE = (S.FXMSS_SHAPE_UNBALANCED, 10)  # 11 stateful signatures per throwaway key
T0 = 1_800_000_000.0


class Worker:
    """One signer, one OS process."""

    def __init__(self, role, env):
        self.role = role
        self.p = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "guard_real.py"),
                                   "worker", role, env.dir, env.keyfile],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.pid = self.p.pid

    def __call__(self, op, **kw):
        kw["op"] = op
        self.p.stdin.write(json.dumps(kw) + "\n")
        self.p.stdin.flush()
        out = json.loads(self.p.stdout.readline())
        assert out["pid"] == self.pid
        return out

    def close(self):
        try:
            self("quit")
        finally:
            self.p.wait(30)


class Env:
    def __init__(self, name):
        self.name = name
        self.dir = os.path.join(RUN, name)
        os.makedirs(self.dir)
        self.keyfile = os.path.join(self.dir, "throwaway.json")
        self.key = R.Key.generate(self.keyfile, structure=STRUCTURE)
        self.info = R.p2mr_output(self.key)
        self.coord_path = os.path.join(self.dir, "coordinator.sqlite")
        self.now = T0
        self.w = {}
        self.released, self.refused, self.events = [], [], []

    def worker(self, role):
        w = self.w[role] = Worker(role, self)
        w("time", now=self.now)
        return w

    def tick(self, s=1.0):
        self.now += s
        for w in self.w.values():
            w("time", now=self.now)

    def msg(self, label):
        """Real P2MR signature message (BIP 342 style sighash) of a made-up spend."""
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int.from_bytes(R.S.sha256(label.encode()), "big"), 0))]
        tx.vout = [CTxOut(90_000, self.info.scriptPubKey)]
        return P.p2mr_sighash(tx, [CTxOut(100_000, self.info.scriptPubKey)], R.SIGHASH_ALL, 0,
                              self.info.leaves["pqc"], key_version=P.KEY_TYPE_SHRINCS)

    def sign(self, role, label, mode="guard"):
        m = self.msg(label)
        r = self.w[role]("sign", msg=m.hex(), mode=mode)
        if not r["ok"]:
            self.refused.append({"signer": role, "pid": r["pid"], "msg": label,
                                 "refused": r.get("refused"), "error": r["error"]})
            self.events.append("%s %s: REFUSED (%s)" % (role, label, r.get("refused") or r["error"]))
            return None
        sig = bytes.fromhex(r["sig"])
        ok = S.shrincs_verify(m, sig, b"", self.key.pubkey)  # independent reference check
        leaf = GR.leaf_of(sig)
        self.released.append({"signer": role, "pid": r["pid"], "msg": label, "msg_hash": m.hex(),
                              "kind": r["kind"], "counter": r["counter"], "leaf": leaf,
                              "sig_bytes": len(sig), "sig_sha256": R.S.sha256(sig).hex(),
                              "verified": bool(ok)})
        self.events.append("%s %s: %s%s" % (role, label, r["kind"],
                                            "" if r["counter"] is None else " ctr %d" % r["counter"]))
        return r

    def reuse(self):
        by = {}
        for x in self.released:
            if x["leaf"] is not None:
                by.setdefault(tuple(x["leaf"]), []).append(x)
        out = []
        for leaf, xs in sorted(by.items()):
            if len({x["msg_hash"] for x in xs}) > 1:
                out.append({"leaf_index_height": list(leaf), "counters": sorted({x["counter"] for x in xs}),
                            "signers": [(x["signer"], x["pid"], x["msg"]) for x in xs],
                            "all_verified": all(x["verified"] for x in xs)})
        return out

    def alerts(self):
        if not os.path.exists(self.coord_path):
            return []
        c = sqlite3.connect(self.coord_path)
        try:
            return [r[0] for r in c.execute("SELECT code FROM alerts ORDER BY id")]
        except sqlite3.OperationalError:
            return []
        finally:
            c.close()

    def result(self, **extra):
        pids = sorted({x["pid"] for x in self.released} | {x["pid"] for x in self.refused})
        r = {"run": self.name, "reused_leaves": len(self.reuse()), "reuse": self.reuse(),
             "signatures": self.released, "refused": self.refused, "events": self.events,
             "alerts": self.alerts(), "pids": {k: w.pid for k, w in self.w.items()},
             "all_verified": all(x["verified"] for x in self.released),
             "stateful": sum(x["kind"] == "stateful" for x in self.released),
             "stateless": sum(x["kind"] == "stateless" for x in self.released)}
        r.update(extra)
        assert len(pids) <= len(self.w)
        return r

    def close(self):
        for w in self.w.values():
            try:
                w.close()
            except Exception:
                w.p.kill()


def run(name, fn):
    e = Env(name)
    try:
        return fn(e)
    finally:
        e.close()


# ================================================================ (a) failover
def a_without(e):
    p, s = e.worker("primary"), e.worker("standby")
    p("naive", fresh=True)
    e.sign("primary", "pay-0", "naive")                       # ctr 0
    shutil.copy(os.path.join(e.dir, "primary.naive.state"),    # state replicated to standby
                os.path.join(e.dir, "standby.naive.state"))
    e.sign("primary", "pay-1", "naive")                       # ctr 1 (not yet replicated)
    s("naive")                                                 # standby takes over from its replica
    e.sign("standby", "standby-pay-1", "naive")               # primary still thinks it is active
    e.sign("primary", "pay-2", "naive")
    e.sign("standby", "standby-pay-2", "naive")
    return e.result()


def a_with(e):
    p, s = e.worker("primary"), e.worker("standby")
    p("guard", coordinator=e.coord_path)
    p("register")
    e.sign("primary", "pay-0")
    e.sign("primary", "pay-1")
    e.tick(60)                                   # primary's lease (3600 s) is still valid
    s("guard", coordinator=e.coord_path)
    s("take_over", force=True)                   # standby takes over; primary not told
    e.sign("standby", "standby-pay-1")
    e.sign("primary", "pay-2")                   # primary still thinks it is active
    e.sign("standby", "standby-pay-2")
    e.sign("primary", "pay-3")
    renew = p("renew")
    return e.result(primary_renew_after_takeover=renew.get("refused") or renew.get("error"))


# ================================================================ (b) signer local state restored
B_CASES = ["counter file restored", "counter file and watermark restored"]


def b_without(e):
    p = e.worker("primary")
    p("naive", fresh=True)
    st = os.path.join(e.dir, "primary.naive.state")
    e.sign("primary", "pay-0", "naive")
    shutil.copy(st, st + ".bak")
    e.sign("primary", "pay-1", "naive")
    e.sign("primary", "pay-2", "naive")
    shutil.copy(st + ".bak", st)                 # restore from the earlier copy
    e.sign("primary", "after-restore-0", "naive")
    e.sign("primary", "after-restore-1", "naive")
    return e.result()


def b_with(case):
    def f(e):
        p = e.worker("primary")
        p("guard", coordinator=e.coord_path)
        p("register")
        loc = os.path.join(e.dir, "primary.local")
        files = [loc] + ([loc + ".watermark"] if "watermark" in case else [])
        e.sign("primary", "pay-0")
        for x in files:
            shutil.copy(x, x + ".bak")
        e.sign("primary", "pay-1")
        e.sign("primary", "pay-2")
        for x in files:
            shutil.copy(x + ".bak", x)
        e.sign("primary", "after-restore-0")
        e.sign("primary", "after-restore-1")
        return e.result()
    return f


# ================================================================ (c) coordinator restored (s9)
C_CASES = ["coordinator + signer counter restored, head behind",
           "coordinator + signer counter restored, log regrown past the watermark",
           "coordinator restored alone",
           "LIMIT: coordinator, counter and watermark all restored"]


def c_run(case, chain_check):
    def f(e):
        p = e.worker("primary")
        p("guard", coordinator=e.coord_path, chain_check=chain_check)
        p("register")
        loc = os.path.join(e.dir, "primary.local")
        for i in range(3):
            e.sign("primary", "before-backup-%d" % i)          # counters 0..2
        snap = e.coord_path + ".snapshot"
        src = sqlite3.connect(e.coord_path)
        dst = sqlite3.connect(snap)
        src.backup(dst)
        dst.close()
        shutil.copy(loc, loc + ".bak")
        shutil.copy(loc + ".watermark", loc + ".watermark.bak")
        for i in range(3):
            e.sign("primary", "after-backup-%d" % i)           # counters 3..5
        back = sqlite3.connect(snap)
        back.backup(src)                                       # live coordinator := backup
        back.close()
        src.close()
        if not case.startswith("coordinator restored alone"):
            shutil.copy(loc + ".bak", loc)
        if case.startswith("LIMIT"):
            shutil.copy(loc + ".watermark.bak", loc + ".watermark")
        if "regrown" in case:
            for _ in range(8):
                e.tick(1)
                p("renew")
        for i in range(2):
            e.sign("primary", "after-restore-%d" % i)
        return e.result(chain_check=chain_check)
    return f


# ================================================================ driver
def plan():
    jobs = [("a", "failover", "without", "a_without", a_without),
            ("a", "failover", "with", "a_with", a_with)]
    for i, c in enumerate(B_CASES):
        jobs += [("b", c, "without", "b%d_without" % i, b_without),
                 ("b", c, "with", "b%d_with" % i, b_with(c))]
    for i, c in enumerate(C_CASES):
        jobs += [("c", c, "without", "c%d_without" % i, c_run(c, False)),
                 ("c", c, "with", "c%d_with" % i, c_run(c, True))]
    return jobs


def summarise(results):
    sc = {"a": "a) failover (standby takes over, primary still active)",
          "b": "b) signer local state restored from an earlier copy",
          "c": "c) coordinator restored from backup (hash-chain check)"}
    out = {}
    for s, title in sc.items():
        rows = [r for r in results if r["scenario"] == s]
        main = [r for r in rows if not r["case"].startswith("LIMIT")]
        lim = [r for r in rows if r["case"].startswith("LIMIT")]
        d = {"title": title,
             "reused_without_guard": sum(r["reused_leaves"] for r in main if r["side"] == "without"),
             "reused_with_guard": sum(r["reused_leaves"] for r in main if r["side"] == "with"),
             "cases": sorted({r["case"] for r in main})}
        if lim:
            d["limit_case"] = {"case": lim[0]["case"],
                               "reused_without_guard": sum(r["reused_leaves"] for r in lim if r["side"] == "without"),
                               "reused_with_guard": sum(r["reused_leaves"] for r in lim if r["side"] == "with")}
        out[s] = d
    return out


def checks(results, summary):
    by = {r["run"]: r for r in results}
    c = []

    def chk(name, ok):
        c.append({"check": name, "PASS": bool(ok)})

    chk("every released signature verifies with the reference shrincs_verify",
        all(r["all_verified"] for r in results))
    chk("primary and standby ran as separate OS processes",
        by["a_with"]["pids"]["primary"] != by["a_with"]["pids"]["standby"] != os.getpid())
    aw = by["a_without"]
    chk("(a) without guard: primary and standby signed different messages with the SAME counter",
        any({x[0] for x in r["signers"]} == {"primary", "standby"} for r in aw["reuse"]))
    ag = by["a_with"]
    chk("(a) with guard: old primary fenced on every attempt, nothing signed after takeover",
        len([x for x in ag["refused"] if x["signer"] == "primary" and x["refused"] == "Fenced"]) == 2
        and ag["primary_renew_after_takeover"] == "Fenced")
    chk("(a) with guard: standby signed stateless only",
        [x["kind"] for x in ag["signatures"] if x["signer"] == "standby"] == ["stateless", "stateless"])
    chk("(a) with guard: FAILOVER + STATEFUL_FORFEITED alerts",
        {"FAILOVER", "STATEFUL_FORFEITED"} <= set(ag["alerts"]))
    for i in range(len(B_CASES)):
        g = by["b%d_with" % i]
        chk("(b%d) with guard: RESTORE_SUSPECTED, key locked, signatures after restore stateless" % i,
            "RESTORE_SUSPECTED" in g["alerts"] and
            [x["kind"] for x in g["signatures"] if x["msg"].startswith("after-restore")] == ["stateless"] * 2)
    for i, case in enumerate(C_CASES):
        g = by["c%d_with" % i]
        if case.startswith("LIMIT"):
            continue
        want = {"COORDINATOR_ROLLBACK", "RESTORE_SUSPECTED"} if "alone" in case else {"COORDINATOR_ROLLBACK"}
        chk("(c%d) with guard: %s, signatures after restore stateless" % (i, "/".join(sorted(want))),
            want & set(g["alerts"]) and
            [x["kind"] for x in g["signatures"] if x["msg"].startswith("after-restore")] == ["stateless"] * 2)
    for s, d in summary.items():
        chk("(%s) reuse without guard > 0 and with guard == 0" % s,
            d["reused_without_guard"] > 0 and d["reused_with_guard"] == 0)
    return c


def main():
    t0 = time.time()
    funded = {}
    kd = os.path.join(HERE, "keys")
    if os.path.isdir(kd):  # stat only (never opened), to show they were not modified
        funded = {n: os.stat(os.path.join(kd, n)).st_mtime_ns for n in sorted(os.listdir(kd))}
    import test_guard_real
    tr = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(
        unittest.defaultTestLoader.loadTestsFromModule(test_guard_real))
    tests = {"run": tr.testsRun, "failures": len(tr.failures), "errors": len(tr.errors),
             "passed": tr.wasSuccessful()}

    shutil.rmtree(RUN, ignore_errors=True)
    os.makedirs(RUN)
    results = []
    try:
        jobs = plan()
        with CF.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
            futs = {ex.submit(run, name, fn): (s, case, side) for s, case, side, name, fn in jobs}
            for f in CF.as_completed(futs):
                s, case, side = futs[f]
                r = f.result()
                r.update(scenario=s, case=case, side=side)
                results.append(r)
                print("done", r["run"], "reused", r["reused_leaves"], file=sys.stderr)
    finally:
        shutil.rmtree(RUN, ignore_errors=True)
    results.sort(key=lambda r: r["run"])
    summary = summarise(results)
    ck = checks(results, summary)
    funded_after = {n: os.stat(os.path.join(kd, n)).st_mtime_ns for n in sorted(os.listdir(kd))} \
        if os.path.isdir(kd) else {}
    ck.append({"check": "funded keys in keys/ not modified (mtime, stat only)",
               "PASS": funded == funded_after})
    nsig = sum(len(r["signatures"]) for r in results)
    out = {"note": "Real SHRINCS signatures (reference shrincs_sign) on throwaway test keys, each "
                   "verified with the reference shrincs_verify. Offline: nothing broadcast. "
                   "Signers ran as separate OS processes sharing one SQLite coordinator.",
           "vendored_commit": R.VENDOR_COMMIT,
           "guard_py_sha256_unchanged_rules": GR.guard_sha256(),
           "structure": list(STRUCTURE),
           "summary": summary, "signatures_total": nsig,
           "signatures_verified": sum(x["verified"] for r in results for x in r["signatures"]),
           "unit_tests": tests, "checks": ck,
           "PASS": tests["passed"] and all(x["PASS"] for x in ck),
           "seconds": round(time.time() - t0, 1), "runs": results}
    with open(os.path.join(HERE, "results_real.json"), "w") as f:
        json.dump(out, f, indent=1)
    write_md(out)
    print(json.dumps({k: out[k] for k in ("summary", "signatures_total", "signatures_verified",
                                          "unit_tests", "PASS", "seconds")}, indent=1))
    for x in ck:
        print("PASS" if x["PASS"] else "FAIL", x["check"])
    return 0 if out["PASS"] else 1


def write_md(o):
    L = ["# State Guard on the real SHRINCS signer (round A3)", "",
         "Offline. Throwaway test keys only (fresh key per run, deleted afterwards); the funded "
         "keys in `keys/` were not opened. Nothing was broadcast.", "",
         "**Signatures are real SHRINCS signatures** made by the reference `shrincs_sign` from the "
         "vendored shrincsnet/bitcoin-dev test framework, commit `%s`, and every one was verified "
         "with the reference `shrincs_verify` (%d of %d verified). Reuse is read from the signature "
         "bytes (leaf index and height), not from the signers' bookkeeping."
         % (o["vendored_commit"], o["signatures_verified"], o["signatures_total"]), "",
         "The guard is `../state-guard/guard.py`, imported unchanged (sha256 "
         "`%s`); `guard_real.py` swaps only its model for the reference leaf selection and signer. "
         "Primary and standby run as separate OS processes sharing one SQLite coordinator, each "
         "with its own local counter file and watermark." % o["guard_py_sha256_unchanged_rules"], "",
         "| Scenario | One-time leaves reused WITHOUT guard | WITH guard |", "|---|---|---|"]
    for s, d in o["summary"].items():
        L.append("| %s | %d | %d |" % (d["title"], d["reused_without_guard"], d["reused_with_guard"]))
        if "limit_case" in d:
            lc = d["limit_case"]
            L.append("| &nbsp;&nbsp;known limit: %s | %d | %d |" % (lc["case"][7:], lc["reused_without_guard"],
                                                                  lc["reused_with_guard"]))
    L += ["", "Without guard: (a) and (b) use `real_signer.Key`'s own store-then-sign counter file; "
          "(c) is the guard with its log hash-chain check switched off. With guard: (a) the old "
          "primary is fenced (nothing signed, not even stateless) and the standby signs stateless "
          "only; (b) the exact-match check raises RESTORE_SUSPECTED and locks the key stateless-only; "
          "(c) the watermark/hash-chain check raises COORDINATOR_ROLLBACK (or exact-match catches "
          "a coordinator restored alone). The limit row (coordinator, counter and watermark all "
          "restored together) is the same known limit as in the simulation: it needs a "
          "rollback-resistant watermark (TPM/secure element or external witness).", "",
          "Unit tests: %d run, %s. Checks: %d/%d pass. Overall: **%s**. Details: `results_real.json`."
          % (o["unit_tests"]["run"], "passed" if o["unit_tests"]["passed"] else "FAILED",
             sum(c["PASS"] for c in o["checks"]), len(o["checks"]), "PASS" if o["PASS"] else "FAIL"),
          "", "Run: `python3 -I run_real.py`", ""]
    with open(os.path.join(HERE, "RESULTS.md"), "w") as f:
        f.write("\n".join(L))


if __name__ == "__main__":
    sys.exit(main())
