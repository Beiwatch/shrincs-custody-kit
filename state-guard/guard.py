"""SHRINCS State Guard: a prototype custody state layer for stateful SHRINCS keys.

PROTOTYPE. SIMULATION ONLY. It runs on the custody kit's structural model of the SHRINCS
stateful path (../shrincs_model.py, in the parent folder), not on a real SHRINCS
implementation. Not audited, not for production.

Spec references are to the pinned review baseline PIN-R4-bip: SHRINCS/bips commit
7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de, file bip-XXXX.md, section "On Managing State"
(L2974-3000), and bip-XXXX/docs/state.md at the same commit:
  L2981  the state counter must never decrement
  L2988  counters must not be backed up and restored by any mechanism
  L2989  counters must not live in unprotected storage
  L2990  counters must not be exported and imported into other software
  L2991  implementations must not allow concurrent signing
  L2992  increment the counter in persistent storage before returning a signature
  L2993  record exhaustion before signing with the last usable counter; then stateless
  L2995  the counter must not be modified other than by these updates
  L2996  rollback-resistant storage is highly encouraged
  L2998  if correct state is not available, refuse the stateful path; stateless only
  L318   if the counter is lost, corrupted or otherwise uncertain, refuse stateful signing
  docs/state.md L161  commit updated state to all media before creating the signature

Parts:
  Coordinator    shared, strongly consistent store (SQLite here). One row per key plus a
                 per-key hash-chained log of every event (registration, lease changes,
                 every signature with its purpose, locks, exhaustion marks).
  LocalState     each signer's own counter file (epoch + next counter).
  Watermark      each signer's record of the highest log entry (seq, hash) it has seen
                 and verified, kept apart from the counter file.
  GuardedSigner  the only path to a signature.
"""

import hashlib
import json
import os
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# The custody kit's files sit in the parent folder of this one.
KIT = os.path.normpath(os.path.join(HERE, ".."))
if not os.path.exists(os.path.join(KIT, "shrincs_model.py")):
    raise ImportError("custody kit files (shrincs_model.py etc.) not found in the parent folder")
sys.dont_write_bytecode = True  # never write into the custody kit's folder
if KIT not in sys.path:
    sys.path.insert(0, KIT)

import shrincs_model as M  # noqa: E402  (custody kit model, read-only)

PURPOSES = ("payment", "fee_bump", "failed_round", "other")
THRESHOLDS = (50, 75, 90)
FORFEIT_MSG = "stateful budget forfeited on failover; plan key rotation"
GENESIS = "00" * 32


class Fenced(Exception):
    """The caller does not hold the key's current lease (stale epoch). Nothing is signed."""


class LeaseHeld(Exception):
    """Another signer holds an unexpired lease; takeover needs force=True."""


class HeadMoved(Exception):
    """The log head changed between the signer's chain check and its reservation."""


class Crash(Exception):
    """Injected crash, for the scenarios."""

    def __init__(self, step):
        super().__init__(step)
        self.step = step


def usable_leaves(structure):
    """Stateful signatures a key can make: tree leaves, limited to the u64 counter range."""
    return min(M.leaf_count(structure), M.U64_MAX + 1)


def is_last(structure, ctr):
    """True if ctr is the last usable counter (L2993)."""
    nxt = ctr + 1
    return nxt > M.U64_MAX or M.leaf_select(structure, nxt) is None


# ======================================================================== hash chain
def entry_hash(prev_hash, seq, key_id, kind, body):
    """Each entry commits to the previous entry's hash and to its own sequence number."""
    payload = json.dumps([seq, key_id, kind, body], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(bytes.fromhex(prev_hash) + payload.encode()).hexdigest()


def verify_segment(key_id, entries, seen_seq, seen_hash):
    """Check that `entries` (log entries from seq max(seen_seq,1) upward) extend the
    entry the signer last saw. Returns (ok, reason, (head_seq, head_hash))."""
    if seen_seq == 0:
        prev, expect = GENESIS, 1
        if not entries:
            return False, "log is empty", None
    else:
        if not entries or entries[0]["seq"] != seen_seq:
            head = entries[-1]["seq"] if entries else "none"
            return False, "log head %s is behind the seen sequence %d" % (head, seen_seq), None
        if entries[0]["hash"] != seen_hash:
            return False, "entry %d hash differs from the one seen: log was rewritten" % seen_seq, None
        prev, expect = seen_hash, seen_seq + 1
        entries = entries[1:]
    for e in entries:
        if e["seq"] != expect or e["prev"] != prev or \
                entry_hash(prev, e["seq"], key_id, e["kind"], e["body"]) != e["hash"]:
            return False, "hash chain broken at entry %d" % e["seq"], None
        prev, expect = e["hash"], expect + 1
    return True, None, (expect - 1, prev)


# ======================================================================== coordinator
class Coordinator:
    """Shared state for every key. Each operation is one IMMEDIATE transaction, so calls
    from any number of connections are serialised by SQLite's write lock. Every method X
    has a stepped form X_steps (a generator yielding at BEGIN, after the body and at
    COMMIT) so the scenarios can interleave operations in a chosen order; X itself just
    runs the same steps to completion.

    Prototype stand-in: production would use a consensus store or an HSM / secure element
    with a monotonic counter. Counters are stored as decimal text (SQLite integers stop at
    2^63-1; SHRINCS counters reach 2^64-1)."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS keys (
      key_id TEXT PRIMARY KEY, shape INTEGER NOT NULL, depth INTEGER NOT NULL,
      epoch INTEGER NOT NULL, active_signer TEXT, lease_expires REAL NOT NULL,
      next_counter TEXT NOT NULL, exhausted INTEGER NOT NULL DEFAULT 0,
      stateless_only INTEGER NOT NULL DEFAULT 0, lock_reason TEXT);
    CREATE TABLE IF NOT EXISTS log (
      key_id TEXT NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL,
      prev_hash TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY (key_id, seq));
    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT, key_id TEXT NOT NULL, ts REAL NOT NULL,
      level TEXT NOT NULL, code TEXT NOT NULL, message TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS warnings_fired (
      key_id TEXT NOT NULL, threshold INTEGER NOT NULL, PRIMARY KEY (key_id, threshold));
    """

    def __init__(self, path):
        self.path = path
        # timeout=0: a busy write lock is reported at once; callers wait (or yield).
        self.db = sqlite3.connect(path, timeout=0, isolation_level=None,
                                  check_same_thread=False)
        self._retry(lambda: self.db.execute("PRAGMA journal_mode=WAL"))
        self.db.execute("PRAGMA synchronous=FULL")
        self._retry(lambda: self.db.executescript(self.SCHEMA))

    @staticmethod
    def _retry(fn):
        while True:
            try:
                return fn()
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) and "busy" not in str(e):
                    raise
                time.sleep(0.0005)

    def connect_again(self):
        """A second, independent connection (another process or thread)."""
        return Coordinator(self.path)

    def close(self):
        self.db.close()

    # ---------------------------------------------------------------- transactions
    def _steps(self, body, label="tx"):
        cur = self.db.cursor()
        while True:
            try:
                cur.execute("BEGIN IMMEDIATE")
                break
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) and "busy" not in str(e):
                    raise
                yield label + " wait"
        yield label + " BEGIN"
        try:
            out = body(cur)
        except BaseException:
            cur.execute("ROLLBACK")
            raise
        yield label + " body"
        cur.execute("COMMIT")
        yield label + " COMMIT"
        return out

    @staticmethod
    def drive(gen):
        """Run a stepped operation to completion, waiting when the write lock is busy."""
        try:
            while True:
                if next(gen).endswith(" wait"):
                    time.sleep(0.0005)
        except StopIteration as stop:
            return stop.value

    def _txn(self, body):
        return self.drive(self._steps(body))

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _row(cur, key_id):
        r = cur.execute("SELECT shape, depth, epoch, active_signer, lease_expires, next_counter,"
                        " exhausted, stateless_only, lock_reason FROM keys WHERE key_id=?",
                        (key_id,)).fetchone()
        if r is None:
            raise KeyError(key_id)
        return {"structure": (r[0], r[1]), "epoch": r[2], "active": r[3], "lease_expires": r[4],
                "next": int(r[5]), "exhausted": bool(r[6]), "stateless_only": bool(r[7]),
                "lock_reason": r[8]}

    @staticmethod
    def _head(cur, key_id):
        r = cur.execute("SELECT seq, hash FROM log WHERE key_id=? ORDER BY seq DESC LIMIT 1",
                        (key_id,)).fetchone()
        return (r[0], r[1]) if r else (0, GENESIS)

    def _append(self, cur, key_id, kind, body):
        seq, prev = self._head(cur, key_id)
        seq += 1
        h = entry_hash(prev, seq, key_id, kind, body)
        cur.execute("INSERT INTO log VALUES (?,?,?,?,?,?)",
                    (key_id, seq, kind, json.dumps(body, sort_keys=True), prev, h))
        return {"seq": seq, "kind": kind, "body": body, "prev": prev, "hash": h}

    @staticmethod
    def _alert(cur, key_id, now, level, code, message):
        cur.execute("INSERT INTO alerts(key_id, ts, level, code, message) VALUES (?,?,?,?,?)",
                    (key_id, now, level, code, message))

    def _lock(self, cur, key_id, now, code, reason):
        if not self._row(cur, key_id)["stateless_only"]:
            cur.execute("UPDATE keys SET stateless_only=1, lock_reason=? WHERE key_id=?",
                        (reason, key_id))
            self._alert(cur, key_id, now, "ALERT", code, reason)
            self._append(cur, key_id, "lock", {"code": code, "reason": reason, "ts": now})

    @staticmethod
    def _fence(row, signer, epoch, now):
        if epoch != row["epoch"] or signer != row["active"]:
            raise Fenced("stale epoch %s for %s (current epoch %s held by %s)"
                         % (epoch, signer, row["epoch"], row["active"]))
        if now > row["lease_expires"]:
            raise Fenced("lease expired; renew before signing")

    # ---------------------------------------------------------------- reads
    def head(self, key_id):
        return self._head(self.db.cursor(), key_id)

    def chain_since(self, key_id, seq):
        rows = self.db.execute("SELECT seq, kind, body, prev_hash, hash FROM log WHERE key_id=?"
                               " AND seq>=? ORDER BY seq", (key_id, max(seq, 1))).fetchall()
        return [{"seq": r[0], "kind": r[1], "body": json.loads(r[2]), "prev": r[3], "hash": r[4]}
                for r in rows]

    def state(self, key_id):
        return self._row(self.db.cursor(), key_id)

    def alerts(self, key_id=None):
        q = "SELECT key_id, level, code, message FROM alerts"
        rows = self.db.execute(q + (" WHERE key_id=?" if key_id else "") + " ORDER BY id",
                               (key_id,) if key_id else ()).fetchall()
        return [{"key": r[0], "level": r[1], "code": r[2], "message": r[3]} for r in rows]

    # ---------------------------------------------------------------- lease / fencing
    def register_key(self, key_id, structure, signer, ttl, now):
        """Start tracking a newly generated key with counter 0 and epoch 1. Fails if the
        key exists: state is never reset (L2981, L2995)."""
        def body(cur):
            if cur.execute("SELECT 1 FROM keys WHERE key_id=?", (key_id,)).fetchone():
                raise ValueError("key already registered; state is never reset")
            cur.execute("INSERT INTO keys(key_id, shape, depth, epoch, active_signer,"
                        " lease_expires, next_counter) VALUES (?,?,?,?,?,?,?)",
                        (key_id, structure[0], structure[1], 1, signer, now + ttl, "0"))
            self._append(cur, key_id, "register", {"structure": list(structure), "signer": signer,
                                                   "epoch": 1, "ts": now})
            return 1
        return self._txn(body)

    def acquire(self, key_id, signer, ttl, now, force=False):
        """Take the key's lease. Always bumps the epoch, fencing every earlier holder. A
        takeover is a failover: the new holder has no trustworthy counter (it may not copy
        one, L2988, L2990), so the key becomes stateless-only (L2998)."""
        def body(cur):
            row = self._row(cur, key_id)
            if row["active"] and row["active"] != signer and now <= row["lease_expires"] \
                    and not force:
                raise LeaseHeld("lease held by %s until %.0f" % (row["active"], row["lease_expires"]))
            epoch = row["epoch"] + 1
            cur.execute("UPDATE keys SET epoch=?, active_signer=?, lease_expires=? WHERE key_id=?",
                        (epoch, signer, now + ttl, key_id))
            self._append(cur, key_id, "acquire", {"signer": signer, "epoch": epoch, "ts": now})
            self._alert(cur, key_id, now, "INFO", "FAILOVER",
                        "epoch %d -> %d, new active signer %s" % (row["epoch"], epoch, signer))
            self._lock(cur, key_id, now, "STATEFUL_FORFEITED", FORFEIT_MSG)
            return epoch
        return self._txn(body)

    def renew(self, key_id, signer, epoch, ttl, now):
        def body(cur):
            row = self._row(cur, key_id)
            if epoch != row["epoch"] or signer != row["active"]:
                raise Fenced("cannot renew: stale epoch")
            cur.execute("UPDATE keys SET lease_expires=? WHERE key_id=?", (now + ttl, key_id))
            self._append(cur, key_id, "renew", {"signer": signer, "epoch": epoch, "ts": now})
        return self._txn(body)

    # ---------------------------------------------------------------- reservations
    def _reserve_body(self, cur, key_id, signer, epoch, expected_next, purpose, now, expected_head):
        row = self._row(cur, key_id)
        self._fence(row, signer, epoch, now)
        if expected_head is not None and self._head(cur, key_id) != tuple(expected_head):
            raise HeadMoved()
        out = None
        if not row["stateless_only"] and not row["exhausted"]:
            if expected_next is None or expected_next != row["next"]:
                self._lock(cur, key_id, now, "RESTORE_SUSPECTED",
                           "local counter %s != coordinator %s for epoch %d; stateless only"
                           % (expected_next, row["next"], epoch))
            else:
                c = row["next"]
                leaf = M.leaf_select(row["structure"], c) if c <= M.U64_MAX else None
                if leaf is None:
                    cur.execute("UPDATE keys SET exhausted=1 WHERE key_id=?", (key_id,))
                    self._alert(cur, key_id, now, "WARN", "EXHAUSTED", "stateful budget used up")
                else:
                    last = is_last(row["structure"], c)
                    # L2992 / L2993: the increment, or the exhaustion mark, is committed
                    # before the counter leaves this transaction.
                    cur.execute("UPDATE keys SET next_counter=?, exhausted=? WHERE key_id=?",
                                (str(c + 1), 1 if last else 0, key_id))
                    if last:
                        self._alert(cur, key_id, now, "WARN", "EXHAUSTED",
                                    "last stateful counter %d reserved; stateless from now on" % c)
                    out = (c, leaf)
        entry = self._append(cur, key_id, "signature", {
            "path": "stateful" if out else "stateless", "counter": str(out[0]) if out else None,
            "epoch": epoch, "signer": signer, "purpose": purpose, "ts": now})
        if out:
            self._budget_warnings(cur, key_id, row["structure"], now)
        return {"result": out, "entry": entry}

    def reserve_steps(self, key_id, signer, epoch, expected_next, purpose, now, expected_head=None):
        """One transaction: fence check; log-head check; restore check; reserve.
        Result: {"result": (counter, leaf) or None for stateless, "entry": log entry}.
        Raises Fenced (nothing signed) or HeadMoved (re-check the chain and retry).

        expected_next is the signer's local counter; it must equal the coordinator's
        record exactly, or the key is locked stateless-only (L2998). The coordinator's
        value is never handed back to a signer to resume from (L2988, L2990)."""
        if purpose not in PURPOSES:
            raise ValueError("purpose must be one of %s" % (PURPOSES,))
        return self._steps(lambda cur: self._reserve_body(
            cur, key_id, signer, epoch, expected_next, purpose, now, expected_head), "R")

    def reserve(self, *a, **kw):
        return self.drive(self.reserve_steps(*a, **kw))

    def relabel(self, key_id, counter, purpose):
        """Re-label a logged stateful signature, e.g. to failed_round when the signing round
        that consumed the counter produced no usable signature. Appends; never rewrites."""
        if purpose not in PURPOSES:
            raise ValueError(purpose)
        return self._txn(lambda cur: self._append(
            cur, key_id, "relabel", {"counter": str(counter), "purpose": purpose}))

    def mark_exhausted_steps(self, key_id, now, reason="operator"):
        """Emergency stop of the stateful path. Same write lock as reserve, and no code path
        ever clears the flag, so a concurrent reservation cannot undo it."""
        def body(cur):
            cur.execute("UPDATE keys SET exhausted=1 WHERE key_id=?", (key_id,))
            self._alert(cur, key_id, now, "WARN", "MARKED_EXHAUSTED", reason)
            self._append(cur, key_id, "mark_exhausted", {"reason": reason, "ts": now})
            return "Ok"
        return self._steps(body, "M")

    def mark_exhausted(self, key_id, now, reason="operator"):
        return self.drive(self.mark_exhausted_steps(key_id, now, reason))

    def lock_stateless(self, key_id, now, code, reason):
        return self._txn(lambda cur: self._lock(cur, key_id, now, code, reason))

    # ---------------------------------------------------------------- budget
    def _signatures(self, cur, key_id):
        """Stateful/stateless signatures from the log, with relabels applied."""
        sigs, relabel = [], {}
        for kind, body in cur.execute("SELECT kind, body FROM log WHERE key_id=? AND kind IN"
                                      " ('signature','relabel') ORDER BY seq", (key_id,)):
            b = json.loads(body)
            if kind == "signature":
                sigs.append(b)
            else:
                relabel[b["counter"]] = b["purpose"]
        for s in sigs:
            if s["path"] == "stateful" and s["counter"] in relabel:
                s["purpose"] = relabel[s["counter"]]
        return sigs

    def _budget_warnings(self, cur, key_id, structure, now):
        total = usable_leaves(structure)
        used = cur.execute("SELECT COUNT(*) FROM log WHERE key_id=? AND kind='signature' AND"
                           " json_extract(body,'$.path')='stateful'", (key_id,)).fetchone()[0]
        for t in THRESHOLDS:
            if used * 100 >= t * total and not cur.execute(
                    "SELECT 1 FROM warnings_fired WHERE key_id=? AND threshold=?",
                    (key_id, t)).fetchone():
                cur.execute("INSERT INTO warnings_fired VALUES (?,?)", (key_id, t))
                self._alert(cur, key_id, now, "WARN", "BUDGET_%d" % t,
                            "%d%% of stateful budget used (%d of %d)" % (t, used, total))

    def budget(self, key_id, now, window_days=7.0):
        """Used vs remaining stateful signatures by purpose, and a days-left projection
        from the stateful rate over the last window_days."""
        cur = self.db.cursor()
        row = self._row(cur, key_id)
        total = usable_leaves(row["structure"])
        by = {p: 0 for p in PURPOSES}
        stateless_by = {p: 0 for p in PURPOSES}
        recent = 0
        for s in self._signatures(cur, key_id):
            if s["path"] == "stateful":
                by[s["purpose"]] += 1
                recent += s["ts"] > now - window_days * 86400
            else:
                stateless_by[s["purpose"]] += 1
        used = sum(by.values())
        remaining = 0 if (row["exhausted"] or row["stateless_only"]) else total - used
        rate = recent / window_days
        fired = [t for (t,) in cur.execute(
            "SELECT threshold FROM warnings_fired WHERE key_id=? ORDER BY threshold", (key_id,))]
        return {"stateful_total": total, "stateful_used": used, "stateful_remaining": remaining,
                "used_pct": round(100.0 * used / total, 1),
                "stateful_by_purpose": by, "stateless_by_purpose": stateless_by,
                "overhead_pct": round(100.0 * (used - by["payment"]) / used, 1) if used else 0.0,
                "rate_per_day": round(rate, 2),
                "days_left": round(remaining / rate, 1) if rate and remaining else
                (0.0 if not remaining else None),
                "warnings_fired": fired, "exhausted": row["exhausted"],
                "stateless_only": row["stateless_only"], "lock_reason": row["lock_reason"]}

    def _test_fast_forward(self, key_id, next_counter):
        """Test-only: jump a fresh key's counter forward, to reach the u64 edge or to
        start a scenario at a given counter."""
        self._txn(lambda cur: cur.execute("UPDATE keys SET next_counter=? WHERE key_id=?",
                                          (str(next_counter), key_id)))


# ======================================================================== signer-side files
def _atomic_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    d = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def _read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


class LocalState:
    """A signer's own counter file: {key_id, signer, epoch, next, locked}.
    In production: the signer's secure element / TPM NV index."""

    def __init__(self, path):
        self.path = path

    def read(self):
        return _read_json(self.path)

    def write(self, key_id, signer, epoch, nxt, locked=False):
        _atomic_json(self.path, {"key_id": key_id, "signer": signer, "epoch": epoch,
                                 "next": nxt, "locked": locked})


class Watermark:
    """Highest log entry (seq, hash) this signer has seen and verified, per key. Kept in a
    separate file from the counter. In production: a separate rollback-resistant medium
    (TPM NV index, secure element) or an external append-only witness."""

    def __init__(self, path):
        self.path = path

    def get(self, key_id):
        v = (_read_json(self.path) or {}).get(key_id)
        return (v["seq"], v["hash"]) if v else (0, GENESIS)

    def set(self, key_id, seq, h):
        cur = _read_json(self.path) or {}
        if seq >= cur.get(key_id, {}).get("seq", 0):
            cur[key_id] = {"seq": seq, "hash": h}
            _atomic_json(self.path, cur)


# ======================================================================== signer
class GuardedSigner:
    """The only way to get a signature for a guarded key.

    sign():
      1. local state must exist, belong to this key, signer and epoch, hold a counter and
         not be locked; otherwise the key is locked stateless-only + alert (L2998, L318);
      2. chain check: the coordinator's log must extend the entry this signer last saw
         (same hash at the seen sequence, intact links). A lower sequence or a different
         hash means the coordinator was rolled back: lock stateless-only + alert;
      3. one coordinator transaction: fence (stale epoch -> Fenced, nothing signed, not
         even statelessly, L2991), head unchanged since step 2, local counter equals the
         record, then commit the increment (or the exhaustion mark) and log the purpose;
      4. watermark and local counter written and fsynced;
      5. only then is the signature computed and returned (L2992, L2993, state.md L161).
    """

    def __init__(self, signer_id, key_id, coord, local_path, sk, pk, ledger,
                 clock=time.time, ttl=3600.0, chain_check=True):
        self.id, self.key, self.coord = signer_id, key_id, coord
        self.local = LocalState(local_path)
        self.wm = Watermark(local_path + ".watermark")
        self.sk, self.pk, self.ledger, self.clock, self.ttl = sk, pk, ledger, clock, ttl
        self.chain_check = chain_check
        self.epoch = None

    # ---------------------------------------------------------------- lifecycle
    def _check_chain(self, coord):
        seen_seq, seen_hash = self.wm.get(self.key)
        return verify_segment(self.key, coord.chain_since(self.key, seen_seq), seen_seq, seen_hash)

    def _see(self, coord):
        ok, reason, head = self._check_chain(coord)
        if ok:
            self.wm.set(self.key, *head)
        return ok, reason

    def register(self, structure):
        """For a newly generated key only."""
        self.epoch = self.coord.register_key(self.key, structure, self.id, self.ttl, self.clock())
        self._see(self.coord)
        self.local.write(self.key, self.id, self.epoch, 0)
        return self.epoch

    def take_over(self, force=False):
        """Failover / standby start. New epoch; this signer has no counter of its own and
        never takes one from the coordinator or a backup, so it signs stateless-only."""
        self.epoch = self.coord.acquire(self.key, self.id, self.ttl, self.clock(), force=force)
        self._see(self.coord)
        self.local.write(self.key, self.id, self.epoch, None)
        return {"epoch": self.epoch, "notice": FORFEIT_MSG}

    def renew(self):
        self.coord.renew(self.key, self.id, self.epoch, self.ttl, self.clock())

    def _local_counter(self):
        st = self.local.read()
        if st is None:
            return None, "local state missing or unreadable"
        if st.get("key_id") != self.key or st.get("signer") != self.id:
            return None, "local state belongs to another key or signer"
        if st.get("locked"):
            return None, "signer has locked this key locally"
        if st.get("epoch") != self.epoch:
            return None, "local state epoch %s != signer epoch %s" % (st.get("epoch"), self.epoch)
        if not isinstance(st.get("next"), int):
            return None, "no stateful counter held locally"
        return st["next"], None

    def _lock(self, coord, now, code, reason):
        st = self.local.read() or {}
        self.local.write(self.key, self.id, st.get("epoch", self.epoch), st.get("next"), locked=True)
        row = coord.state(self.key)
        if not row["stateless_only"]:
            coord.lock_stateless(self.key, now, code, reason)

    # ---------------------------------------------------------------- signing
    def sign_steps(self, message, purpose="payment", crash_at=None, coord=None):
        """Generator form of sign(); yields between steps. Returns
        ("stateful", leaf, sig, counter) or ("stateless", None, None, None)."""
        coord = coord or self.coord
        now = self.clock()
        expected, doubt = self._local_counter()
        if doubt is not None:
            row = coord.state(self.key)
            if not (row["stateless_only"] or row["exhausted"]) and row["epoch"] == self.epoch \
                    and row["active"] == self.id and "locked" not in doubt:
                self._lock(coord, now, "LOCAL_STATE_DOUBT", doubt + "; stateless only")
        expected_head = None
        for _attempt in range(50):
            if self.chain_check:
                ok, reason, head = self._check_chain(coord)
                if not ok:
                    self._lock(coord, now, "COORDINATOR_ROLLBACK", reason + "; stateless only")
                    expected, head = None, coord.head(self.key)  # sign stateless, fenced
                expected_head = head
            yield "S precheck"
            if crash_at == "before_reserve":
                raise Crash(crash_at)
            try:
                res = yield from coord.reserve_steps(self.key, self.id, self.epoch, expected,
                                                     purpose, now, expected_head)
                break
            except HeadMoved:
                yield "S head moved, re-check"
        else:
            raise RuntimeError("log head kept moving")
        entry = res["entry"]
        if self.chain_check and expected is not None:
            self.wm.set(self.key, entry["seq"], entry["hash"])  # links to the verified head
        r = res["result"]
        if r is None:
            return ("stateless", None, None, None)
        c, leaf = r
        if crash_at == "after_coordinator":
            raise Crash(crash_at)
        self.local.write(self.key, self.id, self.epoch, c + 1)
        yield "S local write"
        if crash_at == "after_local":
            raise Crash(crash_at)
        sig = M.wots_sign(M.Leaf(self.sk, self.pk, leaf[0], leaf[1]), message)
        if crash_at == "after_sign":
            raise Crash(crash_at)
        self.ledger.add(self.key, leaf, message, sig)
        return ("stateful", leaf, sig, c)

    def sign(self, message, purpose="payment", crash_at=None):
        return Coordinator.drive(self.sign_steps(message, purpose, crash_at))
