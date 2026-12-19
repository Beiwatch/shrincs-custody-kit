"""Scenario 8: cross-key state overwrite when synced state lacks key_id binding.

A custodian manages two distinct SHRINCS keys (K_A and K_B) whose stateful counters are
persisted or replicated as bare counter records without a key identifier, as can happen
when following state-sync layouts that omit a key_id field (see docs/state.md and the
discussion in bitcoin/bips#2407). Both signers strictly persist the next counter before
signing (spec L2992-2993).

During a misrouted state sync, slot collision, or cross-key restore, one key's counter
record is written into the other key's state file:
  1. Lower-over-higher (K_B's ctr=1 overwrites K_A's ctr=5): K_A's counter drops back
     to 1 and K_A silently reuses leaves 1..4 on subsequent signatures.
  2. Higher-over-lower (K_A's ctr=5 overwrites K_B's ctr=1): K_B does not reuse a leaf,
     so no reuse alert fires, but it silently skips leaves 1..4 (or drops prematurely to
     the stateless path if the incoming record is exhausted).
  3. Monotonic-only merge (max(local, incoming), still no key_id): prevents K_A from
     rolling back, yet still lets K_A's higher counter jump K_B forward or exhaust K_B.
  4. Key-bound state ({key_id, ctr} verified on every sync and load): rejects records
     carrying a different or missing key_id. On a rejected sync packet, the signer keeps
     its own counter; if its on-disk file was swapped with K_B's file, it refuses the
     stateful path and falls back to stateless (spec L2998).

Pass: neither key reuses a leaf, skips leaves, or is prematurely exhausted; mismatched
or untagged records are rejected fail-closed. Fail: any reused leaf, silent skip, or
premature exhaustion.
Spec lines (shrincs-bip 4a01ad55): L2983, L2988-2993, L2995, L2998, L3111-3135.
"""

import json
import os
import shutil

import common as C
import shrincs_model as M
from signers import Ledger

TREE = (M.FXMSS_SHAPE_UNBALANCED, 15)  # 16 stateful leaves: counters 0..15


def _key_material(tag):
    return (
        C.SK[:15] + bytes([tag]),
        C.PK[:15] + bytes([tag]),
    )


class BareStore:
    """Plain counter record without a key_id field."""

    def __init__(self, path):
        self.path = path

    def read(self):
        if not os.path.exists(self.path):
            return None
        with open(self.path) as f:
            return json.load(f)

    def write(self, ctr):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"ctr": ctr}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


class BoundStore:
    """Counter record bound to a specific key_id."""

    def __init__(self, path):
        self.path = path

    def read(self):
        if not os.path.exists(self.path):
            return None
        with open(self.path) as f:
            return json.load(f)

    def write(self, key_id, ctr):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"key_id": key_id, "ctr": ctr}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


class SyncSigner:
    """Persist-before-sign signer supporting bare, monotonic-bare, and key-bound stores."""

    def __init__(self, key_id, sk, pk, structure, store_path, ledger, mode):
        self.key_id, self.sk, self.pk = key_id, sk, pk
        self.structure, self.ledger, self.mode = structure, ledger, mode
        self.store = BoundStore(store_path) if mode == "bound" else BareStore(store_path)
        self.signed_counters = []
        if self.store.read() is None:
            if mode == "bound":
                self.store.write(key_id, 0)
            else:
                self.store.write(0)

    def snapshot(self):
        return dict(self.store.read())

    def apply_sync(self, record):
        """Apply an incoming replicated state record. Returns True if accepted."""
        if not isinstance(record, dict) or "ctr" not in record:
            return False
        incoming = record["ctr"]
        if incoming != "EXHAUSTED" and (not isinstance(incoming, int) or incoming < 0):
            return False

        if self.mode == "bare":
            self.store.write(incoming)
            return True

        if self.mode == "monotonic_bare":
            cur = self.store.read()["ctr"]
            if cur == "EXHAUSTED":
                return False
            if incoming == "EXHAUSTED" or incoming > cur:
                self.store.write(incoming)
                return True
            return False

        if self.mode == "bound":
            if record.get("key_id") != self.key_id:
                return False
            cur_rec = self.store.read()
            if cur_rec.get("key_id") != self.key_id:
                return False
            cur = cur_rec["ctr"]
            if cur == "EXHAUSTED":
                return False
            if incoming == "EXHAUSTED" or incoming > cur:
                self.store.write(self.key_id, incoming)
                return True
            return False

        raise ValueError(self.mode)

    def sign(self, message):
        rec = self.store.read()
        if rec is None:
            return ("stateless-refused", None, None)
        if self.mode == "bound" and rec.get("key_id") != self.key_id:
            return ("stateless-refused", None, None)
        ctr = rec.get("ctr")
        if ctr == "EXHAUSTED":
            return ("stateless", None, None)
        pos = M.leaf_select(self.structure, ctr)
        if pos is None:
            return ("stateless", None, None)
        nxt = ctr + 1
        last = M.leaf_select(self.structure, nxt) is None or nxt > M.U64_MAX
        next_val = "EXHAUSTED" if last else nxt
        if self.mode == "bound":
            self.store.write(self.key_id, next_val)
        else:
            self.store.write(next_val)
        sig = M.wots_sign(M.Leaf(self.sk, self.pk, pos[0], pos[1]), message)
        self.ledger.add(self.key_id, pos, message, sig)
        self.signed_counters.append(ctr)
        return ("stateful", pos, sig)


def _setup_pair(mode, count_a=5, count_b=1, exhaust_a=False):
    d = C.workdir("s8-" + mode)
    led = Ledger()
    sk_a, pk_a = _key_material(0xA1)
    sk_b, pk_b = _key_material(0xB2)
    path_a = os.path.join(d, "key_a.state")
    path_b = os.path.join(d, "key_b.state")
    a = SyncSigner("K_A", sk_a, pk_a, TREE, path_a, led, mode)
    b = SyncSigner("K_B", sk_b, pk_b, TREE, path_b, led, mode)
    n_a = M.leaf_count(TREE) if exhaust_a else count_a
    for i in range(n_a):
        a.sign(b"a-init-%d" % i)
    for i in range(count_b):
        b.sign(b"b-init-%d" % i)
    return d, led, a, b, path_a, path_b


def _reused_for(led, key_id):
    return {k: v for k, v in led.reused().items() if k[0] == key_id}


def run_lower_over_higher(mode):
    d, led, a, b, _, _ = _setup_pair(mode, count_a=5, count_b=1)
    try:
        accepted = a.apply_sync(b.snapshot())
        kinds = [a.sign(b"a-after-%d" % i)[0] for i in range(4)]
        reused = _reused_for(led, "K_A")
        out = {
            "sync_accepted": accepted,
            "a_kinds_after": kinds,
            "a_reused_leaves": len(reused),
            "a_counters_after": a.signed_counters[-4:],
        }
        if reused:
            first_key = next(iter(reused))
            info = C.analyse_reuse(reused[first_key], first_key[1][0], first_key[1][1])
            out["sample_reused_leaf_per_try"] = C.lg(info["per_try"])
        return out
    finally:
        C.cleanup(d)


def run_higher_over_lower(mode, exhaust_a=False):
    d, led, a, b, _, _ = _setup_pair(mode, count_a=5, count_b=1, exhaust_a=exhaust_a)
    try:
        before_ctr = b.snapshot()["ctr"]
        accepted = b.apply_sync(a.snapshot())
        kind = b.sign(b"b-after-0")[0]
        after_first = b.signed_counters[-1] if kind == "stateful" else None
        skipped = (after_first - before_ctr) if (after_first is not None and after_first > before_ctr) else 0
        return {
            "sync_accepted": accepted,
            "b_reused_leaves": len(_reused_for(led, "K_B")),
            "b_kind_after": kind,
            "b_skipped_leaves": skipped,
            "b_prematurely_exhausted": exhaust_a and kind == "stateless",
        }
    finally:
        C.cleanup(d)


def run_untagged_record_rejected():
    d, led, a, _, _, _ = _setup_pair("bound", count_a=5, count_b=0)
    try:
        accepted = a.apply_sync({"ctr": 0})
        kind = a.sign(b"a-after-untagged")[0]
        return {
            "sync_accepted": accepted,
            "a_kind_after": kind,
            "a_next_counter_used": a.signed_counters[-1],
            "a_reused_leaves": len(_reused_for(led, "K_A")),
        }
    finally:
        C.cleanup(d)


def run_swapped_file_on_disk(mode):
    d, led, a, b, path_a, path_b = _setup_pair(mode, count_a=5, count_b=1)
    try:
        shutil.copyfile(path_b, path_a)
        kinds = [a.sign(b"a-swap-%d" % i)[0] for i in range(3)]
        return {
            "a_kinds_after_swap": kinds,
            "a_reused_leaves": len(_reused_for(led, "K_A")),
        }
    finally:
        C.cleanup(d)


def run(demo=True):
    cases = {
        "bare | lower over higher (K_B ctr=1 -> K_A ctr=5)": run_lower_over_higher("bare"),
        "bare | higher over lower (K_A ctr=5 -> K_B ctr=1)": run_higher_over_lower("bare"),
        "bare | exhausted over live (K_A exhausted -> K_B ctr=1)": run_higher_over_lower("bare", exhaust_a=True),
        "monotonic_bare | lower over higher": run_lower_over_higher("monotonic_bare"),
        "monotonic_bare | higher over lower": run_higher_over_lower("monotonic_bare"),
        "monotonic_bare | exhausted over live": run_higher_over_lower("monotonic_bare", exhaust_a=True),
        "bound | lower over higher": run_lower_over_higher("bound"),
        "bound | higher over lower": run_higher_over_lower("bound"),
        "bound | exhausted over live": run_higher_over_lower("bound", exhaust_a=True),
        "bound | untagged sync record rejected": run_untagged_record_rejected(),
        "bare | swapped state file on disk": run_swapped_file_on_disk("bare"),
        "bound | swapped state file on disk": run_swapped_file_on_disk("bound"),
    }
    return {
        "tree": "UXMSS depth 15 (16 stateful leaves) for two keys K_A and K_B",
        "cases": cases,
        "FAIL_bare_lower_over_higher_reuses": cases["bare | lower over higher (K_B ctr=1 -> K_A ctr=5)"]["a_reused_leaves"] == 4,
        "FAIL_bare_higher_over_lower_skips": cases["bare | higher over lower (K_A ctr=5 -> K_B ctr=1)"]["b_skipped_leaves"] == 4,
        "FAIL_monotonic_bare_still_skips_or_exhausts": (
            cases["monotonic_bare | higher over lower"]["b_skipped_leaves"] == 4
            and cases["monotonic_bare | exhausted over live"]["b_prematurely_exhausted"]
        ),
        "PASS_bound_rejects_all_cross_key_syncs": (
            not cases["bound | lower over higher"]["sync_accepted"]
            and not cases["bound | higher over lower"]["sync_accepted"]
            and not cases["bound | exhausted over live"]["sync_accepted"]
            and cases["bound | lower over higher"]["a_reused_leaves"] == 0
            and cases["bound | higher over lower"]["b_skipped_leaves"] == 0
            and not cases["bound | exhausted over live"]["b_prematurely_exhausted"]
        ),
        "PASS_bound_rejects_untagged_record": (
            not cases["bound | untagged sync record rejected"]["sync_accepted"]
            and cases["bound | untagged sync record rejected"]["a_next_counter_used"] == 5
        ),
        "PASS_bound_refuses_swapped_file": (
            cases["bound | swapped state file on disk"]["a_reused_leaves"] == 0
            and all(k == "stateless-refused" for k in cases["bound | swapped state file on disk"]["a_kinds_after_swap"])
        ),
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=1))
