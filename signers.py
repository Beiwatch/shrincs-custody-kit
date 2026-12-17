"""Model signers with persisted state, used by the scenarios.

NaiveSigner      - keeps `next` in a plain file, the pattern the spec forbids for
                   backups (spec L2988-2990). Order is configurable for scenario 2.
SpecSigner       - follows "On Managing State" (spec L2974-3000): the counter is
                   checked against a rollback-resistant monotonic counter (modelling a
                   TPM/HSM NV counter that backups cannot carry); a mismatch means
                   "correct state is not available", so the stateful path is refused
                   (spec L2998). Exhaustion is recorded before the last stateful
                   signature (spec L2993).
"""

import os

import shrincs_model as M


class Ledger:
    """Records every released stateful signature, to detect one-time-key reuse."""

    def __init__(self):
        self.by_leaf = {}

    def add(self, key_id, leaf_pos, message, sig):
        self.by_leaf.setdefault((key_id, leaf_pos), []).append((message, sig))

    def reused(self):
        return {k: v for k, v in self.by_leaf.items() if len({m for m, _ in v}) > 1}


class StateFile:
    def __init__(self, path):
        self.path = path

    def read(self):
        if not os.path.exists(self.path):
            return None
        with open(self.path) as f:
            v = f.read().strip()
        return "EXHAUSTED" if v == "EXHAUSTED" else int(v)

    def write(self, v):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            f.write(str(v))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


class NaiveSigner:
    """order: 'persist-first' (spec order), 'sign-persist-release', 'release-then-persist'.
    wrap64: emulate a u64 counter that wraps instead of recording exhaustion."""

    def __init__(self, key_id, sk_seed, pk_seed, structure, state_path, ledger,
                 order="persist-first", wrap64=False):
        self.key_id, self.sk, self.pk, self.structure = key_id, sk_seed, pk_seed, structure
        self.state = StateFile(state_path)
        self.ledger, self.order, self.wrap64 = ledger, order, wrap64
        if self.state.read() is None:
            self.state.write(0)

    def _next(self, ctr):
        n = ctr + 1
        return n & M.U64_MAX if self.wrap64 else n

    def sign(self, message, crash_at=None):
        """Returns (kind, leaf_pos, sig) or raises Crash at the named step."""
        ctr = self.state.read()
        pos = M.leaf_select(self.structure, ctr) if ctr != "EXHAUSTED" else None
        if pos is None:
            return ("stateless", None, None)
        steps = {
            "persist-first": ["persist", "sign", "release"],
            "sign-persist-release": ["sign", "persist", "release"],
            "release-then-persist": ["sign", "release", "persist"],
        }[self.order]
        sig = None
        out = None
        for step in steps:
            if crash_at == step:
                raise Crash(step, out)
            if step == "persist":
                self.state.write(self._next(ctr))
            elif step == "sign":
                sig = M.wots_sign(M.Leaf(self.sk, self.pk, pos[0], pos[1]), message)
            elif step == "release":
                self.ledger.add(self.key_id, pos, message, sig)
                out = ("stateful", pos, sig)
        return out


class Crash(Exception):
    def __init__(self, step, released):
        super().__init__(step)
        self.step, self.released = step, released


class MonotonicCounter:
    """Rollback-resistant counter (e.g. TPM NV counter). Not part of any backup."""

    def __init__(self):
        self.value = 0

    def bump_to(self, v):
        assert v >= self.value, "monotonic counter cannot decrease"
        self.value = v


class SpecSigner(NaiveSigner):
    def __init__(self, *a, monotonic=None, **kw):
        kw.setdefault("order", "persist-first")
        super().__init__(*a, **kw)
        self.mono = monotonic or MonotonicCounter()

    def sign(self, message, crash_at=None):
        ctr = self.state.read()
        if ctr == "EXHAUSTED":
            return ("stateless", None, None)
        if ctr != self.mono.value:  # state not known to be current: spec L2998
            return ("stateless-refused", None, None)
        pos = M.leaf_select(self.structure, ctr)
        if pos is None:
            return ("stateless", None, None)
        nxt = ctr + 1
        last = M.leaf_select(self.structure, nxt) is None or nxt > M.U64_MAX
        # persist BEFORE signing/returning (spec L2992-2993)
        self.mono.bump_to(nxt)
        self.state.write("EXHAUSTED" if last else nxt)
        sig = M.wots_sign(M.Leaf(self.sk, self.pk, pos[0], pos[1]), message)
        self.ledger.add(self.key_id, pos, message, sig)
        return ("stateful", pos, sig)
