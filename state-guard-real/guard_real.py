"""State Guard on the REAL SHRINCS signer. OFFLINE, THROWAWAY TEST KEYS ONLY.

The guard's design and rules are not re-implemented here: this file imports the simulation
guard (../state-guard/guard.py) unchanged, and replaces only the model it
signed with. Every reservation the unchanged Coordinator / GuardedSigner makes now drives
the reference SHRINCS stateful signer (shrincs_sign / shrincs_sf_leaf_select from the
vendored shrincsnet/bitcoin-dev test framework, see real_signer.VENDOR_COMMIT), and every
signature is checked with the reference shrincs_verify before it is released.

  * leaf selection and leaf counts: the reference shrincs_sf_leaf_select
  * signature: computed only after the guard's sign_steps has committed the coordinator
    reservation, the watermark and the local counter (store-then-sign, unchanged order);
    stateful with the reserved counter, or stateless (fresh randomness) when the guard
    says the stateful path is refused. Fenced signers get nothing, not even stateless.
  * the "without guard" baseline is real_signer.Key's own store-then-sign counter file.

Process mode: `python3 -I guard_real.py worker ROLE DIR KEYFILE` runs one signer as its
own OS process, taking JSON commands on stdin (one per line) and answering on stdout.

The worker refuses any key file under keys/ unless that key's exact P2MR address is given
as an explicit extra argument (opt-in per funded key; used by sign_tx2.py only).
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import real_signer as R  # noqa: E402  (also puts the vendored test framework on sys.path)

S = R.S
GUARD_DIR = os.path.normpath(os.path.join(HERE, "..", "state-guard"))  # sibling folder
GUARD_PY = os.path.join(GUARD_DIR, "guard.py")
if GUARD_DIR not in sys.path:
    sys.path.insert(0, GUARD_DIR)
import guard as G  # noqa: E402  (State Guard, rules unchanged)

FUNDED_KEYS_DIR = os.path.join(HERE, "keys")


def guard_sha256():
    with open(GUARD_PY, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ======================================================================== real model
class _Deferred:
    """Placeholder the unchanged sign_steps receives instead of a model signature; the
    real signature is computed by RealGuardedSigner right after sign_steps returns."""


class RealModel:
    """Stands in for shrincs_model inside guard.py. Only the functions the guard calls."""
    U64_MAX = 2 ** 64 - 1

    @staticmethod
    def leaf_select(structure, ctr):
        return S.shrincs_sf_leaf_select(bytes(structure), ctr)

    @staticmethod
    def leaf_count(structure):
        shape, depth = structure
        return depth + 1 if shape == S.FXMSS_SHAPE_UNBALANCED else 2 ** depth

    @staticmethod
    def Leaf(*a):
        return a

    @staticmethod
    def wots_sign(leaf, message):
        return _Deferred


G.M = RealModel  # the guard now selects leaves with the reference SHRINCS code


class _NoLedger:
    def add(self, *a):
        pass


def leaf_of(sig):
    """Leaf position read from the signature bytes themselves: for a
    stateful signature as (index, height) like shrincs_sf_leaf_select, None for a
    stateless one (first byte FXMSS_HEIGHT)."""
    h = sig[0]
    if h == S.FXMSS_HEIGHT:
        return None
    n = S.ceildiv(min(S.FXMSS_HEIGHT - h, S.FXMSS_INDEX_BITS), 8)
    return (int.from_bytes(sig[17:17 + n], "big"), h)


class Unverified(Exception):
    pass


def _check(msg, sig, pk):
    if not isinstance(sig, bytes):
        raise RuntimeError("shrincs_sign failed: %r" % (sig,))
    if not S.shrincs_verify(msg, sig, b"", pk):
        raise Unverified("reference shrincs_verify rejected the signature; not released")
    return sig


class RealGuardedSigner(G.GuardedSigner):
    """GuardedSigner (unchanged rules) whose output is a real SHRINCS signature."""

    def __init__(self, signer_id, key, coord, local_path, structure, clock, ttl, chain_check=True):
        super().__init__(signer_id, key.pubkey.hex()[:16], coord, local_path, key.seckey,
                         key.pubkey, _NoLedger(), clock=clock, ttl=ttl, chain_check=chain_check)
        self.realkey, self.structure = key, tuple(structure)

    def sign_real(self, message, purpose="payment"):
        kind, leaf, placeholder, ctr = G.Coordinator.drive(self.sign_steps(message, purpose))
        # sign_steps has already committed reservation, watermark and local counter.
        if kind == "stateful":
            assert placeholder is _Deferred and leaf == RealModel.leaf_select(self.structure, ctr)
            sig = S.shrincs_sign(message, b"", self.realkey.seckey, ctr, None)
        else:
            sig = S.shrincs_sign(message, b"", self.realkey.seckey, None, os.urandom(16))
        return kind, ctr, _check(message, sig, self.realkey.pubkey)


class NaiveRealSigner(R.Key):
    """Without the guard: real_signer.Key (store-then-sign counter file), with the state
    file at a path of this signer's own."""

    def __init__(self, keyfile, state_path):
        super().__init__(keyfile)
        self.state_path = state_path

    def sign_real(self, message):
        sig, ctr = self.sign(message)
        return ("stateful" if ctr is not None else "stateless"), ctr, _check(message, sig, self.pubkey)


# ======================================================================== worker process
def worker(role, workdir, keyfile, allow_funded_address=None):
    funded = os.path.realpath(keyfile).startswith(os.path.realpath(FUNDED_KEYS_DIR) + os.sep)
    if funded and not allow_funded_address:
        raise SystemExit("refusing a key under keys/: throwaway test keys only")
    key = R.Key(keyfile)
    if funded and R.address(R.p2mr_output(key)) != allow_funded_address:
        raise SystemExit("funded key does not have the address that was explicitly allowed")
    now = [0.0]
    guarded = {}
    naive = None
    coord = None

    def reply(**kw):
        kw["pid"] = os.getpid()
        sys.stdout.write(json.dumps(kw) + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        cmd = json.loads(line)
        op = cmd["op"]
        try:
            if op == "time":
                now[0] = float(cmd["now"])
                reply(ok=True)
            elif op == "guard":  # start this process's guarded signer
                if coord is None:
                    coord = G.Coordinator(cmd["coordinator"])
                guarded["s"] = RealGuardedSigner(
                    role, key, coord, os.path.join(workdir, role + ".local"),
                    key.structure, lambda: now[0], float(cmd.get("ttl", 3600)),
                    chain_check=cmd.get("chain_check", True))
                reply(ok=True, key_id=guarded["s"].key)
            elif op == "resume":  # a restarted signer believes the epoch in its own local file
                st = guarded["s"].local.read() or {}
                guarded["s"].epoch = st.get("epoch")
                reply(ok=True, epoch=guarded["s"].epoch, local=st)
            elif op == "register":
                reply(ok=True, epoch=guarded["s"].register(tuple(key.structure)))
            elif op == "take_over":
                reply(ok=True, **guarded["s"].take_over(force=cmd.get("force", False)))
            elif op == "renew":
                guarded["s"].renew()
                reply(ok=True)
            elif op == "naive":  # start this process's unguarded signer
                naive = NaiveRealSigner(keyfile, os.path.join(workdir, role + ".naive.state"))
                if cmd.get("fresh"):
                    R._atomic_write(naive.state_path, json.dumps({"next": 0}))
                reply(ok=True)
            elif op == "sign":
                msg = bytes.fromhex(cmd["msg"])
                s = naive if cmd.get("mode") == "naive" else guarded["s"]
                kind, ctr, sig = s.sign_real(msg) if s is naive else s.sign_real(msg, cmd.get("purpose", "payment"))
                reply(ok=True, kind=kind, counter=ctr, sig=sig.hex())
            elif op == "quit":
                reply(ok=True)
                return
            else:
                reply(ok=False, error="unknown op " + op)
        except G.Fenced as e:
            reply(ok=False, refused="Fenced", error=str(e))
        except Exception as e:  # report, keep serving
            reply(ok=False, error="%s: %s" % (type(e).__name__, e))


if __name__ == "__main__":
    if len(sys.argv) in (5, 6) and sys.argv[1] == "worker":
        worker(*sys.argv[2:])  # optional 6th: the funded key's address, explicit opt-in
    else:
        sys.exit(__doc__)
