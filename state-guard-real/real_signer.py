"""Real SHRINCS signing for SHRINCSnet (signet only, test keys only).

Uses the reference SHRINCS code and the P2MR helpers vendored from shrincsnet/bitcoin-dev
(branch hashcover), commit b3f02cbb89d73cabfd69ca3e81c2c145d735eb79, files under
test/functional/test_framework/ (MIT; crypto/shrincs.py is CC0-1.0 OR MIT from upstream).
That code calls itself test-only: slow, not constant-time, no state management. This file
adds the state handling: the counter is fsynced to disk BEFORE a signature is computed.

TEST KEYS ON SHRINCSNET ONLY. Never use a key from here on any other network or for value.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(HERE, "vendor", "bitcoin-dev", "test", "functional")  # ./fetch_vendor.sh
VENDOR_COMMIT = "b3f02cbb89d73cabfd69ca3e81c2c145d735eb79"
sys.dont_write_bytecode = True
if not os.path.isdir(os.path.join(VENDOR, "test_framework")):
    raise ImportError("vendored test framework not found: run sh fetch_vendor.sh first")
if VENDOR not in sys.path:
    sys.path.insert(0, VENDOR)

from test_framework.crypto import shrincs as S  # noqa: E402
from test_framework import p2mr as P  # noqa: E402
from test_framework.script import CScript, OP_CHECKSIG, OP_RETURN  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

HRP_SIGNET = "tb"
UXMSS = 0
DEFAULT_STRUCTURE = (UXMSS, 16)  # unbalanced depth 16: 17 stateful signatures
SIGHASH_ALL = 0x01  # the PQC leaf's hash type byte is mandatory and not 0x00


def _atomic_write(path, text, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    d = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


class Key:
    """A SHRINCS key file (seed + structure) and its separate counter state file."""

    def __init__(self, path):
        self.path = path
        self.state_path = path + ".state"
        with open(path) as f:
            d = json.load(f)
        self.structure = bytes(d["structure"])
        self.seckey, self.pubkey = S.shrincs_keygen(bytes.fromhex(d["seed"]), self.structure)
        assert self.pubkey.hex() == d["pubkey"], "key file does not match its public key"

    @staticmethod
    def generate(path, structure=DEFAULT_STRUCTURE):
        if os.path.exists(path):
            raise FileExistsError("refusing to overwrite an existing key: %s" % os.path.basename(path))
        seed = os.urandom(48)  # CSRNG, as shrincs_keygen requires
        sk, pk = S.shrincs_keygen(seed, bytes(structure))
        _atomic_write(path, json.dumps({
            "WARNING": "TEST KEY, SHRINCSNET SIGNET ONLY. Never commit, copy or restore.",
            "seed": seed.hex(), "structure": list(structure), "pubkey": pk.hex()}, indent=1))
        _atomic_write(path + ".state", json.dumps({"next": 0}))
        return Key(path)

    # ---------------------------------------------------------------- counter state
    def read_next(self):
        with open(self.state_path) as f:
            v = json.load(f)["next"]
        return v  # int, or "exhausted"

    def _write_next(self, v):
        _atomic_write(self.state_path, json.dumps({"next": v}))

    def sign(self, msg, stateless=False):
        """Store, then sign (bip-XXXX.md L2992-2993): the incremented counter, or the
        exhaustion mark, is fsynced before shrincs_sign runs. Returns (sig, counter)."""
        ctr = None
        if not stateless:
            nxt = self.read_next()
            if nxt != "exhausted" and S.shrincs_sf_leaf_select(self.structure, nxt) is not None:
                ctr = nxt
                last = ctr + 1 > 2 ** 64 - 1 or S.shrincs_sf_leaf_select(self.structure, ctr + 1) is None
                self._write_next("exhausted" if last else ctr + 1)
        sig = S.shrincs_sign(msg, b"", self.seckey, ctr, None if ctr is not None else os.urandom(16))
        if not isinstance(sig, bytes):
            raise RuntimeError("shrincs_sign failed: %r" % (sig,))
        return sig, ctr


# -------------------------------------------------------------------- P2MR output
def p2mr_output(key):
    """Two-leaf P2MR tree. A tree of ONE leaf of version 0xc2 is anyone-can-spend on
    SHRINCSnet (doc/p2mr-pqc.md L62-64), so a second, unspendable leaf is added:
      pqc:  <0x01 || SHRINCS pubkey> OP_CHECKSIG   (leaf version 0xc2)
      burn: OP_RETURN "unspendable"                 (leaf version 0xc2, never satisfiable)"""
    pqc = CScript([P.pqc_shrincs_pubkey(key), OP_CHECKSIG])
    burn = CScript([OP_RETURN, b"unspendable"])
    return P.p2mr_construct([("pqc", pqc, P.LEAF_VERSION_PQC), ("burn", burn, P.LEAF_VERSION_PQC)])


def address(info, hrp=HRP_SIGNET):
    return encode_segwit_address(hrp, 2, info.merkle_root)


def sign_input(key, tx, spent_utxos, index, info, hash_type=SIGHASH_ALL, stateless=False):
    """Witness for spending input `index` through the pqc leaf:
    [signature || hash_type, leaf script, control block]."""
    leaf = info.leaves["pqc"]
    msg = P.p2mr_sighash(tx, spent_utxos, hash_type, index, leaf, key_version=P.KEY_TYPE_SHRINCS)
    sig, ctr = key.sign(msg, stateless=stateless)
    return [sig + bytes([hash_type]), bytes(leaf.script), P.p2mr_control_block(leaf)], msg, sig, ctr
