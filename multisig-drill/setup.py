"""2-of-3 drill, round M1 step 1-2: create three independent SHRINCS test signers A, B, C
(SHRINCSnet signet only), their backups and the shared, non-secret policy.json.
Refuses to overwrite anything. Usage: python3 -I setup.py"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(HERE, "vendor", "bitcoin-dev", "test", "functional")  # sh fetch_vendor.sh
sys.dont_write_bytecode = True
sys.path.insert(0, VENDOR)

from test_framework.crypto import shrincs as S  # noqa: E402
from test_framework import p2mr as P  # noqa: E402
from test_framework.script import CScript, OP_CHECKSIG, OP_CHECKSIGVERIFY  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

COMMIT = "b3f02cbb89d73cabfd69ca3e81c2c145d735eb79"
STRUCTURE = bytes([0, 16])  # UXMSS, depth 16: 17 stateful signatures per signer
SIGNERS = ("A", "B", "C")
PAIRS = (("A", "B"), ("A", "C"), ("B", "C"))


def pair_script(pk1, pk2):
    return CScript([bytes([P.KEY_TYPE_SHRINCS]) + pk1, OP_CHECKSIGVERIFY,
                    bytes([P.KEY_TYPE_SHRINCS]) + pk2, OP_CHECKSIG])


def tree(pks):
    """Leaf order and shape: [A+B, [A+C, B+C]] (A+B at depth 1, the others at depth 2)."""
    leaf = {a + b: (a + b, pair_script(pks[a], pks[b]), P.LEAF_VERSION_PQC) for a, b in PAIRS}
    return P.p2mr_construct([leaf["AB"], [leaf["AC"], leaf["BC"]]])


def sha(rel):
    with open(os.path.join(VENDOR, rel), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def main():
    if os.path.exists(os.path.join(HERE, "backups")) or os.path.exists(os.path.join(HERE, "signers")):
        sys.exit("signers or backups already exist; refusing to overwrite")
    pks = {}
    for name in SIGNERS:
        seed = os.urandom(48)
        _, pk = S.shrincs_keygen(seed, STRUCTURE)
        pks[name] = pk
        # The signer's own device (the "original"): seed, structure, public key.
        d = os.path.join(HERE, "signers", name)
        os.makedirs(d, mode=0o700)
        write_private(os.path.join(d, "key.json"), json.dumps(
            {"WARNING": "TEST KEY, SHRINCSNET SIGNET ONLY", "signer": name, "seed": seed.hex(),
             "structure": list(STRUCTURE), "pubkey": pk.hex()}))
        # The signer's backup: the seed only (plus the shared policy, below).
        b = os.path.join(HERE, "backups", name)
        os.makedirs(b, mode=0o700)
        write_private(os.path.join(b, "seed.secret"),
                      "SHRINCS seed of signer %s (48 bytes, hex). TEST KEY, SHRINCSNET SIGNET ONLY.\n%s\n"
                      % (name, seed.hex()))
    info = tree(pks)
    addr = encode_segwit_address("tb", 2, info.merkle_root)
    leaves = []
    for a, b in PAIRS:
        l = info.leaves[a + b]
        leaves.append({"name": a + b, "signers": [a, b], "leaf_version": "0xc2",
                       "script": "PUSH(0x01 || pubkey_%s) OP_CHECKSIGVERIFY PUSH(0x01 || pubkey_%s) OP_CHECKSIG" % (a, b),
                       "script_hex": bytes(l.script).hex(), "depth": len(l.merklebranch) // 32,
                       "witness": "[sig_%s || hash_type, sig_%s || hash_type, leaf script, control block]" % (b, a)})
    policy = {
        "WARNING": "Test wallet, SHRINCSnet signet only.",
        "policy": "2-of-3: any two of signers A, B, C",
        "network": {"name": "SHRINCSnet (custom signet)", "bech32_hrp": "tb",
                    "signetchallenge": "512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae",
                    "output_type": "P2MR (BIP 360), witness version 2"},
        "signers": {n: {"pubkey": pks[n].hex(), "key_type_byte": "0x01 (SHRINCS)"} for n in SIGNERS},
        "shrincs": {"keygen": "shrincs_keygen(seed48, sf_structure) from the reference code below",
                    "sf_structure": {"bytes": list(STRUCTURE), "shape": "UXMSS (unbalanced, shape byte 0)",
                                     "depth": STRUCTURE[1], "stateful_budget": STRUCTURE[1] + 1},
                    "same_structure_for_all_signers": True,
                    "signing_context": "empty (b\"\")"},
        "p2mr_tree": {
            "construction": "p2mr_construct([AB, [AC, BC]]) of the reference code: BIP 341 "
                            "TapLeaf/TapBranch tagged hashes, no internal key",
            "leaf_order": ["AB", "AC", "BC"],
            "shape": "AB at depth 1; AC and BC at depth 2, under one branch",
            "leaves": leaves,
            "merkle_root": info.merkle_root.hex()},
        "spend_rules": {"sighash": "BIP 342 signature message for the spent leaf, key_version = 0x01",
                        "hash_type": "0x01 SIGHASH_ALL, always appended (mandatory, not 0x00)",
                        "signature_order": "the first signer's signature is on top of the stack: it is "
                                           "checked by OP_CHECKSIGVERIFY, so it is the SECOND stack element",
                        "stateful_path_after_restore": "FORBIDDEN (bip-XXXX.md L2988, L2998): sign "
                                                       "statelessly (state_ctr = None)"},
        "expected": {"address": addr, "scriptPubKey": bytes(info.scriptPubKey).hex()},
        "reference_code": {"repo": "shrincsnet/bitcoin-dev", "branch": "hashcover", "commit": COMMIT,
                           "files_sha256": {r: sha(r) for r in ("test_framework/crypto/shrincs.py",
                                                                "test_framework/p2mr.py",
                                                                "test_framework/script.py")}},
    }
    text = json.dumps(policy, indent=1)
    with open(os.path.join(HERE, "policy.json"), "w") as f:
        f.write(text)
    for name in SIGNERS:
        with open(os.path.join(HERE, "backups", name, "policy.json"), "w") as f:
            f.write(text)
    print("2-of-3 address", addr)


if __name__ == "__main__":
    main()
