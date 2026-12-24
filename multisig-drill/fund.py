"""2-of-3 drill, round M1 step 3-4: the funding transaction. Spends the recovery drill's
throwaway output (one STATELESS signature; that key's counter is never used) to three
outputs of 1,000,000 sats at the 2-of-3 address, one per signer pair, plus change to a fresh
throwaway key. Verifies every signature. Writes funding.clean.hex. Does NOT broadcast.
Usage: python3 -I fund.py"""

import json
import math
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(HERE, "vendor", "bitcoin-dev", "test", "functional")  # sh fetch_vendor.sh
# The funding source key. In this drill it was the recovery drill's throwaway destination key
# (not published); to repeat the drill, put your own funded test key here and set SRC_TXID.
SRC_KEY = os.path.join(HERE, "keys", "source-throwaway.json")
OUT_HEX = os.path.join(HERE, "funding.clean.hex")
EXPLORER = "https://mempool.shrincsnet.com/api"
SRC_TXID, SRC_VOUT = "64adc3076cd5d35d00abec096984e450179438250f255da27a2a47d4498f828f", 0
PER_PAIR = 1_000_000
FEE_RATE = 3
sys.dont_write_bytecode = True
sys.path.insert(0, VENDOR)

from test_framework.crypto import shrincs as S  # noqa: E402
from test_framework import p2mr as P  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.script import CScript, OP_CHECKSIG, OP_RETURN  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

BURN = CScript([OP_RETURN, b"unspendable"])


def single_key_tree(pk):
    pqc = CScript([bytes([P.KEY_TYPE_SHRINCS]) + pk, OP_CHECKSIG])
    return P.p2mr_construct([("pqc", pqc, P.LEAF_VERSION_PQC), ("burn", BURN, P.LEAF_VERSION_PQC)])


def get(path):
    with urllib.request.urlopen(EXPLORER + path, timeout=30) as r:
        return json.loads(r.read())


def main():
    if os.path.exists(OUT_HEX):
        sys.exit("funding.clean.hex exists; this signs once")
    with open(os.path.join(HERE, "policy.json")) as f:
        pol = json.load(f)
    ms_spk = bytes.fromhex(pol["expected"]["scriptPubKey"])
    # Re-derive the 2-of-3 scriptPubKey from the public keys, as a check on policy.json.
    sys.path.insert(0, HERE)
    import setup as M
    pks = {n: bytes.fromhex(pol["signers"][n]["pubkey"]) for n in "ABC"}
    assert bytes(M.tree(pks).scriptPubKey) == ms_spk, "policy.json scriptPubKey does not re-derive"

    with open(SRC_KEY) as f:
        k = json.load(f)
    sk, pk = S.shrincs_keygen(bytes.fromhex(k["seed"]), bytes(k["structure"]))
    assert pk.hex() == k["pubkey"]
    src = single_key_tree(pk)
    out = get("/tx/%s" % SRC_TXID)["vout"][SRC_VOUT]
    assert out["scriptpubkey"] == bytes(src.scriptPubKey).hex(), "source output is not the throwaway key's"
    assert get("/tx/%s/outspends" % SRC_TXID)[SRC_VOUT]["spent"] is False, "source output already spent"
    value = out["value"]

    # Fresh change key (throwaway, gitignored).
    os.makedirs(os.path.join(HERE, "keys"), mode=0o700, exist_ok=True)
    cpath = os.path.join(HERE, "keys", "change-throwaway.json")
    cseed = os.urandom(48)
    _, cpk = S.shrincs_keygen(cseed, bytes([0, 16]))
    fd = os.open(cpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"WARNING": "THROWAWAY TEST KEY, SHRINCSNET ONLY", "seed": cseed.hex(),
                   "structure": [0, 16], "pubkey": cpk.hex()}, f)
    change = single_key_tree(cpk)

    tx = CTransaction()
    tx.version, tx.nLockTime = 2, 0
    tx.vin = [CTxIn(COutPoint(int(SRC_TXID, 16), SRC_VOUT), nSequence=0xfffffffd)]
    tx.vout = [CTxOut(PER_PAIR, CScript(ms_spk)) for _ in range(3)] + [CTxOut(0, change.scriptPubKey)]
    leaf = src.leaves["pqc"]
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(S.SHRINCS_SL_SIGNATURE_SIZE + 1), bytes(leaf.script),
                                              P.p2mr_control_block(leaf)]
    vsize = (tx.get_weight() + 3) // 4
    fee = math.ceil(FEE_RATE * vsize)
    tx.vout[3].nValue = value - 3 * PER_PAIR - fee
    spent = [CTxOut(value, src.scriptPubKey)]
    msg = P.p2mr_sighash(tx, spent, 0x01, 0, leaf, key_version=P.KEY_TYPE_SHRINCS)
    sig = S.shrincs_sign(msg, b"", sk, None, os.urandom(16))  # state_ctr = None: stateless
    assert len(sig) == S.SHRINCS_SL_SIGNATURE_SIZE and sig[0] == S.FXMSS_HEIGHT, "not stateless"
    assert S.shrincs_verify(msg, sig, b"", pk), "signature does not verify"
    assert not S.shrincs_verify(bytes(32), sig, b"", pk)
    tx.wit.vtxinwit[0].scriptWitness.stack[0] = sig + bytes([0x01])
    weight = tx.get_weight()
    assert (weight + 3) // 4 == vsize
    with open(OUT_HEX, "w") as f:
        f.write(tx.serialize().hex())
    result = {"txid": tx.txid_hex, "weight": weight, "vsize": vsize, "fee_sats": fee,
              "input": {"txid": SRC_TXID, "vout": SRC_VOUT, "value": value},
              "outputs": [{"vout": i, "value": PER_PAIR, "to": "2-of-3", "for_pair": p}
                          for i, p in enumerate(("AB", "AC", "BC"))] +
                         [{"vout": 3, "value": tx.vout[3].nValue, "to": "change",
                           "address": encode_segwit_address("tb", 2, change.merkle_root)}],
              "signature": {"bytes": len(sig), "stateless": True, "verified": True}}
    with open(os.path.join(HERE, "funding_result.json"), "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
