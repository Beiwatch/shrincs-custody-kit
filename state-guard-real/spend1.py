"""Build and sign tx1: spend the funded output of key 1 to key 2's address, through the
SHRINCS stateful path. Signs ONCE: refuses if tx1.hex already exists (every signature
consumes a counter). Nothing is broadcast.
Usage: python3 -I spend1.py <funding_txid> <vout> <value_sats> <fee_sats>"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import real_signer as R  # noqa: E402
from test_framework.messages import (  # noqa: E402
    COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut)

OUT = os.path.join(R.HERE, "tx1.hex")
if os.path.exists(OUT):
    sys.exit("tx1.hex exists: refusing to sign again (it would use another counter)")

txid, vout, value, fee = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
src = R.Key(os.path.join(R.HERE, "keys", "shrincsnet-test-key.json"))
dst = R.Key(os.path.join(R.HERE, "keys", "shrincsnet-test-key-2.json"))
src_info, dst_info = R.p2mr_output(src), R.p2mr_output(dst)

tx = CTransaction()
tx.version = 2
tx.nLockTime = 0
tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), nSequence=0xfffffffd)]
tx.vout = [CTxOut(value - fee, dst_info.scriptPubKey)]
spent = [CTxOut(value, src_info.scriptPubKey)]

counter_before = src.read_next()
wit, msg, sig, ctr = R.sign_input(src, tx, spent, 0, src_info)
assert ctr is not None, "expected a stateful signature"
assert R.S.shrincs_verify(msg, sig, b"", src.pubkey), "local verification failed"
tx.wit.vtxinwit = [CTxInWitness()]
tx.wit.vtxinwit[0].scriptWitness.stack = wit

hexstr = tx.serialize().hex()
with open(OUT, "w") as f:
    f.write(hexstr + "\n")
print("txid            :", tx.txid_hex)
print("counter used    :", ctr, "(state before %s, now %s)" % (counter_before, src.read_next()))
print("signature bytes :", len(sig))
print("vsize           :", (tx.get_weight() + 3) // 4)
print("fee             :", fee, "sats ->", dst_info and R.address(dst_info))
print("saved           :", os.path.basename(OUT))
