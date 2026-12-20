"""Offline self-test of real SHRINCS signing. Uses a THROWAWAY key in a temp directory,
so the funded key's counters are not spent. Nothing touches the network.

Checks:
  1. a dummy P2MR spend of a made-up input is signed on the stateful path and verifies
     with the reference shrincs_verify, against the BIP 342 / P2MR signature message;
  2. the counter on disk is already incremented when shrincs_sign runs (store-then-sign);
  3. successive signatures use successive counters; the last counter is marked
     exhausted before it is used, and later signatures are stateless and still verify.
Usage: python3 -I selftest.py"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import real_signer as R  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut  # noqa: E402

results = []


def check(name, ok):
    results.append((name, bool(ok)))
    print("PASS" if ok else "FAIL", name)


REAL_SIGN = R.S.shrincs_sign
tmp = tempfile.mkdtemp(prefix="shrincs-selftest-")
try:
    key = R.Key.generate(os.path.join(tmp, "throwaway.json"), structure=(R.UXMSS, 2))  # 3 stateful
    info = R.p2mr_output(key)
    check("address is a signet P2MR (tb1z...) address", R.address(info).startswith("tb1z"))

    # Spy on shrincs_sign: record the on-disk counter at the moment it is called.
    real_sign, seen = R.S.shrincs_sign, []

    def spy(msg, ctx, sk, ctr, rand):
        seen.append((ctr, key.read_next()))
        return real_sign(msg, ctx, sk, ctr, rand)

    R.S.shrincs_sign = spy

    utxo = CTxOut(100_000, info.scriptPubKey)
    kinds = []
    for i in range(5):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int.from_bytes(bytes([i + 1]) * 32, "big"), 0))]  # made-up input
        tx.vout = [CTxOut(90_000, info.scriptPubKey)]
        wit, msg, sig, ctr = R.sign_input(key, tx, [utxo], 0, info)
        ok = R.S.shrincs_verify(msg, sig, b"", key.pubkey)
        kinds.append(("stateful %d" % ctr) if ctr is not None else "stateless")
        check("signature %d (%s, %d bytes) verifies" % (i, kinds[-1], len(sig)), ok)
        check("signature %d fails on a different message" % i,
              not R.S.shrincs_verify(bytes(32), sig, b"", key.pubkey))
        check("witness %d: sig+hashtype, script, control block (%d, %d, %d bytes)"
              % ((i,) + tuple(len(w) for w in wit)), wit[0][-1] == R.SIGHASH_ALL and len(wit) == 3)
    R.S.shrincs_sign = real_sign

    check("counters used in order 0,1,2 then stateless",
          kinds == ["stateful 0", "stateful 1", "stateful 2", "stateless", "stateless"])
    check("counter saved before signing: disk showed 1,2,'exhausted' while signing 0,1,2",
          [s for c, s in seen if c is not None] == [1, 2, "exhausted"])
    check("state file ends 'exhausted'", key.read_next() == "exhausted")
finally:
    R.S.shrincs_sign = REAL_SIGN
    shutil.rmtree(tmp, ignore_errors=True)

print("\n%d/%d checks passed" % (sum(ok for _, ok in results), len(results)))
sys.exit(0 if all(ok for _, ok in results) else 1)
