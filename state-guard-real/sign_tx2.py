"""A4 part 1: sign tx2 with FUNDED key 2 under State Guard (real SHRINCS, stateful path).

Spends key 2's coin (tx1 vout 0, 9,999,000 sats) to
  (a) 5,000,000 sats back to key 2's own address (a second coin for the failover step),
  (b) the rest minus FEE to key 1's address.
Primary and standby are separate OS processes (guard_real.py worker) sharing a fresh
coordinator in guard-live/. The primary registers the key (epoch 1 lease) and signs ONCE.
Refuses to run if tx2.hex or guard-live/ already exists. Nothing is broadcast.

Counter authority moves to the guard BEFORE signing: key 2's legacy real_signer state file
is set to "exhausted" (with a note), so real_signer.Key can never sign statefully with this
key again outside the guard (bip-XXXX L2990, L2991).

Usage: python3 -I sign_tx2.py              (the real, one-time signature)
       python3 -I sign_tx2.py --rehearse DIR  (same path on fresh throwaway keys in DIR)
"""

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import guard_real as GR  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402

R, S, P, G = GR.R, GR.S, GR.R.P, GR.G
KEY2 = os.path.join(HERE, "keys", "shrincsnet-test-key-2.json")
ADDR2 = "tb1zftkfztx7hk3skr6kpgpyuw7tjaa5t4zzz2mw2dll2nmpafjypyuqzadgu0"
ADDR1 = "tb1zj9jylsevgs9m0zycq7qs53kr86q5gejedlhzqhdjuvun420z5pmqhvytqv"
FUND_TXID = "9c39171cfe192f8e065fd884c14919219773a39df3a707c22acc4fc0bc83e0fb"
FUND_VOUT, FUND_VALUE = 0, 9_999_000
SELF_VALUE, FEE = 5_000_000, 1_000
LIVE = os.path.join(HERE, "guard-live")
OUT, OUT_CLEAN = os.path.join(HERE, "tx2.hex"), os.path.join(HERE, "tx2.clean.hex")


def rehearse(d):
    """Point everything at throwaway keys in d, to exercise the exact code path first."""
    global KEY2, ADDR2, ADDR1, LIVE, OUT, OUT_CLEAN, KEY1
    os.makedirs(d, exist_ok=True)
    k2 = R.Key.generate(os.path.join(d, "k2.json"))
    k1 = R.Key.generate(os.path.join(d, "k1.json"))
    KEY2, KEY1 = k2.path, k1.path
    ADDR2, ADDR1 = R.address(R.p2mr_output(k2)), R.address(R.p2mr_output(k1))
    LIVE, OUT, OUT_CLEAN = (os.path.join(d, x) for x in ("guard-live", "tx2.hex", "tx2.clean.hex"))


KEY1 = os.path.join(HERE, "keys", "shrincsnet-test-key.json")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--rehearse":
        rehearse(sys.argv[2])
    elif len(sys.argv) != 1:
        sys.exit(__doc__)
    if os.path.exists(OUT) or os.path.exists(LIVE):
        sys.exit("tx2.hex or guard-live/ exists: refusing to sign again (it would use another counter)")
    key2 = R.Key(KEY2)
    info2 = R.p2mr_output(key2)
    assert R.address(info2) == ADDR2, "key 2 address mismatch"
    key1 = R.Key(KEY1)
    info1 = R.p2mr_output(key1)
    assert R.address(info1) == ADDR1, "key 1 address mismatch"
    legacy_before = key2.read_next()
    assert legacy_before == 0, "key 2 legacy counter is %r, expected 0" % (legacy_before,)

    tx = CTransaction()
    tx.version = 2
    tx.nLockTime = 0
    tx.vin = [CTxIn(COutPoint(int(FUND_TXID, 16), FUND_VOUT), nSequence=0xfffffffd)]
    tx.vout = [CTxOut(SELF_VALUE, info2.scriptPubKey),
               CTxOut(FUND_VALUE - SELF_VALUE - FEE, info1.scriptPubKey)]
    spent = [CTxOut(FUND_VALUE, info2.scriptPubKey)]
    leaf = info2.leaves["pqc"]
    msg = P.p2mr_sighash(tx, spent, R.SIGHASH_ALL, 0, leaf, key_version=P.KEY_TYPE_SHRINCS)

    # Hand the counter to the guard before anything can sign.
    R._atomic_write(key2.state_path, json.dumps({
        "next": "exhausted", "managed_by": "State Guard (guard-live/coordinator.sqlite)",
        "note": "legacy path disabled at counter 0 when the key moved under the guard"}))
    os.makedirs(LIVE, mode=0o700)
    coord_path = os.path.join(LIVE, "coordinator.sqlite")

    def start(role):
        return subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "guard_real.py"), "worker",
                                 role, LIVE, KEY2, ADDR2],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def call(p, op, **kw):
        kw["op"] = op
        p.stdin.write(json.dumps(kw) + "\n")
        p.stdin.flush()
        r = json.loads(p.stdout.readline())
        if not r.get("ok"):
            raise RuntimeError("%s: %s" % (op, r))
        return r

    prim, stby = start("primary"), start("standby")
    try:
        now = time.time()
        for p in (prim, stby):
            call(p, "time", now=now)
            call(p, "guard", coordinator=coord_path, ttl=3600)
        reg = call(prim, "register")  # primary holds the epoch-1 lease; standby idle
        r = call(prim, "sign", msg=msg.hex(), purpose="payment")
        with open(os.path.join(LIVE, "tx2.sig.json"), "w") as f:  # keep it before anything else
            json.dump({"msg": msg.hex(), "reply": r}, f)
        pids = {"primary": prim.pid, "standby": stby.pid}
    finally:
        for p in (prim, stby):
            try:
                call(p, "quit")
            except Exception:
                p.kill()
            p.wait(30)

    sig = bytes.fromhex(r["sig"])
    assert r["kind"] == "stateful" and r["counter"] == 0, "guard did not sign statefully: %r" % r
    assert S.shrincs_verify(msg, sig, b"", key2.pubkey), "reference verification failed"
    assert GR.leaf_of(sig) == S.shrincs_sf_leaf_select(bytes(key2.structure), 0)
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [sig + bytes([R.SIGHASH_ALL]), bytes(leaf.script),
                                              P.p2mr_control_block(leaf)]
    hexstr = tx.serialize().hex()
    with open(OUT, "w") as f:
        f.write(hexstr + "\n")
    with open(OUT_CLEAN, "w") as f:
        f.write(hexstr)

    # Log the guard's state after signing.
    c = G.Coordinator(coord_path)
    kid = key2.pubkey.hex()[:16]
    state = {
        "txid": tx.txid_hex, "vsize": (tx.get_weight() + 3) // 4, "fee": FEE,
        "outputs": [{"sats": SELF_VALUE, "to": ADDR2}, {"sats": FUND_VALUE - SELF_VALUE - FEE, "to": ADDR1}],
        "signature": {"type": "stateful", "counter": r["counter"], "bytes": len(sig),
                      "leaf_index_height": list(GR.leaf_of(sig)), "verified_reference": True},
        "processes": pids, "epoch": reg["epoch"], "key_id": kid,
        "coordinator_row": c.state(kid), "coordinator_log": c.chain_since(kid, 1),
        "alerts": c.alerts(kid), "budget": c.budget(kid, time.time()),
        "primary_local": GR.G.LocalState(os.path.join(LIVE, "primary.local")).read(),
        "primary_watermark": GR.G.Watermark(os.path.join(LIVE, "primary.local.watermark")).get(kid),
        "standby_local": GR.G.LocalState(os.path.join(LIVE, "standby.local")).read(),
        "legacy_state_file": {"before": legacy_before, "after": key2.read_next()},
        "vendored_commit": R.VENDOR_COMMIT}
    c.close()
    with open(os.path.join(os.path.dirname(OUT), "tx2_guard_state.json"), "w") as f:
        json.dump(state, f, indent=1)
    print(json.dumps({k: state[k] for k in ("txid", "vsize", "signature", "epoch", "coordinator_row",
                                            "primary_local", "legacy_state_file")}, indent=1))


if __name__ == "__main__":
    main()
