"""A4 part 2: failover on the live coordinator (guard-live/), then tx3, signed by the standby.

  1. old primary restarts (separate OS process) believing its epoch-1 lease;
  2. standby (separate OS process) takes the lease by force: epoch 2, key locked stateless-only;
  3. old primary tries to sign tx3's message through the guard: must be refused, no signature;
  4. standby signs tx3 (tx2 vout 0, 5,000,000 sats -> key 1's address) STATELESS, once;
     verified with the reference shrincs_verify.
Writes tx3.hex, tx3.clean.hex (no newline) and a4_failover_log.json. Nothing is broadcast.
Refuses to run if tx3.hex exists.

Usage: python3 -I a4_failover.py               (live)
       python3 -I a4_failover.py --rehearse DIR (on a sign_tx2.py --rehearse DIR setup)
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
BASE = HERE
KEY2 = os.path.join(HERE, "keys", "shrincsnet-test-key-2.json")
ADDR2 = "tb1zftkfztx7hk3skr6kpgpyuw7tjaa5t4zzz2mw2dll2nmpafjypyuqzadgu0"
ADDR1 = "tb1zj9jylsevgs9m0zycq7qs53kr86q5gejedlhzqhdjuvun420z5pmqhvytqv"
TX2_TXID = "00fa0a1691174b7dbb15e40042c8bc12270534eb7ed71e2dce74a3036a5fae0b"
IN_VOUT, IN_VALUE = 0, 5_000_000
FEERATE = 3  # sat/vB
STATELESS_SIG = 5777  # bytes: SHRINCS stateless signature (fixed size)
WORKER_ADDR = ADDR2   # funded-key opt-in for the workers


def main():
    global BASE, KEY2, ADDR2, ADDR1, TX2_TXID, WORKER_ADDR
    rehearse = len(sys.argv) == 3 and sys.argv[1] == "--rehearse"
    if rehearse:
        BASE = sys.argv[2]
        KEY2 = os.path.join(BASE, "k2.json")
        ADDR2 = R.address(R.p2mr_output(R.Key(KEY2)))
        ADDR1 = R.address(R.p2mr_output(R.Key(os.path.join(BASE, "k1.json"))))
        TX2_TXID = json.load(open(os.path.join(BASE, "tx2_guard_state.json")))["txid"]
        WORKER_ADDR = None
    elif len(sys.argv) != 1:
        sys.exit(__doc__)
    live = os.path.join(BASE, "guard-live")
    out, out_clean = os.path.join(BASE, "tx3.hex"), os.path.join(BASE, "tx3.clean.hex")
    if os.path.exists(out):
        sys.exit("tx3.hex exists: refusing to sign again")
    key2 = R.Key(KEY2)
    info2 = R.p2mr_output(key2)
    assert R.address(info2) == ADDR2
    kid = key2.pubkey.hex()[:16]
    coord_path = os.path.join(live, "coordinator.sqlite")
    c = G.Coordinator(coord_path)
    before = c.state(kid)
    assert before["epoch"] == 1 and before["active"] == "primary" and before["next"] == 1, before

    # tx3: fee fixed before signing, sized for the stateless witness.
    from test_framework.segwit_addr import decode_segwit_address
    ver, prog = decode_segwit_address("tb", ADDR1)
    assert ver == 2 and prog is not None
    from test_framework.script import CScript
    spk1 = CScript(bytes([0x52, 0x20]) + bytes(prog))  # OP_2 <32-byte merkle root>
    leaf = info2.leaves["pqc"]

    def build(fee, witness_sig):
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin = [CTxIn(COutPoint(int(TX2_TXID, 16), IN_VOUT), nSequence=0xfffffffd)]
        tx.vout = [CTxOut(IN_VALUE - fee, spk1)]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [witness_sig, bytes(leaf.script),
                                                  P.p2mr_control_block(leaf)]
        return tx

    vsize_est = (build(0, bytes(STATELESS_SIG + 1)).get_weight() + 3) // 4
    fee = vsize_est * FEERATE
    tx = build(fee, b"")
    tx.wit.vtxinwit = []
    spent = [CTxOut(IN_VALUE, info2.scriptPubKey)]
    msg = P.p2mr_sighash(tx, spent, R.SIGHASH_ALL, 0, leaf, key_version=P.KEY_TYPE_SHRINCS)

    def start(role):
        a = [sys.executable, "-I", os.path.join(HERE, "guard_real.py"), "worker", role, live, KEY2]
        return subprocess.Popen(a + ([WORKER_ADDR] if WORKER_ADDR else []),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def call(p, op, **kw):
        kw["op"] = op
        p.stdin.write(json.dumps(kw) + "\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())

    log = {"key_id": kid, "coordinator_before": before, "steps": []}

    def step(who, op, r):
        log["steps"].append({"t": time.time(), "who": who, "op": op,
                             "reply": {k: v for k, v in r.items() if k != "sig"},
                             "signature_returned": "sig" in r})
        return r

    prim, stby = start("primary"), start("standby")
    try:
        now = time.time()
        for p in (prim, stby):
            assert call(p, "time", now=now)["ok"]
            assert call(p, "guard", coordinator=coord_path, ttl=3600)["ok"]
        r = step("primary", "resume", call(prim, "resume"))
        assert r["epoch"] == 1
        log["primary_lease_valid_at_takeover"] = now <= before["lease_expires"]
        r = step("standby", "take_over(force=True)", call(stby, "take_over", force=True))
        assert r["ok"] and r["epoch"] == 2, r
        # Old primary, still believing epoch 1, tries to sign tx3's message.
        local_before = G.LocalState(os.path.join(live, "primary.local")).read()
        refusal = step("primary", "sign tx3 (old primary, epoch 1)",
                       call(prim, "sign", msg=msg.hex(), purpose="payment"))
        renew = step("primary", "renew (old primary)", call(prim, "renew"))
        local_after = G.LocalState(os.path.join(live, "primary.local")).read()
        assert not refusal["ok"] and refusal.get("refused") == "Fenced" and "sig" not in refusal, refusal
        log["old_primary_refusal"] = {"refused": refusal["refused"], "message": refusal["error"],
                                      "signature_produced": "sig" in refusal,
                                      "renew_refusal": renew.get("error"),
                                      "primary_local_unchanged": local_before == local_after}
        # Standby signs tx3: must be stateless.
        r = step("standby", "sign tx3", call(stby, "sign", msg=msg.hex(), purpose="payment"))
        with open(os.path.join(live, "tx3.sig.json"), "w") as f:
            json.dump({"msg": msg.hex(), "reply": r}, f)
        pids = {"primary": prim.pid, "standby": stby.pid}
    finally:
        for p in (prim, stby):
            try:
                call(p, "quit")
            except Exception:
                p.kill()
            p.wait(30)

    assert r["ok"] and r["kind"] == "stateless" and r["counter"] is None, r
    sig = bytes.fromhex(r["sig"])
    assert len(sig) == STATELESS_SIG, len(sig)
    ok = S.shrincs_verify(msg, sig, b"", key2.pubkey)
    assert ok and GR.leaf_of(sig) is None
    tx = build(fee, sig + bytes([R.SIGHASH_ALL]))
    vsize = (tx.get_weight() + 3) // 4
    hexstr = tx.serialize().hex()
    with open(out, "w") as f:
        f.write(hexstr + "\n")
    with open(out_clean, "w") as f:
        f.write(hexstr)

    c2 = G.Coordinator(coord_path)
    log.update({
        "processes": pids,
        "tx3": {"txid": tx.txid_hex, "input": "%s:%d" % (TX2_TXID, IN_VOUT), "in_sats": IN_VALUE,
                "out_sats": IN_VALUE - fee, "to": ADDR1, "fee": fee, "vsize": vsize,
                "feerate_sat_vb": round(fee / vsize, 2)},
        "tx3_signature": {"type": "stateless", "bytes": len(sig), "verified_reference": bool(ok),
                          "signer": "standby"},
        "coordinator_after": c2.state(kid), "coordinator_log": c2.chain_since(kid, 1),
        "alerts": c2.alerts(kid), "budget": c2.budget(kid, time.time()),
        "primary": {"local": G.LocalState(os.path.join(live, "primary.local")).read(),
                    "watermark": G.Watermark(os.path.join(live, "primary.local.watermark")).get(kid)},
        "standby": {"local": G.LocalState(os.path.join(live, "standby.local")).read(),
                    "watermark": G.Watermark(os.path.join(live, "standby.local.watermark")).get(kid)},
        "legacy_state_file": key2.read_next(), "vendored_commit": R.VENDOR_COMMIT})
    c2.close()
    c.close()
    with open(os.path.join(BASE, "a4_failover_log.json"), "w") as f:
        json.dump(log, f, indent=1)
    print(json.dumps({k: log[k] for k in ("old_primary_refusal", "tx3", "tx3_signature")}, indent=1))
    print("epoch", log["coordinator_after"]["epoch"], "active", log["coordinator_after"]["active"],
          "stateless_only", log["coordinator_after"]["stateless_only"], "next", log["coordinator_after"]["next"])


if __name__ == "__main__":
    main()
