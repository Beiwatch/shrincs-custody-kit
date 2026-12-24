"""2-of-3 drill, round M2: restore ONE signer pair from its two backups in this folder ONLY,
rebuild and check the complete 2-of-3 policy, and sign one STATELESS spend of the pair's
own funding output through the pair's own leaf, to a fresh throwaway address. Nothing is
broadcast. Copied unchanged into each restore-XY/ folder.

Isolation, enforced:
  - a Python audit hook logs every file open and directory listing, and BLOCKS any open
    outside this folder, the configured vendor folder, the Python standard library, the
    system CA bundle (HTTPS to the explorer) or the system random device;
  - restore_config.json must name exactly two backup folders, both inside this folder;
  - it refuses to run if anything else is reachable from this folder or the vendor
    folder: any other backup (a seed.secret file outside the two named folders), a keys/
    folder other than the destination, signers/, guard-live/, state-guard*, any *.state
    file, or a symlink leading outside;
  - no state counter exists in the backups, and every signature uses state_ctr = None.
Usage: python3 -I restore_pair.py"""

import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
ACCESS = []
ALLOWED = [HERE]
ALLOWED_PY = [os.path.realpath(os.path.dirname(os.__file__)), os.path.realpath(sys.base_prefix),
              os.path.realpath(sys.prefix)]
ALLOWED_FILES = {"/dev/urandom": "<system random device>/urandom",
                 "/dev/random": "<system random device>/random"}


def _show(p):
    if p == HERE or p.startswith(HERE + os.sep):
        return "restore" + p[len(HERE):]
    for v in ALLOWED[1:]:
        if p == v or p.startswith(v + os.sep):
            return "vendor" + p[len(v):]
    for r in ALLOWED_PY:
        if p == r or p.startswith(r + os.sep):
            return "<python stdlib>" + p[len(r):]
    return ALLOWED_FILES.get(p, "<OUTSIDE>")


def _inside(p):
    return any(p == r or p.startswith(r + os.sep) for r in ALLOWED + ALLOWED_PY) or p in ALLOWED_FILES


def _hook(event, args):
    if event in ("open", "os.listdir", "os.scandir"):
        p = args[0] if args else None
        if isinstance(p, bytes):
            p = p.decode(errors="replace")
        if not isinstance(p, str):
            return  # an already-open file descriptor
        rp = os.path.realpath(p) if p else os.path.realpath(".")
        ok = _inside(rp)
        mode = (args[1] if len(args) > 1 else "") if event == "open" else "list"
        ACCESS.append((event, _show(rp), str(mode), "ok" if ok else "BLOCKED"))
        if not ok:
            raise PermissionError("restore_pair.py may not access a path outside its folder and vendor/")


sys.addaudithook(_hook)

import hashlib  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import ssl  # noqa: E402
import urllib.request  # noqa: E402

for _p in (ssl.get_default_verify_paths().cafile, ssl.get_default_verify_paths().openssl_cafile):
    if _p:
        ALLOWED_FILES[os.path.realpath(_p)] = "<system CA bundle>"

FORBIDDEN_NAMES = ("signers", "guard-live", "state-guard-real", "state-guard")
result = {"checks": {}}


def _write_log():
    with open(os.path.join(HERE, "access_log.json"), "w") as f:
        json.dump([{"event": e, "path": p, "mode": m, "verdict": v} for e, p, m, v in ACCESS], f, indent=1)


def die(msg):
    _write_log()
    sys.exit("REFUSED: " + msg)


def _finish():
    with open(os.path.join(HERE, "restore_result.json"), "w") as f:
        json.dump(result, f, indent=1)
    _write_log()


def check(name, ok, detail=None):
    result["checks"][name] = {"ok": bool(ok), **({"detail": detail} if detail is not None else {})}
    print("PASS" if ok else "FAIL", name, "" if detail is None else detail)
    if not ok:
        result["stopped_at"] = name
        _finish()
        sys.exit(1)


def under(root, p):
    return p == root or p.startswith(root + os.sep)


# ------------------------------------------------------------------ config and isolation
with open(os.path.join(HERE, "restore_config.json")) as f:
    CFG = json.load(f)
VENDOR = os.path.realpath(os.path.join(HERE, CFG["vendor_dir"]))
KEYS_OUT = os.path.realpath(os.path.join(HERE, CFG["dest_key_dir"]))
BACKUPS = [os.path.realpath(os.path.join(HERE, b)) for b in CFG["backup_dirs"]]
if not (VENDOR.endswith(os.sep.join(("vendor", "bitcoin-dev", "test", "functional")))
        and os.path.isdir(os.path.join(VENDOR, "test_framework"))):
    die("vendor_dir must be the vendored reference code folder")
if not under(HERE, KEYS_OUT) or KEYS_OUT == HERE:
    die("dest_key_dir must be a folder inside this restore folder")
if len(BACKUPS) != 2 or len(set(BACKUPS)) != 2:
    die("exactly two distinct backup folders must be named")
for b in BACKUPS:
    if not under(HERE, b) or b == HERE:
        die("backup folder %s is not inside this restore folder" % _show(b))
for name, p in [("vendor_dir", VENDOR), ("dest_key_dir", KEYS_OUT)] + [("backup", b) for b in BACKUPS]:
    if any(n in FORBIDDEN_NAMES for n in p.split(os.sep)):
        die("%s reaches a forbidden folder" % name)
ALLOWED.append(VENDOR)
for root in (HERE, VENDOR):
    for d, dirs, files in os.walk(root, followlinks=False):
        for x in dirs + files:
            full = os.path.join(d, x)
            if os.path.islink(full):
                die("symlink found: %s" % _show(full))
            if x in FORBIDDEN_NAMES or x.endswith(".state") or \
                    (x == "keys" and os.path.realpath(full) != KEYS_OUT):
                die("forbidden path reachable: %s" % _show(full))
            if x == "seed.secret" and os.path.realpath(d) not in BACKUPS:
                die("another signer's backup is reachable: %s" % _show(full))
for b in BACKUPS:
    if sorted(os.listdir(b)) != ["policy.json", "seed.secret"]:
        die("backup folder %s must hold exactly policy.json and seed.secret" % _show(b))

sys.dont_write_bytecode = True
sys.path.insert(0, VENDOR)
from test_framework.crypto import shrincs as S  # noqa: E402
from test_framework import p2mr as P  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.script import CScript, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_RETURN  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

# ------------------------------------------------------------------ 1. read both backups
raw = []
seeds = []
for b in BACKUPS:
    with open(os.path.join(b, "policy.json"), "rb") as f:
        raw.append(f.read())
    with open(os.path.join(b, "seed.secret")) as f:
        seeds.append(bytes.fromhex(f.read().splitlines()[1].strip()))
check("the two policy.json copies are byte-identical", raw[0] == raw[1],
      hashlib.sha256(raw[0]).hexdigest())
POL = json.loads(raw[0])
for s in seeds:
    check("seed is 48 bytes", len(s) == 48)
for rel, want in POL["reference_code"]["files_sha256"].items():
    with open(os.path.join(VENDOR, rel), "rb") as f:
        check("reference code %s matches the policy's hash" % rel, hashlib.sha256(f.read()).hexdigest() == want)

# ------------------------------------------------------------------ 2. re-derive both keys
structure = bytes(POL["shrincs"]["sf_structure"]["bytes"])
pub = {n: bytes.fromhex(v["pubkey"]) for n, v in POL["signers"].items()}
mine = {}
for s in seeds:
    sk, pk = S.shrincs_keygen(s, structure)
    who = [n for n, p in pub.items() if p == pk]
    check("re-derived key matches exactly one signer in the policy", len(who) == 1, who)
    mine[who[0]] = (sk, pk)
check("the two backups are two different signers", len(mine) == 2, sorted(mine))
X, Y = sorted(mine)
THIRD = [n for n in pub if n not in mine][0]
result["pair"], result["third_signer_absent"] = X + Y, THIRD

# ------------------------------------------------------------------ 3. rebuild the full policy
def pair_script(a, b):
    return CScript([bytes([P.KEY_TYPE_SHRINCS]) + pub[a], OP_CHECKSIGVERIFY,
                    bytes([P.KEY_TYPE_SHRINCS]) + pub[b], OP_CHECKSIG])


tree = POL["p2mr_tree"]
check("policy leaf order is AB, AC, BC", tree["leaf_order"] == ["AB", "AC", "BC"])
leaf_def = {l["name"]: l for l in tree["leaves"]}
built = {}
for name in tree["leaf_order"]:
    a, b = leaf_def[name]["signers"]
    built[name] = (name, pair_script(a, b), P.LEAF_VERSION_PQC)
    check("leaf %s script rebuilt byte for byte" % name, bytes(built[name][1]).hex() == leaf_def[name]["script_hex"])
check("all three leaves are version 0xc2", all(l["leaf_version"] == "0xc2" for l in tree["leaves"]))
info = P.p2mr_construct([built["AB"], [built["AC"], built["BC"]]])
check("Merkle root matches", info.merkle_root.hex() == tree["merkle_root"])
for name in tree["leaf_order"]:
    check("leaf %s depth matches" % name, len(info.leaves[name].merklebranch) // 32 == leaf_def[name]["depth"])
addr = encode_segwit_address(POL["network"]["bech32_hrp"], 2, info.merkle_root)
spk = bytes(info.scriptPubKey).hex()
check("address matches exactly", addr == POL["expected"]["address"], addr)
check("scriptPubKey matches", spk == POL["expected"]["scriptPubKey"], spk)
result["address"], result["scriptPubKey"] = addr, spk


# ------------------------------------------------------------------ 4. chain (read-only)
def get(path):
    with urllib.request.urlopen(CFG["explorer"] + path, timeout=30) as r:
        return json.loads(r.read())


FTX, FVOUT = CFG["funding_txid"], CFG["funding_vout"]
ftx = get("/tx/%s" % FTX)
check("funding transaction is confirmed", ftx["status"]["confirmed"], ftx["status"].get("block_height"))
for i in range(3):
    check("explorer: funding output %d scriptPubKey matches the rebuilt policy" % i,
          ftx["vout"][i]["scriptpubkey"] == spk)
value = ftx["vout"][FVOUT]["value"]
check("this pair's output %d is unspent" % FVOUT, get("/tx/%s/outspends" % FTX)[FVOUT]["spent"] is False, value)
result["input"] = {"txid": FTX, "vout": FVOUT, "value": value, "block": ftx["status"]["block_height"]}

# ------------------------------------------------------------------ 5. fresh destination
os.makedirs(KEYS_OUT, mode=0o700, exist_ok=True)
dest_path = os.path.join(KEYS_OUT, "dest-throwaway.json")
if os.path.exists(dest_path):
    die("dest key exists; this restore signs once")
dseed = os.urandom(48)
_, dpk = S.shrincs_keygen(dseed, structure)
fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump({"WARNING": "THROWAWAY TEST KEY, SHRINCSNET ONLY", "seed": dseed.hex(),
               "structure": list(structure), "pubkey": dpk.hex()}, f)
dleaf = CScript([bytes([P.KEY_TYPE_SHRINCS]) + dpk, OP_CHECKSIG])
dinfo = P.p2mr_construct([("pqc", dleaf, P.LEAF_VERSION_PQC),
                          ("burn", CScript([OP_RETURN, b"unspendable"]), P.LEAF_VERSION_PQC)])
result["dest_address"] = encode_segwit_address("tb", 2, dinfo.merkle_root)

# ------------------------------------------------------------------ 6. stateless 2-of-3 spend
HT = 0x01
leaf = info.leaves[X + Y]
tx = CTransaction()
tx.version, tx.nLockTime = 2, 0
tx.vin = [CTxIn(COutPoint(int(FTX, 16), FVOUT), nSequence=0xfffffffd)]
tx.vout = [CTxOut(0, dinfo.scriptPubKey)]
tx.wit.vtxinwit = [CTxInWitness()]
blank = bytes(S.SHRINCS_SL_SIGNATURE_SIZE + 1)
tx.wit.vtxinwit[0].scriptWitness.stack = [blank, blank, bytes(leaf.script), P.p2mr_control_block(leaf)]
vsize = (tx.get_weight() + 3) // 4
fee = math.ceil(CFG["fee_rate_sat_vb"] * vsize)
tx.vout[0].nValue = value - fee
msg = P.p2mr_sighash(tx, [CTxOut(value, info.scriptPubKey)], HT, 0, leaf, key_version=P.KEY_TYPE_SHRINCS)
sigs = {}
for n in (X, Y):
    sk, pk = mine[n]
    sig = S.shrincs_sign(msg, b"", sk, None, os.urandom(16))  # state_ctr = None: stateless
    check("signer %s signature is stateless (%d bytes, indicator 0x%02x)" % (n, len(sig), sig[0]),
          len(sig) == S.SHRINCS_SL_SIGNATURE_SIZE and sig[0] == S.FXMSS_HEIGHT)
    check("signer %s signature verifies with the reference verifier" % n, S.shrincs_verify(msg, sig, b"", pk))
    check("signer %s signature does not verify for another message" % n,
          not S.shrincs_verify(bytes(32), sig, b"", pk))
    check("signer %s signature does not verify under the third signer's key" % n,
          not S.shrincs_verify(msg, sig, b"", pub[THIRD]))
    sigs[n] = sig
# kX OP_CHECKSIGVERIFY consumes the top element: X's signature goes last (on top).
tx.wit.vtxinwit[0].scriptWitness.stack = [sigs[Y] + bytes([HT]), sigs[X] + bytes([HT]),
                                          bytes(leaf.script), P.p2mr_control_block(leaf)]
weight = tx.get_weight()
check("final vsize equals the size the fee was computed for", (weight + 3) // 4 == vsize)
name = "pair%s.clean.hex" % (X + Y)
with open(os.path.join(HERE, name), "w") as f:
    f.write(tx.serialize().hex())  # no trailing newline
result.update({"txid": tx.txid_hex, "weight": weight, "vsize": vsize, "fee_sats": fee,
               "fee_rate": round(fee / vsize, 2), "output_sats": value - fee, "hex_file": name,
               "leaf": X + Y, "control_block_bytes": len(P.p2mr_control_block(leaf)),
               "signature_sizes": [len(sigs[X]), len(sigs[Y])], "counters_used": None})
_finish()
print(json.dumps({k: result[k] for k in ("pair", "txid", "weight", "vsize", "fee_sats", "dest_address")}, indent=1))
