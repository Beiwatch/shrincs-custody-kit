"""Lost-device restore: rebuild the wallet from the backup in this folder ONLY, and sign one
STATELESS spend of every confirmed output to a fresh throwaway address. Nothing is
broadcast.

Isolation, enforced:
  - every file open and directory listing is logged through a Python audit hook, and any
    open outside this folder, the configured vendor folder, the Python standard library
    the system CA bundle (for HTTPS to the explorer) or the system random device is BLOCKED;
  - restore_config.json may only point inside this folder or at the vendor folder, and the
    script refuses to run if any configured path reaches a keys/ folder outside this one,
    guard-live/, state-guard*, or any *.state file;
  - the old counter is never read, and every signature is made with state_ctr = None.
Usage: python3 -I restore.py"""

import os
import sys

CLEAN = os.path.dirname(os.path.realpath(__file__))
ACCESS = []          # (event, path as seen by the drill, mode, verdict)
ALLOWED = [CLEAN]    # extended below, before anything else is imported
_PY = os.path.realpath(os.path.dirname(os.__file__))
ALLOWED_PY = [_PY, os.path.realpath(sys.base_prefix), os.path.realpath(sys.prefix)]
ALLOWED_CA = []
ALLOWED_DEV = ["/dev/urandom", "/dev/random"]  # os.urandom on this Python opens the device


def _show(p):
    for root, tag in ((CLEAN, "clean"), *((v, "vendor") for v in ALLOWED[1:])):
        if p == root or p.startswith(root + os.sep):
            return tag + p[len(root):]
    for root in ALLOWED_PY:
        if p == root or p.startswith(root + os.sep):
            return "<python stdlib>" + p[len(root):]
    if p in ALLOWED_CA:
        return "<system CA bundle>"
    if p in ALLOWED_DEV:
        return "<system random device>" + p[4:]
    return "<OUTSIDE>"


def _inside(p):
    return any(p == r or p.startswith(r + os.sep) for r in ALLOWED + ALLOWED_PY) or p in ALLOWED_CA or p in ALLOWED_DEV


def _hook(event, args):
    if event in ("open", "os.listdir", "os.scandir"):
        p = args[0] if args else None
        if isinstance(p, bytes):
            p = p.decode(errors="replace")
        if not isinstance(p, str):
            return  # an already-open file descriptor
        rp = os.path.realpath(p) if p else os.path.realpath(".")
        mode = args[1] if event == "open" and len(args) > 1 else ("list" if event != "open" else "")
        ok = _inside(rp)
        ACCESS.append((event, _show(rp), str(mode), "ok" if ok else "BLOCKED"))
        if not ok:
            raise PermissionError("restore.py may not access a path outside clean/ and vendor/")


sys.addaudithook(_hook)

import hashlib  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import ssl  # noqa: E402
import urllib.request  # noqa: E402

for _p in (ssl.get_default_verify_paths().cafile, ssl.get_default_verify_paths().openssl_cafile):
    if _p:
        ALLOWED_CA.append(os.path.realpath(_p))

FORBIDDEN_NAMES = ("guard-live", "state-guard-real", "state-guard")


def die(msg):
    _write_log()
    sys.exit("REFUSED: " + msg)


def _write_log():
    with open(os.path.join(CLEAN, "access_log.json"), "w") as f:
        json.dump([{"event": e, "path": p, "mode": m, "verdict": v} for e, p, m, v in ACCESS],
                  f, indent=1)


# ---------------------------------------------------------------- config checks
with open(os.path.join(CLEAN, "restore_config.json")) as f:
    CFG = json.load(f)
VENDOR = os.path.realpath(os.path.join(CLEAN, CFG["vendor_dir"]))
KEYS_OUT = os.path.realpath(os.path.join(CLEAN, CFG["dest_key_dir"]))
if os.sep + "vendor" + os.sep not in VENDOR + os.sep:
    die("vendor_dir must be the vendored reference code folder")
if not (KEYS_OUT == CLEAN or KEYS_OUT.startswith(CLEAN + os.sep)):
    die("dest_key_dir must be inside clean/")
for name, p in (("vendor_dir", VENDOR), ("dest_key_dir", KEYS_OUT), ("clean", CLEAN)):
    parts = p.split(os.sep)
    if any(n in parts for n in FORBIDDEN_NAMES):
        die("%s reaches a forbidden folder" % name)
ALLOWED.append(VENDOR)
# Nothing reachable from a configured folder may be another key store or signing state.
for root in (CLEAN, VENDOR):
    for d, dirs, files in os.walk(root, followlinks=False):
        for x in dirs + files:
            full = os.path.join(d, x)
            if os.path.islink(full) and not _inside(os.path.realpath(full)):
                die("symlink leading outside: %s" % _show(full))
            if x in FORBIDDEN_NAMES or x.endswith(".state") or \
                    (x == "keys" and os.path.realpath(full) != KEYS_OUT):
                die("forbidden path reachable from config: %s" % _show(os.path.realpath(full)))

sys.dont_write_bytecode = True
sys.path.insert(0, VENDOR)
from test_framework.crypto import shrincs as S  # noqa: E402
from test_framework import p2mr as P  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.script import CScript, OP_CHECKSIG, OP_RETURN  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

result = {"checks": {}}


def check(name, ok, detail=None):
    result["checks"][name] = {"ok": bool(ok), **({"detail": detail} if detail is not None else {})}
    print("PASS" if ok else "FAIL", name, "" if detail is None else detail)
    if not ok:
        result["stopped_at"] = name
        _finish()
        sys.exit(1)


def _finish():
    with open(os.path.join(CLEAN, "restore_result.json"), "w") as f:
        json.dump(result, f, indent=1)
    _write_log()


# ---------------------------------------------------------------- 1. read the backup
with open(os.path.join(CLEAN, "policy.json")) as f:
    POL = json.load(f)
with open(os.path.join(CLEAN, "secret.backup")) as f:
    seed = bytes.fromhex(f.read().splitlines()[1].strip())
check("seed is 48 bytes", len(seed) == 48)

for rel, want in POL["reference_code"]["files_sha256"].items():
    with open(os.path.join(VENDOR, rel), "rb") as f:
        check("reference code %s matches the backup's hash" % rel, hashlib.sha256(f.read()).hexdigest() == want)

# ---------------------------------------------------------------- 2. rebuild
structure = bytes(POL["shrincs"]["sf_structure"]["bytes"])
sk, pk = S.shrincs_keygen(seed, structure)
check("re-derived public key equals the backup's", pk.hex() == POL["shrincs"]["expected_pubkey"])
leaves = {l["name"]: l for l in POL["p2mr_tree"]["leaves"]}
pqc = CScript([bytes([P.KEY_TYPE_SHRINCS]) + pk, OP_CHECKSIG])
burn = CScript([OP_RETURN, b"unspendable"])
check("pqc leaf script rebuilt", bytes(pqc).hex() == leaves["pqc"]["script_hex"])
check("burn leaf script rebuilt", bytes(burn).hex() == leaves["burn"]["script_hex"])
info = P.p2mr_construct([("pqc", pqc, P.LEAF_VERSION_PQC), ("burn", burn, P.LEAF_VERSION_PQC)])
addr = encode_segwit_address(POL["network"]["bech32_hrp"], 2, info.merkle_root)
spk = bytes(info.scriptPubKey).hex()
check("address matches exactly", addr == POL["expected"]["address"], addr)
check("scriptPubKey matches the backup", spk == POL["expected"]["scriptPubKey"], spk)
result["address"], result["scriptPubKey"] = addr, spk


# ---------------------------------------------------------------- 3. chain (read-only)
def get(path):
    with urllib.request.urlopen(CFG["explorer"] + path, timeout=30) as r:
        return json.loads(r.read())


utxos = [u for u in get("/address/%s/utxo" % addr) if u["status"]["confirmed"]]
check("confirmed outputs found at the address", len(utxos) >= 1, len(utxos))
spent = []
for u in utxos:
    tx = get("/tx/%s" % u["txid"])
    out = tx["vout"][u["vout"]]
    check("explorer scriptPubKey of %s:%d matches" % (u["txid"][:8], u["vout"]),
          out["scriptpubkey"] == spk and out["value"] == u["value"])
    spent.append((u["txid"], u["vout"], u["value"], u["status"]["block_height"]))
result["inputs"] = [{"txid": t, "vout": v, "value": a, "height": h} for t, v, a, h in spent]

# ---------------------------------------------------------------- 4. fresh destination
os.makedirs(KEYS_OUT, mode=0o700, exist_ok=True)
dest_path = os.path.join(KEYS_OUT, "dest-throwaway.json")
if os.path.exists(dest_path):
    die("dest key exists; this drill signs once")
dseed = os.urandom(48)
dsk, dpk = S.shrincs_keygen(dseed, structure)
fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump({"WARNING": "THROWAWAY TEST KEY, SHRINCSNET ONLY", "seed": dseed.hex(),
               "structure": list(structure), "pubkey": dpk.hex()}, f)
dpqc = CScript([bytes([P.KEY_TYPE_SHRINCS]) + dpk, OP_CHECKSIG])
dinfo = P.p2mr_construct([("pqc", dpqc, P.LEAF_VERSION_PQC), ("burn", burn, P.LEAF_VERSION_PQC)])
result["dest_address"] = encode_segwit_address("tb", 2, dinfo.merkle_root)

# ---------------------------------------------------------------- 5. stateless spend
HASH_TYPE = 0x01
leaf = info.leaves["pqc"]
tx = CTransaction()
tx.version, tx.nLockTime = 2, 0
tx.vin = [CTxIn(COutPoint(int(t, 16), v), nSequence=0xfffffffd) for t, v, _, _ in spent]
total = sum(a for _, _, a, _ in spent)
tx.vout = [CTxOut(total, dinfo.scriptPubKey)]
spent_outs = [CTxOut(a, info.scriptPubKey) for _, _, a, _ in spent]
# Size with placeholder witnesses of the exact stateless sizes, to fix the fee first.
tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
for w in tx.wit.vtxinwit:
    w.scriptWitness.stack = [bytes(S.SHRINCS_SL_SIGNATURE_SIZE + 1), bytes(leaf.script),
                             P.p2mr_control_block(leaf)]
vsize = (tx.get_weight() + 3) // 4
fee = math.ceil(CFG["fee_rate_sat_vb"] * vsize)
tx.vout[0].nValue = total - fee
sigs = []
for i in range(len(tx.vin)):
    msg = P.p2mr_sighash(tx, spent_outs, HASH_TYPE, i, leaf, key_version=P.KEY_TYPE_SHRINCS)
    sig = S.shrincs_sign(msg, b"", sk, None, os.urandom(16))  # state_ctr = None: stateless
    check("input %d signature is stateless (%d bytes, indicator byte 0x%02x)" % (i, len(sig), sig[0]),
          isinstance(sig, bytes) and len(sig) == S.SHRINCS_SL_SIGNATURE_SIZE and sig[0] == S.FXMSS_HEIGHT)
    check("input %d verifies with the reference verifier" % i, S.shrincs_verify(msg, sig, b"", pk))
    check("input %d does not verify for another message" % i, not S.shrincs_verify(bytes(32), sig, b"", pk))
    tx.wit.vtxinwit[i].scriptWitness.stack = [sig + bytes([HASH_TYPE]), bytes(leaf.script),
                                              P.p2mr_control_block(leaf)]
    sigs.append(len(sig))
weight = tx.get_weight()
check("final vsize equals the size the fee was computed for", (weight + 3) // 4 == vsize)
hexstr = tx.serialize().hex()
with open(os.path.join(CLEAN, "recovery_tx.clean.hex"), "w") as f:
    f.write(hexstr)  # no trailing newline
result.update({"txid": tx.txid_hex, "weight": weight, "vsize": vsize, "fee_sats": fee,
               "fee_rate": round(fee / vsize, 2), "output_sats": total - fee,
               "signature_sizes": sigs, "counter_used": None})
_finish()
print(json.dumps({k: result[k] for k in ("txid", "weight", "vsize", "fee_sats", "fee_rate",
                                         "dest_address")}, indent=1))
