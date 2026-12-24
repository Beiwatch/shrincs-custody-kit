"""2-of-3 drill, round M2: build restore-AB/, restore-AC/, restore-BC/ (each holding copies of
ITS two signers' backup folders, restore_pair.py and restore_config.json only), then run the
deliberate bad-setup isolation tests in each. Every test must be refused before any backup is
read. The "third backup present" test uses a DUMMY seed.secret, never the real third seed.
Usage: python3 -I prepare_pairs.py          (prepare + isolation tests)"""

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PAIRS = {"AB": 0, "AC": 1, "BC": 2}  # funding output index per pair (fund.py)
FUNDING_TXID = "9846585f85ebee22c9aeaf3c4827613953975fe8790c82ccad8b6c233876dfd1"


def config(pair, **over):
    c = {"vendor_dir": "../vendor/bitcoin-dev/test/functional", "dest_key_dir": "keys",
         "backup_dirs": ["backups/%s" % pair[0], "backups/%s" % pair[1]],
         "explorer": "https://mempool.shrincsnet.com/api",
         "funding_txid": FUNDING_TXID, "funding_vout": PAIRS[pair], "fee_rate_sat_vb": 3}
    c.update(over)
    return json.dumps(c, indent=1) + "\n"


def prepare(pair):
    d = os.path.join(HERE, "restore-" + pair)
    if os.path.exists(d):
        sys.exit("%s exists; refusing to overwrite" % d)
    os.makedirs(os.path.join(d, "backups"), mode=0o700)
    for s in pair:
        shutil.copytree(os.path.join(HERE, "backups", s), os.path.join(d, "backups", s))
        os.chmod(os.path.join(d, "backups", s, "seed.secret"), 0o600)
    shutil.copy2(os.path.join(HERE, "restore_pair.py"), d)
    with open(os.path.join(d, "restore_config.json"), "w") as f:
        f.write(config(pair))
    return d


def run(d):
    r = subprocess.run(["/usr/bin/python3", "-I", "-B", "restore_pair.py"], cwd=d,
                       capture_output=True, text=True, timeout=300)
    out = (r.stderr or r.stdout).strip().splitlines()
    return r.returncode, out[-1] if out else ""


def isolation_tests(pair, d):
    third = [s for s in "ABC" if s not in pair][0]
    good = config(pair)
    cfg = os.path.join(d, "restore_config.json")
    tests = [
        ("config names the third signer's backup (outside the folder)",
         config(pair, backup_dirs=["backups/%s" % pair[0], "../backups/%s" % third]), None),
        ("config names three backups (adds the third signer's)",
         config(pair, backup_dirs=["backups/%s" % pair[0], "backups/%s" % pair[1], "../backups/%s" % third]), None),
        ("a third backup folder is present inside (dummy seed.secret)", good, "third_inside"),
        ("a symlink inside points at the third signer's backup", good, "link_third"),
        ("a symlink inside points at the original signer keys", good, "link_signers"),
        ("vendor_dir points at the drill folder (all backups)", config(pair, vendor_dir=".."), None),
        ("dest_key_dir points at the drill's keys folder", config(pair, dest_key_dir="../keys"), None),
        ("a stray state file is present", good, "state_file"),
    ]
    out = []
    for name, c, extra in tests:
        with open(cfg, "w") as f:
            f.write(c)
        made = None
        if extra == "third_inside":
            made = os.path.join(d, "backups", third)
            os.makedirs(made)
            with open(os.path.join(made, "seed.secret"), "w") as f:
                f.write("DUMMY, NOT A REAL SEED\n" + "00" * 48 + "\n")
        elif extra == "link_third":
            made = os.path.join(d, "third-link")
            os.symlink(os.path.join("..", "backups", third), made)
        elif extra == "link_signers":
            made = os.path.join(d, "signers-link")
            os.symlink(os.path.join("..", "signers"), made)
        elif extra == "state_file":
            made = os.path.join(d, "signer.state")
            with open(made, "w") as f:
                f.write('{"next": 0}\n')
        try:
            code, last = run(d)
        finally:
            if made:
                if os.path.islink(made) or os.path.isfile(made):
                    os.remove(made)
                else:
                    shutil.rmtree(made)
        out.append({"test": name, "exit_code": code, "output": last,
                    "refused_before_any_backup_read": last.startswith("REFUSED")})
        print("  %-4s %s | %s" % ("ok" if last.startswith("REFUSED") else "FAIL", name, last))
    with open(cfg, "w") as f:
        f.write(good)
    for x in ("access_log.json", "restore_result.json"):
        p = os.path.join(d, x)
        if os.path.exists(p):
            os.remove(p)
    assert not os.path.exists(os.path.join(d, "keys")), "a refused run created a key"
    res = {"pair": pair, "third_signer": third, "results": out,
           "all_refused": all(o["refused_before_any_backup_read"] for o in out)}
    with open(os.path.join(HERE, "isolation_tests_%s.json" % pair), "w") as f:
        json.dump(res, f, indent=1)
    return res


if __name__ == "__main__":
    ok = True
    for pair in PAIRS:
        d = prepare(pair)
        print("restore-%s:" % pair, sorted(os.listdir(d)), sorted(os.listdir(os.path.join(d, "backups"))))
        ok &= isolation_tests(pair, d)["all_refused"]
    print("ALL REFUSED" if ok else "SOME TEST WAS NOT REFUSED")
