"""Generate ONE SHRINCS test key for SHRINCSnet and print its P2MR address.
Usage: python3 -I make_key.py [name]   (default name: shrincsnet-test-key; never overwrites)
TEST KEY, SIGNET ONLY. Nothing is broadcast and no faucet is contacted."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import real_signer as R  # noqa: E402

KEYS = os.path.join(R.HERE, "keys")
os.makedirs(KEYS, mode=0o700, exist_ok=True)
name = sys.argv[1] if len(sys.argv) > 1 else "shrincsnet-test-key"
path = os.path.join(KEYS, name + ".json")
key = R.Key(path) if os.path.exists(path) else R.Key.generate(path)
info = R.p2mr_output(key)
print("SHRINCS public key :", key.pubkey.hex())
print("structure          : UXMSS depth %d (%d stateful signatures)" % (key.structure[1], key.structure[1] + 1))
print("next counter       :", key.read_next())
print("scriptPubKey       :", bytes(info.scriptPubKey).hex())
print("SHRINCSnet address :", R.address(info))
