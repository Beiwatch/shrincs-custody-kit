"""Run all eight custody scenarios against the spec model. Standard library only.
Usage: python3 -I run_all.py [--quick]   (--quick skips the real forgery search)"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import s1_backup_restore, s2_failover, s3_two_signers, s4_shared_tree, s5_exhaustion  # noqa: E402
import s6_bdk_mark_exhausted_race, s7_failover_exhaustion, s8_cross_key_state_overwrite  # noqa: E402

demo = "--quick" not in sys.argv
out = {}
for mod in (s1_backup_restore, s2_failover, s3_two_signers, s4_shared_tree, s5_exhaustion,
            s6_bdk_mark_exhausted_race, s7_failover_exhaustion, s8_cross_key_state_overwrite):
    t = time.time()
    out[mod.__name__] = mod.run(demo=demo)
    out[mod.__name__]["seconds"] = round(time.time() - t, 1)
    print("done", mod.__name__, out[mod.__name__]["seconds"], "s", file=sys.stderr)
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.json")
with open(path, "w") as f:
    json.dump(out, f, indent=1, default=str)
print(json.dumps(out, indent=1, default=str))
