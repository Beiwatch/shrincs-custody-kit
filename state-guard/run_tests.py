"""Run the unit tests and the before/after scenarios; write results.json.
Usage: python3 -I run_tests.py      Standard library only. Exit code 0 if all pass."""

import json
import os
import shutil
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import scenarios as S  # noqa: E402
import test_guard  # noqa: E402


def main():
    t0 = time.time()
    suite = unittest.defaultTestLoader.loadTestsFromModule(test_guard)
    tr = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)
    tests = {"run": tr.testsRun, "failures": len(tr.failures), "errors": len(tr.errors),
             "passed": tr.wasSuccessful()}
    scen, table = {}, []
    for name, fn in S.ALL:
        t = time.time()
        r = fn()
        r["seconds"] = round(time.time() - t, 1)
        scen[name] = r
        print("done", name, r["seconds"], "s", file=sys.stderr)
        sm = r["summary"]
        row = {"scenario": name, "cases": sm["cases"],
               "reused_without_guard": sm["reused_without_guard"],
               "reused_with_guard": sm["reused_with_guard"], "PASS": sm["PASS"]}
        for k in ("totals_include_limit_case", "excluding_limit_case", "limit_case"):
            if k in sm:
                row[k] = sm[k]
        table.append(row)
    shutil.rmtree(S.RUN, ignore_errors=True)
    out = {"note": "Prototype. Simulated signing on the custody kit's SHRINCS model; "
                   "not real SHRINCS, not production, not audited. Each scenario runs one "
                   "identical case list with and without the guard (s9: guard with the "
                   "log-chain check off vs on).",
           "spec_pin": "PIN-R4-bip: SHRINCS/bips 7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de, "
                       "bip-XXXX.md and bip-XXXX/docs/state.md",
           "summary_table": table, "unit_tests": tests,
           "all_pass": tests["passed"] and all(x["PASS"] for x in table),
           "seconds": round(time.time() - t0, 1), "scenarios": scen}
    with open(os.path.join(HERE, "results.json"), "w") as f:
        json.dump(out, f, indent=1, default=str)
    print(json.dumps({k: out[k] for k in ("summary_table", "unit_tests", "all_pass")}, indent=1))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
