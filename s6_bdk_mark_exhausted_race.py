"""Scenario 6: race between FileStateStore::reserve and FileStateStore::mark_exhausted.

Faithful step model of shrincsnet/bdk-dev @ 88a2202a87c4cce92db474c5c0c4997ada2d4cab,
src/shrincs/state.rs (blob f9e0144abb497ceb82b04d9596745247731502e6). bdk-dev is NOT
run. Each step below performs, on the real filesystem, the same system call as the
cited Rust line, so file semantics (O_TRUNC on a shared temp file, per-handle offsets,
atomic rename, ENOENT on a missing rename source) are the operating system's own:

  lock()      L264-273  OpenOptions::new().write(true).create_new(true)  -> O_CREAT|O_EXCL
  read()      L275-291  File::open + read_to_string, parse "exhausted" | "next=<u64>"
  write()     L293-308  File::create(tmp)  (O_WRONLY|O_CREAT|O_TRUNC), write_all,
                        sync_all, drop, fs::rename(tmp, state), sync dir
  reserve()   L326-346  lock, read, compute KeyState::after, write; on write error the
                        lock is leaked (L340-343); Lock::drop removes the lock (L245-249)
  mark_exhausted() L348-351  write(Exhausted) with NO lock

Two processes (or two FileStateStore instances on one directory) are interleaved at
every step boundary; all C(14,5) = 2002 orders are run deterministically.
"""

import itertools
import os

import common as C

TMP, STATE, LOCK = "K.tmp", "K.state", "K.lock"


class Err(Exception):
    pass


def parse(content):
    s = content.rstrip()  # trim_end()  L283
    if s == "exhausted":
        return ("Exhausted",)
    if s.startswith("next="):
        n = s[5:]
        if n.isdigit() and int(n) < 2 ** 64:  # parse::<u64>() accepts only digits here
            return ("Next", int(n))
    raise Err("Corrupt")  # L290


def leaf_ok(c, depth):  # Structure::balanced(depth).leaf_position(c).is_some()
    return c < 2 ** depth


def after(c, depth):  # KeyState::after  L38-43
    n = c + 1
    return ("Next", n) if n <= 2 ** 64 - 1 and leaf_ok(n, depth) else ("Exhausted",)


def content_of(state):  # L296-299
    return "next=%d\n" % state[1] if state[0] == "Next" else "exhausted\n"


def write_steps(d, state, label):
    """FileStateStore::write, L293-308, one yield per system call."""
    tmp, path = os.path.join(d, TMP), os.path.join(d, STATE)
    data = content_of(state).encode()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)  # L300 File::create
    yield label + " L300 File::create(tmp)"
    os.write(fd, data)                                                 # L301 write_all
    yield label + " L301 write_all(%r)" % data.decode()
    os.fsync(fd); os.close(fd)                                         # L302-303
    yield label + " L302 sync_all + drop"
    try:
        os.rename(tmp, path)                                           # L304
    except FileNotFoundError:
        raise Err("Io(rename: tmp missing)")
    yield label + " L304 rename(tmp, state)"
    dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)        # L306
    yield label + " L306 sync dir"


def reserve(d, depth, out):
    """FileStateStore::reserve, L326-346."""
    lock = os.path.join(d, LOCK)
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL)      # L331 -> L266
        os.close(fd)
    except FileExistsError:
        out["reserve"] = "Err(Locked)"
        yield "R L331 lock -> Locked"
        return
    yield "R L331 lock acquired"
    try:
        with open(os.path.join(d, STATE)) as f:                        # L332 -> L278-290
            state = parse(f.read())
    except Err as e:
        out["reserve"] = "Err(%s)" % e
        os.remove(lock)
        yield "R L332 read -> error"
        return
    yield "R L332 read -> %s" % (state,)
    if state[0] == "Next" and leaf_ok(state[1], depth):                # L335-336
        nxt, counter = after(state[1], depth), state[1]
    elif state[0] == "Exhausted":                                      # L337
        out["reserve"] = "Ok(None)"
        os.remove(lock)
        return
    else:
        nxt, counter = ("Exhausted",), None                            # L338
    try:
        yield from write_steps(d, nxt, "R")                            # L340
    except Err as e:
        out["reserve"] = "Err(%s), lock leaked" % e                    # L341-343
        return
    out["reserve"] = "Ok(%s)" % counter                                # L345
    os.remove(lock)                                                    # Lock::drop L247
    yield "R L345 return, L247 lock removed"


def mark_exhausted(d, out):
    """FileStateStore::mark_exhausted, L348-351: write(Exhausted), lock ignored."""
    try:
        yield from write_steps(d, ("Exhausted",), "M")
        out["mark"] = "Ok"
    except Err as e:
        out["mark"] = "Err(%s)" % e


def final_state(d):
    try:
        with open(os.path.join(d, STATE)) as f:
            return parse(f.read())
    except Err as e:
        return ("Err", str(e))


def run_order(order, start_next, depth):
    """order: tuple of 'R'/'M' giving which process takes the next step."""
    d = C.workdir("s6")
    try:
        with open(os.path.join(d, STATE), "w") as f:
            f.write("next=%d\n" % start_next)
        out = {}
        gens = {"R": reserve(d, depth, out), "M": mark_exhausted(d, out)}
        trace = []
        for who in order:
            g = gens.get(who)
            if g is None:
                continue
            try:
                trace.append(next(g))
            except StopIteration:
                gens[who] = None
        for who in ("R", "M"):  # finish whatever is left
            g = gens.get(who)
            while g is not None:
                try:
                    trace.append(next(g))
                except StopIteration:
                    g = None
        out["final"] = final_state(d)
        out["lock_left"] = os.path.exists(os.path.join(d, LOCK))
        return out, trace
    finally:
        C.cleanup(d)


def classify(o):
    if o["mark"] == "Ok" and o["final"][0] == "Next":
        return "LOST: mark_exhausted returned Ok but state is %s" % (o["final"],)
    if o["final"][0] == "Exhausted":
        return "SAFE: exhausted"
    if o["final"][0] == "Err":
        return "FAIL-CLOSED: state file corrupt"
    if o["lock_left"]:
        return "FAIL-CLOSED: lock leaked"
    return "OTHER: mark=%s final=%s" % (o["mark"], o["final"])


def all_orders(n_r=9, n_m=5):
    for pos in itertools.combinations(range(n_r + n_m), n_m):
        yield tuple("M" if i in pos else "R" for i in range(n_r + n_m))


def sweep(start_next, depth=20):
    counts, example = {}, {}
    for order in all_orders():
        o, trace = run_order(order, start_next, depth)
        k = classify(o)
        counts[k] = counts.get(k, 0) + 1
        example.setdefault(k, {"outcome": o, "trace": trace})
    return counts, example


# ------------------------------------------------------------------ chain with rollback
def chain(depth=20, consumed_before_restore=10, stale=3, later_signatures=5):
    """Counters 0..9 were used and released. The state directory is then rolled back to
    next=3 (forbidden, state.rs L230-237). The operator notices and runs mark_exhausted
    while one reserve is in flight; afterwards the service keeps calling reserve.
    Counts counters handed out again (one-time key reuse)."""
    used = set(range(consumed_before_restore))

    def go(order):
        d = C.workdir("s6c")
        try:
            with open(os.path.join(d, STATE), "w") as f:
                f.write("next=%d\n" % stale)
            out = {}
            gens = {"R": reserve(d, depth, out), "M": mark_exhausted(d, out)}
            for who in order:
                g = gens.get(who)
                if g is None:
                    continue
                try:
                    next(g)
                except StopIteration:
                    gens[who] = None
            for who in ("R", "M"):
                g = gens.get(who)
                while g is not None:
                    try:
                        next(g)
                    except StopIteration:
                        g = None
            handed = []
            r = out["reserve"]
            if r.startswith("Ok(") and r != "Ok(None)":
                handed.append(int(r[3:-1]))
            for _ in range(later_signatures):
                o2 = {}
                for _s in reserve(d, depth, o2):
                    pass
                r2 = o2["reserve"]
                if r2.startswith("Ok(") and r2 != "Ok(None)":
                    handed.append(int(r2[3:-1]))
            return {"mark": out["mark"], "handed_out": handed,
                    "reused": [c for c in handed if c in used]}
        finally:
            C.cleanup(d)

    seq_mark_after = go(tuple("R" * 9 + "M" * 5))
    seq_mark_before = go(tuple("M" * 5 + "R" * 9))
    lost = go(("R", "R", "M", "M", "M", "M", "M", "R", "R", "R", "R", "R", "R", "R"))
    runs = [go(o) for o in all_orders()]
    worst = max(runs, key=lambda x: len(x["reused"]))
    dist = {}
    for r in runs:
        k = "%d reused, mark=%s" % (len(r["reused"]), "Ok" if r["mark"] == "Ok" else "Err")
        dist[k] = dist.get(k, 0) + 1
    return {"distribution over 2002 orders": dist,"mark_after_reserve (no race)": seq_mark_after,
            "mark_before_reserve (no race)": seq_mark_before,
            "race: mark lands between read (L332) and write (L340)": lost,
            "worst over all 2002 orders": worst}


def run(demo=True):
    res = {}
    for n in (7, 12345):  # "next=7\n" is 7 bytes, "next=12345\n" 11 bytes; "exhausted\n" 10
        counts, ex = sweep(n)
        res["start next=%d" % n] = {"counts": counts,
                                    "example_traces": {k: v for k, v in ex.items()}}
    res["chain_with_rollback"] = chain()
    lost_any = any(k.startswith("LOST") for r in res.values() if "counts" in r for k in r["counts"])
    res["RACE_REPRODUCED"] = lost_any
    return res


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1, default=str))
