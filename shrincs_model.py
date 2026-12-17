"""Structural model of the SHRINCS stateful (FXMSS / WOTS+C) path, written from the
spec text only (SHRINCS.md at shrincs-bip 4a01ad55). Standard library only.

What is exact (transcribed from the spec):
  - parameters: WOTS_C_CHAIN_BITS=4, WOTS_C_CHAIN_COUNT=32, WOTS_C_CONSTANT_SUM=240,
    FXMSS_HEIGHT=255, BXMSS_MAX_DEPTH=64, FXMSS_INDEX_BITS=64       (spec L401-437)
  - shrincs_sf_leaf_select                                           (spec L3090-3136)
  - the WOTS+C mechanism: chains of length 16, grinding with the smallest counter,
    verifier accepting ANY counter that gives a constant-sum index set (spec L1600-1843)

What is simplified (so this model is NOT byte-compatible with the spec and cannot be
checked against official test vectors):
  - hash functions are SHA-256 truncated to 16 bytes with simple tags instead of the
    spec's ADRS-based tweakable hashes (spec L656-1222);
  - the Merkle authentication path is not modelled. For a forgery on a reused leaf the
    attacker reuses the honest signature's authentication path unchanged, because the
    path depends only on the leaf position, so a WOTS+C forgery on a leaf is a full
    FXMSS forgery.
"""

import hashlib

WOTS_C_CHAIN_BITS = 4
WOTS_C_CHAIN_COUNT = 32
W = 2 ** WOTS_C_CHAIN_BITS  # 16 values per chain, positions 0..15
WOTS_C_CONSTANT_SUM = 240
FXMSS_HEIGHT = 255
BXMSS_MAX_DEPTH = 64
FXMSS_INDEX_BITS = 64
FXMSS_SHAPE_UNBALANCED = 0
FXMSS_SHAPE_BALANCED = 1
U64_MAX = 2 ** 64 - 1


def _h(tag, *parts):
    m = hashlib.sha256(tag)
    for p in parts:
        m.update(p)
    return m.digest()


def _u(x, n):
    return x.to_bytes(n, "big")


# ---------------------------------------------------------------- leaf selection
def leaf_select(sf_structure, state_ctr):
    """Transcription of shrincs_sf_leaf_select (spec L3111-3135)."""
    tree_shape, tree_depth = sf_structure
    assert tree_shape in (FXMSS_SHAPE_UNBALANCED, FXMSS_SHAPE_BALANCED)
    assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= BXMSS_MAX_DEPTH
    assert tree_depth != 0
    if state_ctr is None:
        return None
    if tree_shape == FXMSS_SHAPE_UNBALANCED:
        if state_ctr == tree_depth:
            return (0, FXMSS_HEIGHT - tree_depth)
        elif state_ctr < tree_depth:
            return (1, FXMSS_HEIGHT - 1 - state_ctr)
    elif tree_shape == FXMSS_SHAPE_BALANCED:
        if tree_depth >= FXMSS_INDEX_BITS or state_ctr < 2 ** tree_depth:
            return (state_ctr, FXMSS_HEIGHT - tree_depth)
    return None


def leaf_count(sf_structure):
    shape, depth = sf_structure
    return depth + 1 if shape == FXMSS_SHAPE_UNBALANCED else 2 ** depth


# ---------------------------------------------------------------- WOTS+C (model)
class Leaf:
    """Identifies one WOTS+C one-time key: (key id, leaf index, leaf height)."""

    def __init__(self, sk_seed, pk_seed, index, height):
        self.sk_seed, self.pk_seed, self.index, self.height = sk_seed, pk_seed, index, height
        self.addr = _u(height, 1) + _u(index, 8)

    def chain(self, x, i, start, steps):
        for j in range(start, start + steps):
            x = _h(b"F", self.pk_seed, self.addr, _u(i, 1), _u(j, 1), x)[:16]
        return x

    def secret(self, i):
        return _h(b"PRF", self.sk_seed, self.addr, _u(i, 1))[:16]

    def pubkey(self):
        tops = [self.chain(self.secret(i), i, 0, W - 1) for i in range(WOTS_C_CHAIN_COUNT)]
        return _h(b"PK", self.pk_seed, self.addr, b"".join(tops))[:16]


def indexes_for(pk_seed, leaf_addr, digest, counter):
    """wots_c_map_digest without the sum test: 128 bits -> 32 base-16 digits."""
    h = _h(b"GRIND", pk_seed, leaf_addr, digest, _u(counter, 2))[:16]
    return [(b >> s) & 0xF for b in h for s in (4, 0)]


def grind(pk_seed, leaf_addr, digest):
    """Smallest counter whose index set has the constant sum (spec L1689-1697)."""
    for c in range(2 ** 16):
        idx = indexes_for(pk_seed, leaf_addr, digest, c)
        if sum(idx) == WOTS_C_CONSTANT_SUM:
            return c, idx
    raise RuntimeError("grind exhausted")


def digest_of(pk_seed, leaf_addr, message):
    # stands in for H_msg_sf(R, pk_seed, sf_root, height, index, bound_message)
    return _h(b"HMSG", pk_seed, leaf_addr, message)


def wots_sign(leaf, message):
    d = digest_of(leaf.pk_seed, leaf.addr, message)
    c, idx = grind(leaf.pk_seed, leaf.addr, d)
    return c, [leaf.chain(leaf.secret(i), i, 0, idx[i]) for i in range(WOTS_C_CHAIN_COUNT)], idx


def wots_pk_from_sig(pk_seed, index, height, message, sig):
    """Verifier side (spec L1820-1841): accepts any counter giving the constant sum."""
    addr = _u(height, 1) + _u(index, 8)
    counter, values = sig
    d = digest_of(pk_seed, addr, message)
    idx = indexes_for(pk_seed, addr, d, counter)
    if sum(idx) != WOTS_C_CONSTANT_SUM:
        return None
    probe = Leaf(b"", pk_seed, index, height)  # chain() needs no secret
    tops = [probe.chain(values[i], i, idx[i], W - 1 - idx[i]) for i in range(WOTS_C_CHAIN_COUNT)]
    return _h(b"PK", pk_seed, addr, b"".join(tops))[:16]


# ---------------------------------------------------------------- forgery maths
def count_vectors(lower, total=WOTS_C_CONSTANT_SUM):
    """Number of digit vectors d in [0,15]^32 with d_i >= lower_i and sum(d) == total."""
    poly = {0: 1}
    for lo in lower:
        nxt = {}
        for s, n in poly.items():
            for v in range(lo, W):
                t = s + v
                if t <= total:
                    nxt[t] = nxt.get(t, 0) + n
        poly = nxt
    return poly.get(total, 0)


def forge_probability(lower):
    """Probability that one H_grind evaluation (fresh message or fresh counter) yields an
    index set the attacker can complete from chain values revealed at positions >= lower."""
    return count_vectors(lower) / 16 ** WOTS_C_CHAIN_COUNT


def forge(pk_seed, index, height, revealed, budget, tag=b"forged"):
    """Attacker: given revealed[i] = (position, value) = lowest chain position known for
    chain i, search messages and counters for an index set >= positions with the constant
    sum, then complete the chains forward. Uses only public data. Returns
    (message, sig, tries) or (None, None, tries)."""
    addr = _u(height, 1) + _u(index, 8)
    probe = Leaf(b"", pk_seed, index, height)
    lows = [p for p, _ in revealed]
    tries = 0
    m = 0
    while tries < budget:
        msg = tag + b"#" + str(m).encode()
        d = digest_of(pk_seed, addr, msg)
        for c in range(2 ** 16):
            tries += 1
            idx = indexes_for(pk_seed, addr, d, c)
            if sum(idx) == WOTS_C_CONSTANT_SUM and all(idx[i] >= lows[i] for i in range(32)):
                vals = [probe.chain(revealed[i][1], i, lows[i], idx[i] - lows[i]) for i in range(32)]
                return msg, (c, vals), tries
            if tries >= budget:
                break
        m += 1
    return None, None, tries


def revealed_from(sigs):
    """Lowest revealed chain position per chain over several signatures on one leaf."""
    out = []
    for i in range(WOTS_C_CHAIN_COUNT):
        pos, val = min(((s[2][i], s[1][i]) for s in sigs), key=lambda t: t[0])
        out.append((pos, val))
    return out
