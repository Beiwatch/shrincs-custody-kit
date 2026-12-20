"""Unit tests for guard_real.py (in-process, throwaway keys in a scratch folder, offline).
Run via run_real.py, or: python3 -I -m unittest test_guard_real (from this folder)."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import guard_real as GR  # noqa: E402

S, R, G = GR.S, GR.R, GR.G
MODEL = sys.modules["shrincs_model"]  # the custody kit's transcription, loaded by guard.py


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="unit-", dir=HERE)
        cls.key = R.Key.generate(os.path.join(cls.dir, "throwaway.json"), structure=(0, 4))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def signer(self, sid, sub):
        d = os.path.join(self.dir, sub)
        os.makedirs(d, exist_ok=True)
        coord = G.Coordinator(os.path.join(d, "coord.sqlite"))
        return RealSignerFactory(self, coord, d)(sid)

    def test_guard_uses_reference_leaf_selection(self):
        self.assertIs(G.M, GR.RealModel)
        for st in [(0, 1), (0, 4), (0, 16), (1, 1), (1, 3), (1, 6)]:
            self.assertEqual(GR.RealModel.leaf_count(st), MODEL.leaf_count(st))
            for c in list(range(70)) + [None, 2 ** 64 - 1]:
                self.assertEqual(GR.RealModel.leaf_select(st, c), MODEL.leaf_select(st, c))

    def test_leaf_read_from_signature_bytes(self):
        for c in range(5):
            sig = S.shrincs_sign(b"m" * 32, b"", self.key.seckey, c, None)
            i, h = S.shrincs_sf_leaf_select(bytes(self.key.structure), c)
            self.assertEqual(GR.leaf_of(sig), (i, h))

    def test_stateful_store_then_sign_and_verify(self):
        a = self.signer("A", "s1")
        a.register((0, 4))
        seen, real = [], S.shrincs_sign

        def spy(msg, ctx, sk, ctr, rand):
            seen.append((ctr, a.local.read()["next"], a.coord.state(a.key)["next"]))
            return real(msg, ctx, sk, ctr, rand)
        S.shrincs_sign = spy
        try:
            for i in range(3):
                kind, ctr, sig = a.sign_real(bytes([i]) * 32)
                self.assertEqual((kind, ctr), ("stateful", i))
                self.assertTrue(S.shrincs_verify(bytes([i]) * 32, sig, b"", self.key.pubkey))
        finally:
            S.shrincs_sign = real
        self.assertEqual(seen, [(0, 1, 1), (1, 2, 2), (2, 3, 3)])  # stored before signing

    def test_fenced_signer_gets_no_signature(self):
        f = RealSignerFactory(self, None, os.path.join(self.dir, "s2"))
        a, b = f("A"), f("B")
        a.register((0, 4))
        a.sign_real(b"a" * 32)
        b.take_over(force=True)
        calls, real = [], S.shrincs_sign
        S.shrincs_sign = lambda *x: calls.append(x) or real(*x)
        try:
            with self.assertRaises(G.Fenced):
                a.sign_real(b"b" * 32)
        finally:
            S.shrincs_sign = real
        self.assertEqual(calls, [])

    def test_unverified_signature_not_released(self):
        a = self.signer("A", "s3")
        a.register((0, 4))
        real = S.shrincs_sign
        S.shrincs_sign = lambda m, c, sk, ctr, r: bytes([real(m, c, sk, ctr, r)[0] ^ 0]) + \
            bytes(len(real(m, c, sk, ctr, r)) - 1)
        try:
            with self.assertRaises(GR.Unverified):
                a.sign_real(b"c" * 32)
        finally:
            S.shrincs_sign = real

    def test_worker_refuses_funded_keys_folder(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "guard_real.py"), "worker",
                            "x", self.dir, os.path.join(HERE, "keys", "no-such-key.json")],
                           input="", capture_output=True, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("throwaway test keys only", p.stderr)


class RealSignerFactory:
    def __init__(self, t, coord, d):
        os.makedirs(d, exist_ok=True)
        self.t, self.d = t, d
        self.coord = coord or G.Coordinator(os.path.join(d, "coord.sqlite"))
        self.clock = Clock()

    def __call__(self, sid):
        return GR.RealGuardedSigner(sid, self.t.key, self.coord.connect_again(),
                                    os.path.join(self.d, sid + ".local"), self.t.key.structure,
                                    self.clock, 3600.0)


if __name__ == "__main__":
    unittest.main()
