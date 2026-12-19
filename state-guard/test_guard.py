"""Unit tests for the five design rules. Standard library unittest."""

import os
import shutil
import unittest

import guard as G
import scenarios as S
import shrincs_model as M

BAL4 = (M.FXMSS_SHAPE_BALANCED, 4)  # 16 leaves


class Base(unittest.TestCase):
    def setUp(self):
        self.e = S.Env("t")

    def tearDown(self):
        self.e.close()


class Rule1Coordinator(Base):
    def test_record_fields_and_purpose_log(self):
        a = self.e.signer("A")
        a.register(BAL4)
        a.sign(b"p", purpose="payment")
        a.sign(b"f", purpose="fee_bump")
        st = self.e.coord.state("K")
        self.assertEqual((st["epoch"], st["active"], st["next"], st["exhausted"]), (1, "A", 2, False))
        b = self.e.coord.budget("K", self.e.clock())
        self.assertEqual(b["stateful_by_purpose"]["payment"], 1)
        self.assertEqual(b["stateful_by_purpose"]["fee_bump"], 1)

    def test_never_reset(self):
        a = self.e.signer("A")
        a.register(BAL4)
        with self.assertRaises(ValueError):
            self.e.coord.register_key("K", BAL4, "A", 60, self.e.clock())

    def test_bad_purpose(self):
        a = self.e.signer("A")
        a.register(BAL4)
        with self.assertRaises(ValueError):
            a.sign(b"x", purpose="whatever")


class Rule2Fencing(Base):
    def test_takeover_bumps_epoch_and_fences_old(self):
        a, b = self.e.signer("A"), self.e.signer("B")
        a.register(BAL4)
        a.sign(b"1")
        with self.assertRaises(G.LeaseHeld):
            b.take_over()
        b.take_over(force=True)
        self.assertEqual(self.e.coord.state("K")["epoch"], 2)
        with self.assertRaises(G.Fenced):
            a.sign(b"2")
        with self.assertRaises(G.Fenced):
            self.e.coord.reserve("K", "A", 1, 1, "payment", self.e.clock())
        with self.assertRaises(G.Fenced):
            a.renew()

    def test_expired_lease_takeover_without_force(self):
        a, b = self.e.signer("A"), self.e.signer("B")
        a.register(BAL4)
        self.e.clock.advance(a.ttl + 1)
        b.take_over()
        with self.assertRaises(G.Fenced):
            a.sign(b"x")

    def test_expired_lease_blocks_signing_until_renew(self):
        a = self.e.signer("A")
        a.register(BAL4)
        self.e.clock.advance(a.ttl + 1)
        with self.assertRaises(G.Fenced):
            a.sign(b"x")
        a.renew()
        self.assertEqual(a.sign(b"x")[0], "stateful")


class Rule3RestoreDetection(Base):
    def _codes(self):
        return [x["code"] for x in self.e.coord.alerts("K")]

    def test_restored_local_state_locks(self):
        a = self.e.signer("A")
        a.register(BAL4)
        a.sign(b"0")
        shutil.copy(a.local.path, a.local.path + ".bak")
        a.sign(b"1")
        shutil.copy(a.local.path + ".bak", a.local.path)
        self.assertEqual(a.sign(b"2")[0], "stateless")
        self.assertIn("RESTORE_SUSPECTED", self._codes())
        # Restoring the correct value later does not unlock: no resume from copies.
        a.local.write("K", "A", a.epoch, self.e.coord.state("K")["next"])
        self.assertEqual(a.sign(b"3")[0], "stateless")

    def test_missing_local_state_locks(self):
        a = self.e.signer("A")
        a.register(BAL4)
        os.remove(a.local.path)
        self.assertEqual(a.sign(b"x")[0], "stateless")
        self.assertIn("LOCAL_STATE_DOUBT", self._codes())

    def test_corrupt_local_state_locks(self):
        a = self.e.signer("A")
        a.register(BAL4)
        with open(a.local.path, "w") as f:
            f.write("{garbage")
        self.assertEqual(a.sign(b"x")[0], "stateless")
        self.assertTrue(self.e.coord.state("K")["stateless_only"])

    def test_ahead_local_state_locks(self):
        a = self.e.signer("A")
        a.register(BAL4)
        a.local.write("K", "A", a.epoch, 5)
        self.assertEqual(a.sign(b"x")[0], "stateless")


class Rule4Failover(Base):
    def test_standby_stateless_with_notice(self):
        a, b = self.e.signer("A"), self.e.signer("B")
        a.register(BAL4)
        a.sign(b"1")
        shutil.copy(a.local.path, b.local.path)  # even with a copied replica
        out = b.take_over(force=True)
        self.assertEqual(out["notice"], G.FORFEIT_MSG)
        self.assertEqual(b.sign(b"2")[0], "stateless")
        self.assertEqual(self.e.coord.budget("K", self.e.clock())["stateful_remaining"], 0)
        self.assertIn("STATEFUL_FORFEITED", [x["code"] for x in self.e.coord.alerts("K")])

    def test_same_signer_reacquire_also_forfeits(self):
        a = self.e.signer("A")
        a.register(BAL4)
        a.take_over(force=True)
        self.assertEqual(a.sign(b"x")[0], "stateless")


class Rule5Order(Base):
    def test_coordinator_before_local_before_return(self):
        a = self.e.signer("A")
        a.register(BAL4)
        with self.assertRaises(G.Crash):
            a.sign(b"x", crash_at="after_coordinator")
        self.assertEqual(self.e.coord.state("K")["next"], 1)   # coordinator persisted
        self.assertEqual(a.local.read()["next"], 0)            # local not yet
        self.assertEqual(a.sign(b"y")[0], "stateless")         # mismatch -> lock
        self.assertEqual(len(self.e.ledger.reused()), 0)

    def test_crash_after_local(self):
        a = self.e.signer("A")
        a.register(BAL4)
        with self.assertRaises(G.Crash):
            a.sign(b"x", crash_at="after_local")
        self.assertEqual(a.local.read()["next"], 1)
        self.assertEqual(a.sign(b"y")[0], "stateful")  # counter 0 burned, 1 used

    def test_exhaustion_marked_before_last(self):
        a = self.e.signer("A")
        a.register(BAL4)
        for i in range(15):
            a.sign(b"%d" % i)
        self.assertFalse(self.e.coord.state("K")["exhausted"])
        with self.assertRaises(G.Crash):
            a.sign(b"last", crash_at="after_coordinator")
        self.assertTrue(self.e.coord.state("K")["exhausted"])  # recorded before signing

    def test_exhaustion_then_stateless(self):
        a = self.e.signer("A")
        a.register((M.FXMSS_SHAPE_UNBALANCED, 3))
        k = [a.sign(b"%d" % i)[0] for i in range(6)]
        self.assertEqual(k, ["stateful"] * 4 + ["stateless"] * 2)

    def test_u64_edge(self):
        a = self.e.signer("A")
        a.register((M.FXMSS_SHAPE_BALANCED, 64))
        self.e.coord._test_fast_forward("K", M.U64_MAX)
        a.local.write("K", "A", a.epoch, M.U64_MAX)
        self.assertEqual(a.sign(b"last")[3], M.U64_MAX)
        self.assertTrue(self.e.coord.state("K")["exhausted"])
        self.assertEqual(a.sign(b"after")[0], "stateless")

    def test_mark_exhausted_is_sticky(self):
        a = self.e.signer("A")
        a.register(BAL4)
        self.e.coord.mark_exhausted("K", self.e.clock())
        self.assertEqual(a.sign(b"x")[0], "stateless")
        self.assertTrue(self.e.coord.state("K")["exhausted"])


class Rule6Budget(Base):
    def test_thresholds_fire_once_each(self):
        a = self.e.signer("A")
        a.register((M.FXMSS_SHAPE_BALANCED, 5))  # 32 leaves
        for i in range(32):
            a.sign(b"%d" % i, purpose="fee_bump" if i % 3 == 0 else "payment")
        codes = [x["code"] for x in self.e.coord.alerts("K") if x["code"].startswith("BUDGET_")]
        self.assertEqual(codes, ["BUDGET_50", "BUDGET_75", "BUDGET_90"])
        b = self.e.coord.budget("K", self.e.clock())
        self.assertEqual(b["stateful_used"], 32)
        self.assertEqual(b["stateful_remaining"], 0)
        self.assertEqual(b["stateful_by_purpose"]["fee_bump"], 11)

    def test_projection(self):
        a = self.e.signer("A")
        a.register((M.FXMSS_SHAPE_BALANCED, 8))  # 256 leaves
        for day in range(7):  # 10 signatures a day; measured at the end of day 7
            if day:
                self.e.clock.advance(86400)
                a.renew()
            for i in range(10):
                a.sign(b"%d-%d" % (day, i))
        b = self.e.coord.budget("K", self.e.clock(), window_days=7)
        self.assertEqual(b["rate_per_day"], 10.0)
        self.assertEqual(b["days_left"], round((256 - 70) / 10.0, 1))

    def test_relabel_failed_round(self):
        a = self.e.signer("A")
        a.register(BAL4)
        c = a.sign(b"round")[3]
        self.e.coord.relabel("K", c, "failed_round")
        b = self.e.coord.budget("K", self.e.clock())
        self.assertEqual(b["stateful_by_purpose"]["failed_round"], 1)
        self.assertEqual(b["stateful_by_purpose"]["payment"], 0)


class Rule7HashChain(Base):
    def test_chain_links_and_tamper(self):
        a = self.e.signer("A")
        a.register(BAL4)
        for i in range(3):
            a.sign(b"%d" % i)
        entries = self.e.coord.chain_since("K", 0)
        ok, _, head = G.verify_segment("K", entries, 0, G.GENESIS)
        self.assertTrue(ok)
        self.assertEqual(head, self.e.coord.head("K"))
        entries[2]["body"]["purpose"] = "other"  # tamper with one entry
        self.assertFalse(G.verify_segment("K", entries, 0, G.GENESIS)[0])

    def test_watermark_tracks_head(self):
        a = self.e.signer("A")
        a.register(BAL4)
        a.sign(b"x")
        self.assertEqual(a.wm.get("K"), self.e.coord.head("K"))

    def _rollback(self, regrow):
        a = self.e.signer("A")
        a.register(BAL4)
        a.sign(b"0")
        snap = os.path.join(self.e.dir, "snap")
        S._snapshot(self.e.coord, snap)
        shutil.copy(a.local.path, a.local.path + ".bak")
        a.sign(b"1")
        a.sign(b"2")
        S._restore(self.e.coord, snap)
        shutil.copy(a.local.path + ".bak", a.local.path)
        for _ in range(regrow):
            a.renew()
        return a

    def test_rollback_head_behind_locks(self):
        a = self._rollback(0)
        self.assertEqual(a.sign(b"3")[0], "stateless")
        self.assertIn("COORDINATOR_ROLLBACK", [x["code"] for x in self.e.coord.alerts("K")])
        self.assertTrue(a.local.read()["locked"])

    def test_rollback_regrown_fork_locks(self):
        a = self._rollback(5)
        self.assertEqual(a.sign(b"3")[0], "stateless")
        self.assertEqual(len(self.e.ledger.reused()), 0)

    def test_rollback_undetected_without_chain_check(self):
        a = self._rollback(0)
        a.chain_check = False
        self.assertEqual(a.sign(b"3")[0], "stateful")
        self.assertEqual(len(self.e.ledger.reused()), 1)

    def test_head_moved_between_check_and_reserve(self):
        a = self.e.signer("A")
        a.register(BAL4)
        other = self.e.coord.connect_again()
        g = a.sign_steps(b"x", coord=self.e.coord)
        self.assertEqual(next(g), "S precheck")
        other.mark_exhausted("K", self.e.clock())  # head moves after the check
        out = G.Coordinator.drive(g)
        self.assertEqual(out[0], "stateless")
        other.close()


if __name__ == "__main__":
    unittest.main()
