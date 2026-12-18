"""Exercise only public CLI commands, each from a fresh Linux process."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest

EXE = Path(sys.argv.pop(1)).resolve() if __name__ == "__main__" else None


def compact(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


class Restart(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "pilot-state"
        self.key = self.cli("init").split("=")[1]

    def cli(self, *args, answer="", error=None, directory=None):
        result = subprocess.run([EXE, *args], input=answer, text=True,
                                cwd=directory or self.root, capture_output=True, timeout=10)
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, 1, result)
            self.assertIn(error, result.stderr)
        return result.stdout.strip()

    def propose(self, minutes="30", ttl="300"):
        return self.cli("propose", minutes, ttl).split("=")[1]

    def approve(self, rid):
        preview = self.cli("review", rid, answer="approve once\n")
        for field in ("caller=robin", "owner=Ada", "grant=" + "aa"*16, "deadline=",
                      "POST tracker.temp.zone/projects/kiwi/drafts", "private draft",
                      "title=Review", f"approved request={rid}"):
            self.assertIn(field, preview)
        return preview

    def test_until_revoked_grant_is_read_only_and_revocable(self):
        self.cli("grant", "until-revoked", "A", error="InvalidArguments")
        expected = "read grant B expires=until-revoked"
        self.assertEqual(expected, self.cli("grant", "until-revoked", "B"))
        self.assertEqual(expected, self.cli("grant", "expiry", "B"))
        self.assertEqual("green", self.cli("read", "B"))
        self.cli("grant", "revoke", "B")
        self.cli("grant", "until-revoked", "B", error="Revoked")
        self.cli("read", "B", error="Revoked")

    def test_read_window_is_owner_only_and_cannot_undo_revocation(self):
        self.cli("grant", "extend-read-90d", "A", error="InvalidArguments")
        before = int(time.time())
        original = int(self.cli("grant", "expiry", "B").split("=")[1])
        expiry = int(self.cli("grant", "extend-read-90d", "B").split("=")[1])
        self.assertGreater(expiry, original)
        self.assertEqual(expiry, int(self.cli("grant", "expiry", "B").split("=")[1]))
        self.assertLessEqual(before, expiry - 90 * 86400)
        self.assertLessEqual(expiry - 90 * 86400, int(time.time()))
        self.assertEqual("green", self.cli("read", "B"))
        self.cli("grant", "revoke", "B")
        self.cli("grant", "extend-read-90d", "B", error="Revoked")
        self.cli("grant", "expiry", "B", error="Revoked")
        self.cli("read", "B", error="Revoked")
        self.assertEqual("active", self.cli("grant", "status", "A"))

    def test_owner_decision_and_exact_arguments(self):
        rid = self.propose()
        self.cli("commit", rid, error="NeedsApproval")
        self.cli("review", rid, answer="yes\n", error="NoDecision")
        self.cli("review", rid, error="NoDecision")
        self.assertIn("needs_approval", self.cli("status", rid))
        self.assertIn("estimate=30 minutes", self.approve(rid))
        self.assertIn("approved", self.cli("status", rid))
        self.cli("review", rid, answer="deny\n", error="AlreadyDecided")
        self.cli("commit", rid, "31", error="InvalidArguments")
        other = self.propose("31")
        self.cli("commit", other, error="NeedsApproval")
        self.cli("review", other, answer="deny\n")
        self.cli("review", other, answer="approve once\n", error="AlreadyDecided")
        self.cli("commit", other, error="Denied")
        self.assertFalse(list(self.state.glob("draft-*")))
        self.assertIn("confirmed", self.cli("commit", rid))
        receipt = json.loads(self.cli("receipts", rid))
        self.assertEqual("tracker.temp.zone", receipt["commitment"]["payload"]["intent"]["connection"])
        self.cli("commit", rid, error="Consumed")
        self.assertEqual(json.loads((self.state / f"draft-{rid}.json").read_bytes()),
                         dict(request=int(rid), project="kiwi", title="Review",
                              private=True, estimate_seconds=1800, draft_id=int(rid)))

    def test_revoke_while_reviewing_and_after_approval(self):
        staged = self.propose()
        self.approve(staged)
        pending = self.propose()
        with subprocess.Popen([EXE, "review", pending], cwd=self.root, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
                self.assertIn("caller=robin", proc.stdout.readline())
                self.assertIn("revoked A", self.cli("grant", "revoke", "aa"*16))
                _, err = proc.communicate("approve once\n", timeout=5)
                self.assertIn("Revoked", err)
                self.assertEqual(proc.returncode, 1)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.cli("commit", staged, error="Revoked")
        self.cli("grant", "status", "A", error="Revoked")
        self.cli("propose", "30", error="Revoked")
        self.assertIn("revoked", self.cli("status", pending))
        self.assertEqual("green", self.cli("read", "B"))
        self.cli("grant", "revoke", "B")
        self.cli("grant", "status", "B", error="Revoked")
        self.cli("read", "B", error="Revoked")
        self.assertFalse(list(self.state.glob("draft-*")))

    def test_prompt_timeout(self):
        rid = self.propose(ttl="2")
        with subprocess.Popen([EXE, "review", rid], cwd=self.root, stdin=subprocess.PIPE,
                              stderr=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                self.assertEqual(proc.wait(timeout=6), 1)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertIn("expired", self.cli("status", rid))
        self.cli("review", rid, answer="approve once\n", error="Expired")

    def test_unavailable_and_corrupt_authority(self):
        rid = self.propose()
        self.approve(rid)
        state = self.state / "authority.json"
        original = state.read_bytes()
        state.unlink()
        self.cli("commit", rid, error="FileNotFound")
        self.cli("grant", "revoke", "A", error="FileNotFound")
        self.assertFalse(state.exists())
        self.cli("init", error="PathAlreadyExists")
        state.write_bytes(original.replace(b'"minutes":30', b'"minutes":31'))
        self.cli("commit", rid, error="caisson companion:")
        self.assertFalse(list(self.state.glob("draft-*")))

    def test_concurrent_commit_has_one_winner(self):
        rid = self.propose()
        self.approve(rid)

        def commit(_):
            return subprocess.run([EXE, "commit", rid], cwd=self.root,
                                  text=True, capture_output=True, timeout=15)

        with ThreadPoolExecutor(max_workers=6) as workers:
            results = list(workers.map(commit, range(6)))
        self.assertEqual(1, sum(r.returncode == 0 and "confirmed" in r.stdout for r in results))
        self.assertEqual(5, sum(r.returncode == 1 and "Consumed" in r.stderr for r in results))
        self.assertEqual(1, len(list(self.state.glob("draft-*"))))

    def test_owner_reclaims_capacity_without_losing_receipts_or_revocations(self):
        done, pending, denied = (self.propose() for _ in range(3))
        self.approve(done)
        self.cli("commit", done)
        receipts = self.cli("receipts", done)
        self.approve(pending)
        self.cli("commit", pending, "--lose-ack")
        self.cli("review", denied, answer="deny\n")
        self.cli("grant", "revoke", "B")
        for _ in range(93):
            self.cli("propose-remote", "30")
        self.cli("propose-remote", "30", error="StoreFull")
        local = self.propose()
        self.assertEqual("archived=2", self.cli("compact"))
        self.cli("propose-remote", "30")
        self.assertEqual(receipts, self.cli("receipts", done))
        self.assertIn("confirmed", self.cli("status", done))
        self.cli("commit", done, error="Consumed")
        self.cli("commit", denied, error="Denied")
        self.assertIn("denied", self.cli("status", denied))
        self.assertIn("needs_approval", self.cli("status", local))
        self.assertIn("confirmed", self.cli("reconcile", pending))
        self.cli("read", "B", error="Revoked")

    def test_dispatch_failure_persists_consumption(self):
        rid = self.propose()
        self.approve(rid)
        path = self.state / f"draft-{rid}.json"
        path.mkdir()  # Force the mock service's exclusive create to fail.
        self.cli("commit", rid, error="UncertainCheckStatus")
        path.rmdir()
        self.cli("commit", rid, error="Consumed")
        self.cli("reconcile", rid, error="FileNotFound")
        self.assertIn("uncertain", self.cli("status", rid))
        self.assertFalse(path.exists())

    def test_lost_ack_requires_matching_evidence_even_after_revocation(self):
        rid = self.propose()
        self.approve(rid)
        self.assertIn("uncertain", self.cli("commit", rid, "--lose-ack"))
        partial = json.loads(self.cli("receipts", rid))
        self.assertIsNone(partial["outcome"])
        self.cli("grant", "revoke", "A")
        self.cli("commit", rid, error="Consumed")
        path = self.state / f"draft-{rid}.json"
        original = path.read_bytes()
        path.write_bytes(original.replace(b'"estimate_seconds":1800', b'"estimate_seconds":30'))
        self.cli("reconcile", rid, error="EvidenceMismatch")
        self.assertIn("uncertain", self.cli("status", rid))
        path.write_bytes(original)
        self.assertIn("confirmed", self.cli("reconcile", rid))
        completed = json.loads(self.cli("receipts", rid))
        self.assertEqual(partial["commitment"], completed["commitment"])
        self.assertEqual(partial["commitment"]["signature"],
                         completed["outcome"]["payload"]["commitment_signature"])
        self.cli("reconcile", rid)
        self.assertEqual(completed, json.loads(self.cli("receipts", rid)))

    def test_approved_request_expires_before_commit(self):
        import time
        rid = self.propose(ttl="3")
        self.approve(rid)
        time.sleep(3)
        self.cli("commit", rid, error="Expired")
        self.assertEqual("archived=1", self.cli("compact"))
        self.cli("commit", rid, error="Expired")
        self.assertFalse(list(self.state.glob("draft-*")))

    def test_commitment_alone_is_uncertain_and_never_counts_as_completion(self):
        rid = self.propose()
        self.approve(rid)
        self.cli("commit", rid, "--lose-ack")
        file = self.root / "partial"
        file.write_text(self.cli("receipts", rid))
        self.assertIn("verified uncertain", self.cli("verify", self.key, file))
        self.assertEqual("green", self.cli("read", "B"))
        self.cli("read", "A", error="Denied")

    def test_verify_offline_rejects_substitution(self):
        offline = self.root / "offline"
        offline.mkdir()
        file = offline / "bundle"
        other = self.cli("init", directory=offline).split("=")[1]
        bundles = []
        for minutes in ("30", "45"):
            rid = self.propose(minutes)
            self.approve(rid)
            self.cli("commit", rid)
            bundles.append(json.loads(self.cli("receipts", rid)))
        first, second = bundles
        file.write_bytes(compact(first))
        self.assertIn("verified confirmed", self.cli("verify", self.key, file, directory=offline))
        self.cli("verify", other, file, directory=offline, error="caisson companion:")
        file.write_bytes(compact(dict(commitment=first["commitment"], outcome=second["outcome"])))
        self.cli("verify", self.key, file, directory=offline, error="InvalidOutcome")
        for record in ("commitment", "outcome"):
            obj = json.loads(compact(first))
            obj[record]["signature"][0] ^= 1
            file.write_bytes(compact(obj))
            self.cli("verify", self.key, file, directory=offline, error="caisson companion:")
        first["outcome"]["payload"]["evidence"]["estimate_seconds"] = 30
        file.write_bytes(compact(first))
        self.cli("verify", self.key, file, directory=offline, error="caisson companion:")


if __name__ == "__main__":
    unittest.main(verbosity=2)
