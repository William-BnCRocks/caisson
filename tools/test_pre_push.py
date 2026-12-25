"""Pushes from throwaway repositories through the real hook, with a stand-in for `zig`."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import unittest

HOOK = Path(__file__).resolve().parent.parent / ".githooks" / "pre-push"

# Records which source text each audit saw. Exits 1 for "bad" and edits the tree for "racy".
FAKE_ZIG = """#!/usr/bin/env bash
echo "$* $(cat code.txt)" >> "$AUDIT_LOG"
if grep -q racy code.txt; then echo edit >> code.txt; fi
! grep -q bad code.txt
"""


class PrePush(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.work, self.log = root / "work", root / "audit.log"
        for name in ("bin", "hooks", "work"):
            (root / name).mkdir()
        for path, script in ((root / "bin" / "zig", FAKE_ZIG.encode()), (root / "hooks" / "pre-push", HOOK.read_bytes())):
            path.write_bytes(script)
            path.chmod(0o755)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(
            PATH=f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}",
            AUDIT_LOG=self.log.as_posix(),
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
        )
        self.git("init", "--quiet", "--bare", "--initial-branch=main", "../remote.git")
        self.git("init", "--quiet", "--initial-branch=main")
        for key, value in (
            ("user.name", "test"),
            ("user.email", "test@example.com"),
            ("core.hooksPath", (root / "hooks").as_posix()),
        ):
            self.git("config", key, value)
        self.git("remote", "add", "origin", "../remote.git")
        self.commit("one")

    def git(self, *args, check=True):
        result = subprocess.run(["git", *args], cwd=self.work, env=self.env, capture_output=True, text=True)
        if check and result.returncode:
            self.fail(f"git {args}: {result.stderr}")
        return result

    def commit(self, text):
        (self.work / "code.txt").write_text(text, encoding="utf-8")
        self.git("add", "code.txt")
        self.git("commit", "--quiet", "-m", text)

    def push(self, *refs):
        self.log.unlink(missing_ok=True)
        result = self.git("push", "origin", *refs, check=False)
        lines = self.log.read_text("utf-8").splitlines() if self.log.exists() else []
        prefix = "build audit -j2 --summary all "
        self.assertTrue(all(line.startswith(prefix) for line in lines), lines)
        return result, [line.removeprefix(prefix) for line in lines]

    def assertPushed(self, outcome, *audited):
        result, seen = outcome
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(seen, list(audited))

    def assertBlocked(self, outcome, message, *audited):
        result, seen = outcome
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertEqual(seen, list(audited))

    def test_clean_head_is_audited_in_place(self):
        self.assertPushed(self.push("main"), "one")

    def test_failed_audit_blocks_the_push(self):
        self.commit("bad")
        self.assertBlocked(self.push("main"), "auditing", "bad")

    def test_dirty_tree_is_rejected_before_the_audit(self):
        self.commit("bad")
        (self.work / "code.txt").write_text("fixed but not committed", encoding="utf-8")
        self.assertBlocked(self.push("main"), "code.txt")
        self.git("add", "code.txt")
        self.assertBlocked(self.push("main"), "code.txt")

    def test_untracked_file_is_rejected(self):
        (self.work / "forgotten.zig").touch()
        self.assertBlocked(self.push("main"), "forgotten.zig")

    def test_another_branch_is_audited_from_its_own_commit(self):
        self.git("checkout", "--quiet", "-b", "side")
        self.commit("bad side")
        self.git("checkout", "--quiet", "main")
        self.assertBlocked(self.push("side"), "auditing", "bad side")
        self.assertPushed(self.push("main"), "one")
        self.assertEqual(len(self.git("worktree", "list").stdout.splitlines()), 1)

    def test_each_commit_is_audited_once_and_tags_resolve(self):
        self.git("branch", "old")
        self.git("tag", "-a", "v1", "-m", "v1")
        self.commit("two")
        result, seen = self.push("main", "old", "v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(seen), ["one", "two"])

    def test_deleting_a_remote_branch_needs_no_audit(self):
        self.assertPushed(self.push("main:gone"), "one")
        self.assertPushed(self.push(":gone"))

    def test_edit_during_the_audit_is_rejected(self):
        self.commit("racy")
        self.assertBlocked(self.push("main"), "changed during the audit", "racy")


if __name__ == "__main__":
    unittest.main()
