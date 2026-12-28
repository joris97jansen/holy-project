#!/usr/bin/env python3
"""Exercise the production capture and an isolated Restic restore."""

import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CERT = Path("crates/net/testdata/localhost-cert.pem")
KEY = CERT.with_name("localhost-key.pem")
CA = CERT.with_name("test-root-ca.pem")
SOURCE = Path("crates/net/target/local.rs")


class BackupCapture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "home"
        self.primary = self.home / "borrowser"
        self.worktree = self.home / "issue[7]"
        self.stage = self.root / "capture" / "engineering"
        self.env = os.environ | {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        self.primary.mkdir(parents=True)
        self.git(self.primary, "init", "-b", "main")
        self.git(self.primary, "config", "user.email", "fixture@example.invalid")
        self.git(self.primary, "config", "user.name", "Fixture")
        self.write(self.primary, ".gitignore", "/target/\n/.aws/\n")
        self.write(self.primary, "Cargo.toml", "[workspace]\n")
        for path in (CERT, KEY, CA):
            self.write(self.primary, path, f"public fixture {path.name}\n")
        self.git(self.primary, "add", ".")
        self.git(self.primary, "commit", "-m", "TLS fixtures")
        self.git(self.primary, "worktree", "add", "-b", "fixture", str(self.worktree))
        self.write(self.worktree, CERT, "staged certificate\n")
        self.write(self.worktree, KEY, "staged key fixture\n")
        self.git(self.worktree, "add", str(CERT), str(KEY))
        self.write(self.worktree, CERT, "unstaged certificate\n")
        self.write(self.worktree, CA, "unstaged CA fixture\n")
        self.write(self.worktree, SOURCE, "untracked engineering source\n")
        self.write(self.worktree, "target/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n")
        self.write(self.worktree, "target/artifact", "generated\n")
        for base, path in [
            (self.home, ".ssh/id_ed25519"),
            (self.home, ".config/gh/hosts.yml"),
            (self.home, ".codex/auth.json"),
            (self.worktree, ".aws/credentials"),
            (self.worktree, "target/privkey.pem"),
            (self.root, ".holy-backup-credentials/restic-password"),
        ]:
            self.write(base, path, "synthetic auth material\n")

    def write(self, directory, path, data):
        destination = directory / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(data)

    def git(self, directory, *args):
        return subprocess.check_output(["git", "-C", directory, *args], env=self.env)

    def capture(self):
        self.stage.mkdir(parents=True)
        return subprocess.run(
            [sys.executable, ROOT / "scripts/backup-capture.py", self.home, self.stage,
             ROOT / "playbooks/files/backup-filter", pwd.getpwuid(os.getuid()).pw_name],
            env=self.env, capture_output=True, text=True,
        )

    def test_exact_restore(self):
        self.write(self.home, ".codex/sessions/unused", "synthetic durable session")
        input_name = "reproduction.pem"
        input_data = b"\x00\xffapproved reproduction fixture\n"
        (self.worktree / input_name).write_bytes(input_data)
        self.write(self.primary, ".git/info/exclude", input_name + "\n")
        expected_diffs = [self.git(self.worktree, "diff", "--binary", "--full-index", *args) for args in (("--cached",), ())]
        expected_files = {path: (self.worktree / path).read_bytes() for path in (CERT, KEY, CA, SOURCE)}
        result = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        policy_path = "operations/requirements.toml"
        policy = 'default_permissions = "fixture"\n'
        self.write(self.stage.parent, policy_path, policy)
        restic = os.environ.get("RESTIC_BIN", "restic")
        self.env.update(RESTIC_REPOSITORY=str(self.root / "repository"), RESTIC_PASSWORD="test-fixture",
                        RESTIC_CACHE_DIR=str(self.root / "cache"))

        def restic_run(*args):
            subprocess.run([restic, *args], cwd=self.stage.parent, env=self.env, check=True, capture_output=True)

        restic_run("init")
        restic_run("backup", "engineering", "operations")
        self.home.rename(self.root / "original-unavailable")
        restore = self.root / "restore"
        restic_run("check", "--read-data")
        restic_run("restore", "latest", "--target", str(restore), "--verify")
        engineering = restore / "engineering"
        primary = engineering / self.primary.name
        worktree = engineering / self.worktree.name
        self.git(primary, "worktree", "repair", str(worktree))
        self.git(primary, "fsck", "--full")
        for path, expected in expected_files.items():
            self.assertEqual((worktree / path).read_bytes(), expected)
        self.assertEqual(
            [self.git(worktree, "diff", "--binary", "--full-index", *args) for args in (("--cached",), ())],
            expected_diffs,
        )
        for path in (".ssh", ".config/gh", ".codex/auth.json", ".holy-backup-credentials",
                     "issue[7]/.aws", "issue[7]/target", f"issue[7]/{input_name}"):
            self.assertFalse((engineering / path).exists(), path)
        self.assertEqual((engineering / ".codex/sessions/unused").read_text(), "synthetic durable session")
        self.assertEqual((restore / policy_path).read_text(), policy)

    def test_exclusion_collisions_reject_capture(self):
        for tracked in (False, True):
            with self.subTest(tracked=tracked):
                self.write(self.worktree, "unexpected.pem", "review this source path\n")
                if tracked:
                    self.git(self.worktree, "add", "unexpected.pem")
                result = self.capture()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Git path excluded from capture", result.stderr)
                self.assertIn("unexpected.pem", result.stderr)
                shutil.rmtree(self.stage.parent)


if __name__ == "__main__":
    unittest.main()
