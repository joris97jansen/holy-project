#!/usr/bin/env python3
"""Exercise the production capture and an isolated Restic restore."""

import importlib.util
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CAPTURE_SPEC = importlib.util.spec_from_file_location("capture", ROOT / "scripts/backup-capture.py")
CAPTURE = importlib.util.module_from_spec(CAPTURE_SPEC)
CAPTURE_SPEC.loader.exec_module(CAPTURE)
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
        exported = subprocess.run(
            ["git", "-C", self.worktree, "diff", "--no-index", "--binary", "--", "/dev/null", input_name],
            env=self.env, capture_output=True, check=False,
        )
        self.assertEqual(exported.returncode, 1, exported.stderr)
        expected_diffs = [self.git(self.worktree, "diff", "--binary", "--full-index", *args) for args in (("--cached",), ())]
        expected_files = {path: (self.worktree / path).read_bytes() for path in (CERT, KEY, CA, SOURCE)}
        result = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        hs5 = self.root / ".holy-hs5"
        hs5.mkdir(mode=0o700)
        attempt = hs5 / "attempt-8-1-fixture"
        attempt.mkdir(mode=0o700)
        hs5_files = {
            hs5 / "ledger.json": (
                '{"generation":"fixture","attempts":{"8":[{"status":"superseded",'
                '"source":{"source_tree":"original"},"review_disposition":{"reason":"Reviewed correction",'
                '"superseding":{"pr":21,"head_tree":"corrected"}}}]}}'
            ),
            attempt / "review.json": '{"gate":"Independent review pending"}',
            attempt / "candidate.patch": exported.stdout.decode(),
        }
        for path, data in hs5_files.items():
            path.write_text(data)
            path.chmod(0o600)
        operations = self.stage.parent / "operations"
        operations.mkdir()
        CAPTURE.capture_hs5(hs5, operations / "hs5", self.home.stat().st_dev, owner=os.getuid())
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
        for path, expected in hs5_files.items():
            self.assertEqual((restore / "operations/hs5" / path.relative_to(hs5)).read_text(), expected)
        self.assertEqual((engineering / ".codex/sessions/unused").read_text(), "synthetic durable session")
        replay = self.root / "replay"
        replay.mkdir()
        self.git(replay, "apply", "--binary", str(restore / "operations/hs5" /
                                                 attempt.name / "candidate.patch"))
        self.assertEqual((replay / input_name).read_bytes(), input_data)

    def test_hs5_capture_rejects_symlink(self):
        source = self.root / ".holy-hs5"
        source.mkdir(mode=0o700)
        (source / "ledger.json").symlink_to(self.root / ".holy-backup-credentials/restic-password")
        with self.assertRaisesRegex(ValueError, "Invalid protected HS5"):
            CAPTURE.capture_hs5(source, self.root / "staged-hs5", source.stat().st_dev,
                                owner=os.getuid())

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
