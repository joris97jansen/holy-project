#!/usr/bin/env python3
"""Exercise the production capture and an isolated Restic restore."""

from hashlib import sha256
import json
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
TRACKED = Path("crates/net/recovery.rs")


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
        self.write(self.primary, TRACKED, "original source\n")
        self.git(self.primary, "add", ".")
        self.git(self.primary, "commit", "-m", "TLS fixtures")
        self.git(self.primary, "worktree", "add", "-b", "fixture", str(self.worktree))
        self.write(self.worktree, TRACKED, "staged source\n")
        self.git(self.worktree, "add", str(TRACKED))
        self.write(self.worktree, TRACKED, "unstaged source\n")
        self.policy = {"checkout": self.primary.name, "fixtures": {
            str(path): sha256((self.primary / path).read_bytes()).hexdigest() for path in (CERT, KEY, CA)
        }}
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

    def capture(self, filter_path=ROOT / "playbooks/files/backup-filter"):
        self.stage.mkdir(parents=True)
        policy = self.root / "fixture-policy.json"
        policy.write_text(json.dumps(self.policy))
        return subprocess.run(
            [sys.executable, ROOT / "scripts/backup-capture.py", self.home, self.stage,
             filter_path, pwd.getpwuid(os.getuid()).pw_name, policy],
            env=self.env, capture_output=True, text=True,
        )

    def test_configured_checkout_cannot_disappear_in_capture(self):
        for relative in ("checkouts/status-reporter", "checkouts/secrets/status-reporter"):
            with self.subTest(relative=relative):
                self.home = self.root / "isolated-home"
                checkout = self.home / relative
                checkout.mkdir(parents=True)
                self.git(checkout, "init", "-b", "main")
                self.write(checkout, "source.py", "print('fixture')\n")
                self.git(checkout, "add", "source.py")
                self.policy = {"checkout": relative, "fixtures": {}}
                result = self.capture()
                if "secrets" in Path(relative).parts:
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertIn("Configured checkout", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue((self.stage / relative / "source.py").is_file())
                    self.assertTrue((self.stage / relative / ".git/HEAD").is_file())
                shutil.rmtree(self.stage.parent)
                shutil.rmtree(self.home)

    def test_pre_checkout_state_remains_capturable(self):
        self.home = self.root / "empty-home"
        self.home.mkdir()
        self.policy = {"checkout": "checkouts/empty", "fixtures": {}}
        result = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        shutil.rmtree(self.stage.parent)
        (self.home / self.policy["checkout"]).mkdir(parents=True)
        result = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_configured_checkout_missing_git_metadata_fails(self):
        alternate = self.root / "filter"
        alternate.write_text(f"- /{self.primary.name}/.git/HEAD\n"
                             + (ROOT / "playbooks/files/backup-filter").read_text())
        result = self.capture(alternate)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("Configured checkout", result.stderr)

    def test_capture_rejects_missing_active_loose_ref(self):
        self.git(self.primary, "switch", "-c", "secrets/active")
        original = self.git(self.primary, "rev-parse", "--verify", "HEAD")
        result = self.capture()
        copied = self.stage / self.primary.name
        self.assertTrue((copied / ".git/HEAD").is_file())
        self.assertNotEqual(
            subprocess.run(["git", "-C", copied, "rev-parse", "--verify", "HEAD"],
                           env=self.env, capture_output=True).returncode,
            0,
        )
        self.assertEqual(self.git(self.primary, "rev-parse", "--verify", "HEAD"), original)
        self.assertNotEqual(result.returncode, 0, "capture accepted a staged HEAD that cannot resolve")
        self.assertIn("Git revision metadata", result.stderr)

    def test_capture_rejects_stale_packed_ref_for_linked_worktree(self):
        self.git(self.worktree, "branch", "-m", "secrets/active")
        packed = self.git(self.worktree, "rev-parse", "--verify", "HEAD")
        self.git(self.primary, "pack-refs", "--all", "--prune")
        self.git(self.worktree, "commit", "-m", "synthetic advance")
        original = self.git(self.worktree, "rev-parse", "--verify", "HEAD")
        self.assertNotEqual(original, packed)
        result = self.capture()
        # Pin both metadata roots to staging, so Git cannot follow the copied
        # worktree's absolute .git pointer back to the original checkout.
        original_dir = Path(os.fsdecode(self.git(self.worktree, "rev-parse", "--absolute-git-dir").strip()))
        staged_env = self.env | {
            "GIT_DIR": str(self.stage / original_dir.relative_to(self.home)),
            "GIT_COMMON_DIR": str(self.stage / self.primary.name / ".git"),
        }
        copied = subprocess.check_output(
            ["git", "-C", self.stage / self.worktree.name, "rev-parse", "--verify", "HEAD"],
            env=staged_env,
        )
        self.assertEqual(copied, packed)
        self.assertNotEqual(result.returncode, 0, "capture accepted an older staged HEAD")
        self.assertIn("Git revision metadata", result.stderr)

    def test_capture_preserves_detached_and_packed_heads(self):
        self.git(self.worktree, "switch", "--detach")
        self.git(self.primary, "pack-refs", "--all", "--prune")
        first = self.git(self.primary, "rev-parse", "HEAD")
        detached = self.git(self.worktree, "rev-parse", "HEAD")
        result = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git(self.stage / self.primary.name, "rev-parse", "HEAD"), first)
        original_dir = Path(os.fsdecode(self.git(self.worktree, "rev-parse", "--absolute-git-dir").strip()))
        self.assertEqual((self.stage / original_dir.relative_to(self.home) / "HEAD").read_bytes(), detached)

    def test_capture_preserves_reftable_revision_when_supported(self):
        checkout = self.home / "reftable-fixture"
        checkout.mkdir()
        initialized = subprocess.run(
            ["git", "-C", checkout, "init", "-b", "main", "--ref-format=reftable"],
            env=self.env, capture_output=True, text=True,
        )
        if initialized.returncode and "unknown option" in initialized.stderr:
            self.skipTest("installed Git does not support reftable")
        self.assertEqual(initialized.returncode, 0, initialized.stderr)
        self.git(checkout, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--allow-empty", "-m", "reftable revision")
        expected = self.git(checkout, "rev-parse", "--verify", "HEAD")
        result = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git(self.stage / checkout.name, "rev-parse", "--verify", "HEAD"), expected)

    def test_exact_restore(self):
        self.write(self.home, ".codex/sessions/unused", "synthetic durable session")
        input_name = "reproduction.pem"
        input_data = b"\x00\xffapproved reproduction fixture\n"
        (self.worktree / input_name).write_bytes(input_data)
        self.write(self.primary, ".git/info/exclude", input_name + "\n")
        expected_diffs = [self.git(self.worktree, "diff", "--binary", "--full-index", *args) for args in (("--cached",), ())]
        expected_files = {path: (self.worktree / path).read_bytes() for path in (CERT, KEY, CA, SOURCE, TRACKED)}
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

    def test_changed_public_fixture_fails_closed(self):
        self.write(self.worktree, KEY, "synthetic unapproved bytes")
        result = self.capture()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(KEY), result.stderr)
        self.assertFalse((self.stage / self.worktree.name / KEY).exists())

    def test_symlink_public_fixture_fails_closed(self):
        (self.worktree / CERT).unlink()
        (self.worktree / CERT).symlink_to(self.primary / CERT)
        result = self.capture()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(CERT), result.stderr)
        self.assertFalse((self.stage / self.worktree.name / CERT).is_symlink())

    def test_other_repository_cannot_inherit_approval(self):
        unrelated = self.home / "unrelated"
        unrelated.mkdir()
        self.git(unrelated, "init", "-b", "main")
        self.write(unrelated, KEY, (self.primary / KEY).read_text())
        self.git(unrelated, "add", str(KEY))
        result = self.capture()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"unrelated/{KEY}", result.stderr)
        self.assertFalse((self.stage / "unrelated" / KEY).exists())

    def test_approval_cannot_override_credential_directory_filter(self):
        for protected in (".aws/example.pem", "fixtures/id_ed25519.pem", "fixtures/.env.example.pem"):
            self.write(self.worktree, protected, "synthetic bytes")
            self.git(self.worktree, "add", "-f", protected)
            self.policy["fixtures"][protected] = sha256((self.worktree / protected).read_bytes()).hexdigest()
        result = self.capture()
        self.assertNotEqual(result.returncode, 0)
        for protected in self.policy["fixtures"].keys() - {str(path) for path in (CERT, KEY, CA)}:
            self.assertFalse((self.stage / self.worktree.name / protected).exists())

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
