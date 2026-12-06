import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import check_secrets as policy


VAULT = policy.VAULT_HEADER + b'0123456789abcdef\n'
PRIVATE_KEY = b'-----BEGIN OPENSSH ' + b'PRIVATE KEY-----\nfixture\n'
TOKEN = b'gh' + b'p_' + b'0' * 36


class SecretRules(unittest.TestCase):
    path = '.ssh/id_rsa_local'

    def setUp(self):
        self.historical = {self.path: hashlib.sha256(VAULT).hexdigest()}

    def test_exact_historical_exception_and_valid_documentation(self):
        policy.scan({self.path: policy.Entry('100644', VAULT),
                     'docs/valid.md': policy.Entry('100644', b'Use OPENAI_API_KEY and device public keys.\n'),
                     'example.json': policy.Entry('100644', b'{"project":"holy-project"}\n')}, self.historical)

    def test_modified_malformed_moved_missing_and_mode_changed_historical(self):
        for entries in ({}, {'other': policy.Entry('100644', VAULT)},
                        {self.path: policy.Entry('100644', VAULT + b'00')},
                        {self.path: policy.Entry('100644', b'wrong header')},
                        {self.path: policy.Entry('100755', VAULT)}):
            with self.subTest(entries=len(entries)), self.assertRaisesRegex(policy.CheckError, 'historical-credential-changed'):
                policy.scan(entries, self.historical)

    def test_vault_files_and_inline_ciphertext_are_not_generally_allowed(self):
        for data in (VAULT, b'secret: !vau' + b'lt |\n  encoded\n'):
            with self.assertRaisesRegex(policy.CheckError, 'new-vault-content'):
                policy.scan({'misc/file': policy.Entry('100644', data)}, {})

    def test_recognized_key_and_tokens_outside_conventional_paths(self):
        for data in (PRIVATE_KEY, TOKEN, b'HCLOUD_TOKEN=' + b'Z' * 64, b'export HCLOUD_TOKEN=' + b'Z' * 64,
                     b'{"hcloud_token":"' + b'Z' * 64 + b'"}'):
            with self.assertRaisesRegex(policy.CheckError, 'recognized-secret'):
                policy.scan({'misc/file': policy.Entry('100644', data)}, {})
        with self.assertRaisesRegex(policy.CheckError, 'forbidden-credential-path'):
            policy.scan({'private/something.key': policy.Entry('100644', b'opaque')}, {})

    def test_diagnostics_redact_file_names_and_matched_material(self):
        with self.assertRaises(policy.CheckError) as raised:
            policy.scan({TOKEN.decode(): policy.Entry('100644', PRIVATE_KEY)}, {})
        error = str(raised.exception).encode()
        self.assertFalse(TOKEN in error or PRIVATE_KEY in error)
        self.assertIn(b'path-sha256=', error)

    def test_invalid_cli_arguments_are_redacted(self):
        command = [sys.executable, '-I', '-B', str(Path(policy.__file__)), '--index', TOKEN.decode()]
        result = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(TOKEN in result.stderr)
        self.assertIn(b'invalid-arguments', result.stderr)

    def test_rejects_case_aliases_and_ambiguous_names(self):
        for paths in (['a/x', 'A/y'], ['nested/../escape'], ['a/.Git/config'], ['a/line\nbreak']):
            with self.assertRaises(policy.CheckError):
                policy.names(paths)


class GitByteSources(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix='rd1-fixture-')
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.repo = self.base / 'source'
        self.repo.mkdir()
        self.env = {'HOME': str(self.base), 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                    'GIT_AUTHOR_NAME': 'RD1 fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
                    'GIT_COMMITTER_NAME': 'RD1 fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid'}
        self.git('init', '-q', '--template=')
        self.write('tracked.txt', b'clean\n')
        self.git('add', 'tracked.txt')
        self.git('commit', '-qm', 'fixture')
        self.commit = self.git('rev-parse', 'HEAD').strip().decode()

    def git(self, *args, extra=None):
        return subprocess.check_output([policy.GIT, *args], cwd=self.repo, env={**self.env, **(extra or {})},
                                       stderr=subprocess.DEVNULL)

    def write(self, name, data):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def collect(self, mode, commit=None):
        with tempfile.TemporaryDirectory(dir=self.base) as view:
            return policy.GitView(self.repo, view, honor_index=(mode == 'index')).collect(mode, commit)

    def test_index_finds_secret_with_clean_worktree(self):
        self.write('tracked.txt', TOKEN)
        self.git('add', 'tracked.txt')
        self.write('tracked.txt', b'clean\n')
        index, _ = self.collect('index')
        with self.assertRaisesRegex(policy.CheckError, 'recognized-secret'):
            policy.scan(index, {})

    def assert_rejected_across_git_views(self, path, data, rule, sensitive):
        def rejected(entries):
            with self.assertRaises(policy.CheckError) as raised:
                policy.scan(entries, {})
            message = str(raised.exception)
            self.assertEqual(raised.exception.status, 1)
            self.assertEqual(message, rule + ' path-sha256=' + policy.sha(os.fsencode(path)))
            self.assertFalse(sensitive in message.encode())

        self.write(path, data)
        index, candidate = self.collect('candidate')
        policy.scan(index, {})
        rejected(candidate)

        self.git('add', '--', path)
        (self.repo / path).unlink()
        index, _ = self.collect('index')
        rejected(index)

        self.git('commit', '-qm', 'negative fixture')
        commit = self.git('rev-parse', 'HEAD').strip().decode()
        _, tree = self.collect('commit', commit)
        rejected(tree)
        _, clean_tree = self.collect('commit', self.commit)
        policy.scan(clean_tree, {})

    def test_service_token_in_filename_across_git_views(self):
        self.assert_rejected_across_git_views('out_prefix_' + TOKEN.decode() + '.txt', b'ordinary text\n',
                                              'recognized-secret-in-path', TOKEN)

    def test_service_token_in_directory_across_git_views(self):
        self.assert_rejected_across_git_views('out_prefix_' + TOKEN.decode() + '/report.txt', b'ordinary text\n',
                                              'recognized-secret-in-path', TOKEN)

    def test_vault_in_json_string_across_git_views(self):
        document = json.dumps({'fixture': VAULT.decode()}).encode()
        self.assert_rejected_across_git_views('document.json', document, 'new-vault-content', policy.VAULT_MARKER)

    def test_vault_in_quoted_yaml_across_git_views(self):
        document = ('fixture: ' + json.dumps(VAULT.decode()) + '\n').encode()
        self.assert_rejected_across_git_views('document.yml', document, 'new-vault-content', policy.VAULT_MARKER)

    def test_candidate_checks_unstaged_and_nonignored_untracked_bytes(self):
        self.write('tracked.txt', TOKEN)
        self.write('other/extra', PRIVATE_KEY)
        self.write('.git/info/exclude', b'local-only\n')
        self.write('local-only', TOKEN)
        index, files = self.collect('candidate')
        policy.scan(index, {})
        self.assertEqual({'tracked.txt', 'other/extra'}, files.keys())
        for path, entry in files.items():
            with self.assertRaisesRegex(policy.CheckError, 'recognized-secret'):
                policy.scan({path: entry}, {})

    def test_candidate_reports_removals(self):
        (self.repo / 'tracked.txt').unlink()
        index, files = self.collect('candidate')
        self.assertIn('tracked.txt', index)
        self.assertNotIn('tracked.txt', files)

    def test_committed_tree_ignores_index_worktree_replaces_and_ambient_git(self):
        self.write('tracked.txt', TOKEN)
        self.git('add', 'tracked.txt')
        self.git('commit', '-qm', 'unsafe fixture')
        replacement = self.git('rev-parse', 'HEAD').strip().decode()
        self.git('replace', self.commit, replacement)
        with patch.dict(os.environ, {'GIT_DIR': '/nowhere', 'GIT_OBJECT_DIRECTORY': '/nowhere',
                                     'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.fsmonitor',
                                     'GIT_CONFIG_VALUE_0': '/nowhere'}):
            _, files = self.collect('commit', self.commit)
        self.assertEqual(files['tracked.txt'].data, b'clean\n')
        with self.assertRaisesRegex(policy.CheckError, 'invalid-commit'):
            self.collect('commit', 'HEAD')

    def test_pre_commit_honors_the_legitimate_effective_index(self):
        effective = self.repo / '.git' / 'next-index-fixture.lock'
        shutil.copyfile(self.repo / '.git/index', effective)
        self.write('tracked.txt', TOKEN)
        self.git('add', 'tracked.txt', extra={'GIT_INDEX_FILE': str(effective)})
        with patch.dict(os.environ, {'GIT_INDEX_FILE': str(effective)}):
            index, _ = self.collect('index')
            local_index, _ = self.collect('candidate')
        with self.assertRaisesRegex(policy.CheckError, 'recognized-secret'):
            policy.scan(index, {})
        policy.scan(local_index, {})
        with patch.dict(os.environ, {'GIT_INDEX_FILE': str(self.base / 'unrelated/index')}):
            with self.assertRaisesRegex(policy.CheckError, 'unsupported-effective-index'):
                self.collect('index')

    def test_index_rejects_intent_to_add_assume_unchanged_and_sparse_flags(self):
        self.write('new.txt', b'new\n')
        self.git('add', '-N', 'new.txt')
        with self.assertRaisesRegex(policy.CheckError, 'intent-to-add'):
            self.collect('index')
        self.git('add', 'new.txt')
        for flag, unset in [('--assume-unchanged', '--no-assume-unchanged'),
                            ('--skip-worktree', '--no-skip-worktree')]:
            self.git('update-index', flag, 'tracked.txt')
            with self.assertRaisesRegex(policy.CheckError, 'unsupported-index-flags'):
                self.collect('index')
            self.git('update-index', unset, 'tracked.txt')

    def test_local_git_configuration_cannot_start_helpers_or_hide_files(self):
        canary = self.base / 'called'
        helper = self.base / 'monitor'
        helper.write_text(f'#!/bin/sh\ntouch "{canary}"\n')
        helper.chmod(0o700)
        excludes = self.base / 'global-ignore'
        excludes.write_text('visible\n')
        self.write('visible', TOKEN)
        self.git('config', 'core.fsmonitor', str(helper))
        self.git('config', 'core.excludesFile', str(excludes))
        _, files = self.collect('candidate')
        self.assertIn('visible', files)
        self.assertFalse(canary.exists())

    def test_symlink_entry_and_nonregular_inputs_fail_closed(self):
        path = self.repo / 'link'
        path.symlink_to(self.base)
        with self.assertRaises(policy.CheckError):
            self.collect('candidate')
        self.git('add', 'link')
        with self.assertRaisesRegex(policy.CheckError, 'unsupported-git-entry'):
            self.collect('index')
        os.mkfifo(self.repo / 'fifo')
        with self.assertRaisesRegex(policy.CheckError, 'unsupported-file'):
            policy.read_at(self.repo, 'fifo')

    def test_same_size_corrupt_blob_is_not_attributed_to_the_commit(self):
        oid = self.git('rev-parse', 'HEAD:tracked.txt').strip().decode()
        object_path = f'.git/objects/{oid[:2]}/{oid[2:]}'
        (self.repo / object_path).unlink()
        self.write(object_path, zlib.compress(b'blob 6\0other\n'))
        with self.assertRaisesRegex(policy.CheckError, 'git-blob-identity-mismatch'):
            self.collect('commit', self.commit)

    def test_object_alternates_and_corrupt_index_are_rejected(self):
        self.write('.git/objects/info/alternates', b'/outside\n')
        with self.assertRaisesRegex(policy.CheckError, 'unsupported-object-alternates'):
            self.collect('commit', self.commit)
        (self.repo / '.git/objects/info/alternates').unlink()
        self.write('.git/index', b'invalid-index-bytes')
        with self.assertRaisesRegex(policy.CheckError, 'git-observation-failed'):
            self.collect('index')
