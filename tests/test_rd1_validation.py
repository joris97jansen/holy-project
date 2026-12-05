import copy
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import rd1_tools as tools
import validate as validation


ROOT = Path(__file__).resolve().parents[1]


class SourceContracts(unittest.TestCase):
    def setUp(self):
        self.example = tools.load_json((ROOT / 'examples/desired.example.json').read_bytes())
        self.schema = tools.load_json((ROOT / 'schemas/desired-v1.schema.json').read_bytes())

    def test_valid_desired_capacity_tiers_and_boundaries(self):
        self.assertEqual(self.example['cloud']['server_type'], 'cx33')
        self.assertEqual(self.example['cloud']['data_volume_gb'], 100)
        for server_type in ('cx33', 'cx43', 'cx53'):
            for size in (10, 100, 10_000):
                self.example['cloud'].update(server_type=server_type, data_volume_gb=size)
                validation.check_desired(self.schema, self.example)
        self.assertEqual({'cx33', 'cx43', 'cx53'}, set(self.schema['properties']['cloud']['properties']['server_type']['enum']))

    def test_desired_rejects_incompatible_platform_sizes_tiers_and_fields(self):
        for key, value in [('architecture', 'arm64'), ('server_type', 'cx23'), ('server_type', 'ccx33'),
                           ('data_volume_gb', 9), ('data_volume_gb', 10_001), ('data_volume_gb', 100.0),
                           ('data_volume_gb', True), ('data_volume_gb', '100'), ('token', 'synthetic input')]:
            invalid = copy.deepcopy(self.example)
            invalid['cloud'][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(tools.ToolError):
                validation.check_desired(self.schema, invalid)
        del self.example['cloud']['data_volume_gb']
        with self.assertRaises(tools.ToolError):
            validation.check_desired(self.schema, self.example)

    def test_desired_rejects_duplicate_keys_and_remote_schema_references(self):
        with self.assertRaisesRegex(tools.ToolError, 'duplicate JSON key'):
            tools.load_json('{"schema_version":1,"schema_version":1}')
        self.schema['properties']['local']['$ref'] = 'https://example.invalid/schema'
        with self.assertRaisesRegex(tools.ToolError, 'schema reference forbidden'):
            validation.check_desired(self.schema, self.example)

    def test_each_actual_guard_passes_exact_shape(self):
        for name in validation.GUARDS:
            validation.check_guard(name, (ROOT / name).read_bytes())
        validation.check_bootstrap((ROOT / 'bootstrap.sh').read_bytes())

    def test_extended_and_nonlocal_guards_fail_before_ansible(self):
        original = (ROOT / 'cloud.yml').read_bytes()
        for value in (original + b'    - ansible.builtin.debug: {msg: extra}\n',
                      original.replace(b'hosts: localhost', b'hosts: all'),
                      original.replace(b'gather_facts: false', b'gather_facts: true'),
                      original.replace(b'  hosts:', b'  vars_files: [real.yml]\n  hosts:'),
                      original.replace(b'  hosts:', b'  hosts: all\n  hosts:'),
                      original.replace(b'localhost', b'"{{ supplied_target }}"')):
            with patch.object(subprocess, 'run', side_effect=AssertionError('unexpected process execution')):
                with self.assertRaises(tools.ToolError):
                    validation.check_guard('cloud.yml', value)
        with self.assertRaises(tools.ToolError):
            validation.check_bootstrap(b'#!/bin/sh\nexit 0\n')

    def test_workflow_requires_immutable_checkout_minimal_event_and_permissions(self):
        raw = (ROOT / validation.WORKFLOW).read_bytes()
        validation.check_workflow(raw)
        for original, replacement in [(b'contents: read', b'contents: write'),
                                      (b'contents: read', b'contents: read\n  id-token: write'),
                                      (b'pull_request:', b'pull_request_target:'),
                                      (b'persist-credentials: false', b'persist-credentials: true'),
                                      (validation.CHECKOUT.encode(), b'actions/checkout@v7'),
                                      (b'ubuntu-24.04', b'self-hosted')]:
            with self.assertRaises(tools.ToolError):
                validation.check_workflow(raw.replace(original, replacement))

    def assert_rejected_workflow_body(self, index, change):
        workflow = validation.strict_yaml((ROOT / validation.WORKFLOW).read_bytes())
        step = workflow['jobs']['rd1']['steps'][index]
        original = step['run']
        step['run'] = change(original)
        self.assertNotEqual(step['run'], original)
        with self.assertRaisesRegex(tools.ToolError, 'unexpected workflow execution policy'):
            validation.check_workflow(yaml.safe_dump(workflow, sort_keys=False).encode())

    def test_workflow_rejects_comments_and_successful_noops_instead_of_commands(self):
        for index in (1, 2):
            with self.subTest(step=index, mutation='commented'):
                self.assert_rejected_workflow_body(index, lambda body: 'true\n' + ''.join(
                    '# ' + line + '\n' for line in body.splitlines()))
            with self.subTest(step=index, mutation='no-op'):
                self.assert_rejected_workflow_body(index, lambda _body: 'true\n')

    def test_workflow_rejects_unexpected_commands_before_acquisition_or_isolation(self):
        for index in (1, 2):
            self.assert_rejected_workflow_body(index, lambda body: "printf '%s\\n' fixture\n" + body)

    def test_workflow_rejects_weakened_privileges_network_and_read_only_mounts(self):
        changes = (
            ('/usr/bin/setpriv --no-new-privs ', ''),
            ('--userspec="$uid:$gid" --groups="$gid" ', ''),
            ('--mount --net --pid', '--mount --pid'),
            ('remount,bind,ro "$jail/source"', 'remount,bind,rw "$jail/source"'),
            ('remount,bind,ro "$jail/tools"', 'remount,bind,rw "$jail/tools"'),
        )
        for original, replacement in changes:
            with self.subTest(requirement=original):
                self.assert_rejected_workflow_body(2, lambda body: body.replace(original, replacement, 1))

    def test_workflow_rejects_missing_installer_validation_or_failure_propagation(self):
        for mandatory in ('rd1_tools.py install', 'scripts/validate.py suite'):
            self.assert_rejected_workflow_body(2, lambda body: ''.join(
                line for line in body.splitlines(keepends=True) if mandatory not in line))
        self.assert_rejected_workflow_body(1, lambda body: body.replace('set -euo pipefail', 'set -uo pipefail'))
        self.assert_rejected_workflow_body(2, lambda body: body.replace('--commit "$commit"',
                                                                      '--commit "$commit" || true'))

    def test_precommit_hook_is_complete_index_mode(self):
        hook = yaml.safe_load((ROOT / '.pre-commit-config.yaml').read_bytes())['repos'][0]['hooks'][0]
        self.assertIs(hook['always_run'], True)
        self.assertIs(hook['pass_filenames'], False)
        self.assertEqual(hook['stages'], ['pre-commit'])
        self.assertIn('scripts/check_secrets.py --index', hook['entry'])


class ToolContracts(unittest.TestCase):
    def test_runtime_environment_omits_ambient_credentials_and_ansible_inputs(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
            'AWS_ACCESS_KEY_ID': 'fixture', 'SSH_AUTH_SOCK': 'fixture', 'HCLOUD_TOKEN': 'fixture',
            'ANSIBLE_INVENTORY': 'fixture', 'ANSIBLE_VAULT_PASSWORD_FILE': 'fixture', 'HTTPS_PROXY': 'fixture',
        }):
            env = tools.environment(folder)
        for name in ('AWS_ACCESS_KEY_ID', 'SSH_AUTH_SOCK', 'HCLOUD_TOKEN', 'ANSIBLE_INVENTORY',
                     'ANSIBLE_VAULT_PASSWORD_FILE', 'HTTPS_PROXY'):
            self.assertNotIn(name, env)
        self.assertNotEqual(env['HOME'], os.environ['HOME'])

    def test_manifest_and_both_locks_validate(self):
        manifest = tools.manifest()
        self.assertEqual(manifest['python_version'], '3.13.18')
        for key in ('macos-arm64', 'linux-x86_64'):
            pins = tools.read_lock(tools.platform_lock(key))
            self.assertEqual(pins['ansible-core'][0], '2.22.1')
            self.assertNotIn('hcloud', pins)

    def test_missing_and_modified_artifacts_fail_digest_verification(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'fixture.tar.gz'
            data = b'trusted fixture'
            lock = {'filename': path.name, 'sha256': hashlib.sha256(data).hexdigest()}
            with self.assertRaises(tools.ToolError):
                tools.verify_archive(path.parent, lock)
            path.write_bytes(data)
            self.assertEqual(tools.verify_archive(path.parent, lock), path)
            path.write_bytes(data + b'changed')
            with self.assertRaisesRegex(tools.ToolError, 'artifact digest mismatch'):
                tools.verify_archive(path.parent, lock)

    def test_extraction_rejects_escape_links_special_files_and_link_parents(self):
        regular = tarfile.TarInfo('python/bin/python3.13')
        cases = []
        for name in ('../outside', '/absolute', 'python/../../../outside', 'python\\escape'):
            cases.append([tarfile.TarInfo(name)])
        for kind, target in [(tarfile.SYMTYPE, '../../outside'), (tarfile.LNKTYPE, regular.name),
                             (tarfile.FIFOTYPE, ''), (tarfile.CHRTYPE, '')]:
            entry = tarfile.TarInfo('python/entry')
            entry.type, entry.linkname = kind, target
            cases.append([regular, entry])
        link = tarfile.TarInfo('python/bin/link')
        link.type, link.linkname = tarfile.SYMTYPE, 'python3.13'
        cases.extend([[regular, regular], [regular, link, tarfile.TarInfo('python/bin/link/child')]])
        for entries in cases:
            with self.subTest(entries=len(entries)), self.assertRaises(tools.ToolError):
                self.archive_members(entries)
        self.assertEqual(set(self.archive_members([regular, link])), {regular.name, link.name})

    def archive_members(self, entries):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for entry in entries:
                archive.addfile(entry)
        buffer.seek(0)
        with tarfile.open(fileobj=buffer, mode='r') as archive:
            return tools.safe_members(archive, 'python', allow_symlinks=True)

    def test_checked_preserves_unexpected_status_without_echoing_child_content(self):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(subprocess.CalledProcessError) as raised:
                validation.checked('expected-failure-fixture', ['/bin/sh', '-c', 'exit 47'],
                                   tools.environment(folder), folder)
        self.assertEqual(raised.exception.returncode, 47)
        self.assertIn('status 47 (expected 0)', output.getvalue())


class MandatoryTestContracts(unittest.TestCase):
    class Fixture(unittest.TestCase):
        def test_clean(self):
            pass

        @unittest.skip('private fixture reason')
        def test_skip(self):
            pass

        def test_failure(self):
            for value in (1, 2):
                with self.subTest(value=value):
                    self.fail('private fixture reason')

        def test_error(self):
            raise RuntimeError('private fixture reason')

        @unittest.expectedFailure
        def test_expected(self):
            self.fail('private fixture reason')

        @unittest.expectedFailure
        def test_unexpected_success(self):
            pass

    def results(self, cases, required=None):
        tests = [self.Fixture(name) for name in cases]
        if required is None:
            required = frozenset(test.id() for test in tests)
        report = validation.collect_test_report(unittest.TestSuite(tests), required)
        raw = json.dumps(report).encode()
        self.assertFalse(b'private fixture reason' in raw)
        return validation.evaluate_test_report(raw, required)

    def test_all_discovered_and_executed_cases_pass(self):
        counts, _, accepted = self.results(['test_clean'])
        self.assertTrue(accepted)
        self.assertEqual((counts['discovered'], counts['executed'], counts['passed']), (1, 1, 1))

    def test_mandatory_skip_is_counted_separately_and_rejected(self):
        counts, _, accepted = self.results(['test_clean', 'test_skip'])
        self.assertFalse(accepted)
        self.assertEqual((counts['discovered'], counts['executed'], counts['passed'], counts['skipped']), (2, 2, 1, 1))

    def test_empty_and_incomplete_suites_are_rejected(self):
        required = frozenset(self.Fixture(name).id() for name in ('test_clean', 'test_skip'))
        for cases in ([], ['test_clean']):
            counts, _, accepted = self.results(cases, required)
            self.assertFalse(accepted)
            self.assertEqual(counts['discovered'], len(cases))
            self.assertEqual(counts['executed'], 0)
        _, _, accepted = self.results([])
        self.assertFalse(accepted)

    def test_failing_subtests_count_as_one_failed_case(self):
        counts, _, accepted = self.results(['test_clean', 'test_failure'])
        self.assertFalse(accepted)
        self.assertEqual((counts['executed'], counts['passed'], counts['failed']), (2, 1, 1))

    def test_error_and_expected_outcomes_are_not_passes(self):
        counts, _, accepted = self.results(['test_error', 'test_expected', 'test_unexpected_success'])
        self.assertFalse(accepted)
        self.assertEqual(counts['passed'], 0)
        self.assertEqual((counts['errored'], counts['expected_failure'], counts['unexpected_success']), (1, 1, 1))

    def test_class_fixture_error_prevents_execution_and_qualification(self):
        class FixtureUnavailable(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                raise RuntimeError('private fixture reason')

            def test_clean(self):
                pass

        test = FixtureUnavailable('test_clean')
        required = {test.id()}
        report = validation.collect_test_report(unittest.TestSuite([test]), required)
        counts, _, accepted = validation.evaluate_test_report(json.dumps(report), required)
        self.assertFalse(accepted)
        self.assertEqual((counts['discovered'], counts['executed'], counts['passed'], counts['fixture_errored']),
                         (1, 0, 0, 1))

    def test_malformed_incomplete_and_duplicate_reports_fail_closed(self):
        name = self.Fixture('test_clean').id()
        valid = {'discovered': [name], 'started': 1, 'cases': [[name, 'passed']], 'fixtures': []}
        for mutation in ({'started': 2}, {'started': True}, {'cases': [[name, None]]},
                         {'discovered': [name, name]}, {'cases': [['unexpected', 'passed']]},
                         {'started': 2, 'cases': [[name, 'passed'], [name, 'passed']]}):
            with self.assertRaises(tools.ToolError):
                validation.evaluate_test_report(json.dumps({**valid, **mutation}), {name})
        with self.assertRaises(ValueError):
            validation.evaluate_test_report('{', {name})
        with self.assertRaises(tools.ToolError):
            validation.evaluate_test_report('{"discovered": []}', {name})

    def test_runner_rejects_skipped_receipt_even_if_child_returns_zero(self):
        tests = [self.Fixture(name) for name in ('test_clean', 'test_skip')]
        required = frozenset(test.id() for test in tests)
        report = validation.collect_test_report(unittest.TestSuite(tests), required)
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as output:
            (Path(folder) / 'test-results.json').write_text(json.dumps(report))
            with patch.object(validation, 'MANDATORY_TESTS', required), \
                    patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)):
                with self.assertRaisesRegex(tools.ToolError, 'mandatory test suite did not pass in full'):
                    validation.run_mandatory_tests({}, Path(folder))
        self.assertIn('passed=1', output.getvalue())
        self.assertIn('skipped=1', output.getvalue())

    def test_runner_preserves_child_failure_without_unredacted_output(self):
        fixture_output = b'private fixture reason'
        result = subprocess.CompletedProcess([], 47, stdout=fixture_output, stderr=fixture_output)
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as output:
            with patch.object(subprocess, 'run', return_value=result) as process:
                with self.assertRaises(subprocess.CalledProcessError) as raised:
                    validation.run_mandatory_tests({}, Path(folder))
        self.assertEqual(raised.exception.returncode, 47)
        self.assertEqual(process.call_args.kwargs['stdout'], subprocess.DEVNULL)
        self.assertEqual(process.call_args.kwargs['stderr'], subprocess.DEVNULL)
        self.assertNotIn(fixture_output.decode(), output.getvalue())
