"""Validate RD1 from a frozen, credential-independent source projection."""

import argparse
import errno
import importlib.metadata
import json
import multiprocessing
import os
from pathlib import Path
import pwd
import re
import selectors
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
# Python isolated mode deliberately omits the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_secrets as secrets
import rd1_tools as tools


ROOT = Path(__file__).resolve().parents[1]
GUARDS = ('local.yml', 'cloud.yml', 'server.yml')
WORKFLOW = '.github/workflows/validate.yml'
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
ACQUIRE_BODY_SHA256 = 'fd09e2b60299db7c5ca930994014088266d8ec18b15d6ef7f4559622cef1754b'
ISOLATED_BODY_SHA256 = 'f793b4871cb7e61790c240a3c54c3ee699ad22fd84240d5faae42fd8c410af7f'
SSH_WORKFLOW = '.github/workflows/ssh-qualification.yml'
SSH_ACQUIRE_BODY_SHA256 = '27003aa57c727c71d97651966d13c1b1b47a8320236b756062fca54ff1f3dc47'
SSH_QUALIFY_BODY_SHA256 = '08a0eb6764a4448ed76ae004892e391ab21a75126ce883a691864add4cac5586'
RUNBOOK = 'docs/runbooks/offline-validation.md'
ANSIBLE_CFG = b'[defaults]\nhost_key_checking = True\nretry_files_enabled = False\ncollections_scan_sys_path = False\n'
YAML_FILES = ('.pre-commit-config.yaml', '.yamllint', WORKFLOW, SSH_WORKFLOW, *GUARDS)
INPUTS = (*YAML_FILES, 'bootstrap.sh', 'Makefile', 'README.md', 'docs/rd1-migration.md', 'docs/runbooks/README.md', RUNBOOK,
          'examples/desired.example.json', 'schemas/desired-v1.schema.json', 'toolchain/artifacts.json',
          'toolchain/requirements-controller.in', 'toolchain/requirements-controller-macos-arm64.lock',
          'toolchain/requirements-controller-linux-x86_64.lock', 'scripts/check_secrets.py', 'scripts/rd1_tools.py',
          'scripts/validate.py', 'tests/test_rd1_validation.py', 'tests/test_secret_policy.py', 'tests/fixtures/ansible.cfg',
          'policy/crypto-v1.json', 'schemas/crypto-v1.schema.json', 'docs/security-policy.md',
          'docs/runbooks/ssh-qualification.md', 'scripts/ssh_policy.py', 'scripts/qualify_ssh.py',
          'tests/test_rd9a_policy.py', 'toolchain/rd9a-noble-amd64.lock.json',
          'toolchain/rd9a-public-ca.pem')


def strict_yaml(raw):
    import yaml

    class UniqueLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
            tools.require(len(keys) == len(set(keys)), 'duplicate YAML key')
            return super().construct_mapping(node, deep=deep)

    for event in yaml.parse(raw):
        tools.require(not getattr(event, 'anchor', None) and not getattr(event, 'tag', None),
                      'explicit YAML anchor, alias or tag')
    return yaml.load(raw, Loader=UniqueLoader)


def guard_message(name):
    return f'{name} is retired during RD1. See {RUNBOOK}.'


def check_guard(name, raw):
    play = {
        'name': f'Guard retired {name.removesuffix(".yml")} infrastructure execution',
        'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
        'tasks': [{'name': 'Refuse deployment during RD1', 'ansible.builtin.fail': {'msg': guard_message(name)},
                   'tags': ['always']}],
    }
    actual = strict_yaml(raw)
    tools.require(actual == [play] and actual[0]['gather_facts'] is False, 'unsafe guard structure')


def check_bootstrap(raw):
    expected = f"#!/bin/sh\nprintf '%s\\n' '{guard_message('bootstrap.sh')}' >&2\nexit 64\n"
    tools.require(raw == expected.encode(), 'unsafe bootstrap structure')


def check_desired(schema, value):
    from jsonschema import Draft202012Validator, validators
    from referencing import Registry

    def no_references(node):
        if isinstance(node, dict):
            tools.require(not {'$ref', '$dynamicRef', '$recursiveRef'}.intersection(node), 'schema reference forbidden')
            for item in node.values():
                no_references(item)
        elif isinstance(node, list):
            for item in node:
                no_references(item)

    no_references(schema)
    tools.require(schema.get('$schema') == 'https://json-schema.org/draft/2020-12/schema', 'unexpected schema dialect')
    Draft202012Validator.check_schema(schema)
    integer = Draft202012Validator.TYPE_CHECKER.redefine('integer', lambda _checker, item: type(item) is int)
    validator = validators.extend(Draft202012Validator, type_checker=integer)
    tools.require(validator(schema, registry=Registry()).is_valid(value), 'desired infrastructure failed schema')


def check_workflow(raw):
    workflow = strict_yaml(raw)
    tools.require(isinstance(workflow, dict) and workflow.keys() == {'name', 'on', 'permissions', 'jobs'} and
                  workflow['name'] == 'RD1 offline validation' and
                  workflow['on'] == {'pull_request': None, 'push': {'branches': ['main']}} and
                  workflow['permissions'] == {'contents': 'read'} and workflow['jobs'].keys() == {'rd1'},
                  'unsafe workflow admission or permissions')
    job = workflow['jobs']['rd1']
    tools.require(job.keys() == {'runs-on', 'timeout-minutes', 'steps'} and job['runs-on'] == 'ubuntu-24.04' and
                  type(job['timeout-minutes']) is int and 0 < job['timeout-minutes'] <= 20,
                  'unexpected workflow runner or job keys')
    checkout, acquire, validate = job['steps']
    tools.require(checkout == {'name': 'Checkout tested commit', 'uses': CHECKOUT,
                               'with': {'persist-credentials': False}} and
                  checkout['with']['persist-credentials'] is False, 'unexpected checkout action')
    # Bind the literal, parsed run bodies (including their final newline) to the reviewed commands.
    for step, name, digest in (
        (acquire, 'Acquire locked public artifacts', ACQUIRE_BODY_SHA256),
        (validate, 'Validate in an isolated Ubuntu root', ISOLATED_BODY_SHA256),
    ):
        tools.require(step.keys() == {'name', 'run'} and step['name'] == name and isinstance(step['run'], str) and
                      secrets.sha(step['run'].encode('utf-8')) == digest, 'unexpected workflow execution policy')


def check_ssh_workflow(raw):
    workflow = strict_yaml(raw)
    tools.require(isinstance(workflow, dict) and set(workflow) == {'name', 'on', 'permissions', 'jobs'} and
                  workflow['name'] == 'RD9a SSH qualification' and
                  workflow['on'] == {'pull_request': None, 'push': {'branches': ['main']}} and
                  workflow['permissions'] == {'contents': 'read'} and
                  isinstance(workflow['jobs'], dict) and set(workflow['jobs']) == {'ssh'},
                  'unsafe SSH workflow admission or permissions')
    job = workflow['jobs']['ssh']
    tools.require(isinstance(job, dict) and set(job) == {'runs-on', 'timeout-minutes', 'steps'} and
                  job['runs-on'] == 'ubuntu-24.04' and type(job['timeout-minutes']) is int and
                  job['timeout-minutes'] == 20 and isinstance(job['steps'], list) and len(job['steps']) == 3,
                  'unexpected SSH workflow runner or job keys')
    checkout, acquire, qualify = job['steps']
    tools.require(checkout == {'name': 'Checkout tested commit', 'uses': CHECKOUT,
                               'with': {'persist-credentials': False}} and
                  checkout['with']['persist-credentials'] is False, 'unexpected SSH checkout action')
    for step, name, digest in (
        (acquire, 'Acquire locked SSH dependencies', SSH_ACQUIRE_BODY_SHA256),
        (qualify, 'Qualify SSH in private loopback', SSH_QUALIFY_BODY_SHA256),
    ):
        tools.require(isinstance(step, dict) and set(step) == {'name', 'run'} and step['name'] == name and
                      isinstance(step['run'], str) and secrets.sha(step['run'].encode('utf-8')) == digest,
                      'unexpected SSH workflow execution policy')


DIAGNOSTIC_LIMIT = 64 * 1024
ANSIBLE_MULTIPROCESSING_ERROR = b'Unable to use multiprocessing, this is normally caused by lack of access to /dev/shm: '
LINUX_SHM_BYTES = 64 * 1024 * 1024


def capture_command(command, env, cwd, timeout):
    deadline = time.monotonic() + timeout
    output = bytearray()
    truncated = False
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          start_new_session=True) as process, selectors.DefaultSelector() as selector:
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise subprocess.TimeoutExpired(command, timeout)
                chunk = os.read(process.stdout.fileno(), 8192)
                if not chunk:
                    break
                # Drain the entire pipe without retaining the excess or changing the child's status.
                room = DIAGNOSTIC_LIMIT - len(output)
                output.extend(chunk[:room])
                truncated |= len(chunk) > room
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    return status, bytes(output), truncated


def failure_diagnostic(output, truncated):
    if truncated:
        return 'unclassified subprocess failure (diagnostic capture capped)'
    _, marker, detail = output.partition(ANSIBLE_MULTIPROCESSING_ERROR)
    if marker:
        number = re.match(rb'\[Errno ([1-9][0-9]{0,2})\]', detail)
        suffix = f' (errno {int(number[1])})' if number else ''
        return 'multiprocessing initialization failed; shared-memory access may be unavailable' + suffix
    if b'[Errno 13] Permission denied' in output:
        return 'permission denied (errno 13)'
    return 'unclassified subprocess failure'


def checked(label, command, env, cwd, expected=0, message=None, *, timeout=180):
    status, output, truncated = capture_command(command, env, cwd, timeout)
    print(f'{label}: status {status} (expected {expected})', flush=True)
    if status != expected:
        print(f'{label}: {failure_diagnostic(output, truncated)}', flush=True)
        raise subprocess.CalledProcessError(status or 1, command)
    if message is not None:
        tools.require(not truncated and message.encode() in output, f'{label} did not emit the expected diagnostic')


TEST_OUTCOMES = ('passed', 'expected_failure', 'unexpected_success', 'skipped', 'failed', 'errored')
# Every listed case must be discovered and actually pass. Review additions with their tests.
MANDATORY_TESTS = frozenset('''
test_rd1_validation.CommandDiagnostics.test_deliberate_guard_needs_both_refusal_status_and_message
test_rd1_validation.CommandDiagnostics.test_oversized_output_is_drained_with_bounded_capture
test_rd1_validation.CommandDiagnostics.test_recognized_initialization_and_permission_errors_are_sanitized
test_rd1_validation.CommandDiagnostics.test_unclassified_malformed_diagnostic_withholds_bytes_and_preserves_status
test_rd1_validation.LinuxIPCContracts.test_effective_private_shm_mount_and_size
test_rd1_validation.LinuxIPCContracts.test_missing_or_weakened_shm_fails_before_queue_probe
test_rd1_validation.LinuxIPCContracts.test_queue_probe_completes_in_bounded_child
test_rd1_validation.MandatoryTestContracts.test_all_discovered_and_executed_cases_pass
test_rd1_validation.MandatoryTestContracts.test_class_fixture_error_prevents_execution_and_qualification
test_rd1_validation.MandatoryTestContracts.test_empty_and_incomplete_suites_are_rejected
test_rd1_validation.MandatoryTestContracts.test_error_and_expected_outcomes_are_not_passes
test_rd1_validation.MandatoryTestContracts.test_failing_subtests_count_as_one_failed_case
test_rd1_validation.MandatoryTestContracts.test_malformed_incomplete_and_duplicate_reports_fail_closed
test_rd1_validation.MandatoryTestContracts.test_mandatory_skip_is_counted_separately_and_rejected
test_rd1_validation.MandatoryTestContracts.test_runner_preserves_child_failure_without_unredacted_output
test_rd1_validation.MandatoryTestContracts.test_runner_rejects_skipped_receipt_even_if_child_returns_zero
test_rd1_validation.SourceContracts.test_desired_rejects_duplicate_keys_and_remote_schema_references
test_rd1_validation.SourceContracts.test_desired_rejects_incompatible_platform_sizes_tiers_and_fields
test_rd1_validation.SourceContracts.test_each_actual_guard_passes_exact_shape
test_rd1_validation.SourceContracts.test_extended_and_nonlocal_guards_fail_before_ansible
test_rd1_validation.SourceContracts.test_precommit_hook_is_complete_index_mode
test_rd1_validation.SourceContracts.test_valid_desired_capacity_tiers_and_boundaries
test_rd1_validation.SourceContracts.test_workflow_rejects_comments_and_successful_noops_instead_of_commands
test_rd1_validation.SourceContracts.test_workflow_rejects_missing_installer_validation_or_failure_propagation
test_rd1_validation.SourceContracts.test_workflow_rejects_unexpected_commands_before_acquisition_or_isolation
test_rd1_validation.SourceContracts.test_workflow_rejects_weakened_linux_ipc
test_rd1_validation.SourceContracts.test_workflow_rejects_weakened_privileges_network_and_read_only_mounts
test_rd1_validation.SourceContracts.test_workflow_requires_immutable_checkout_minimal_event_and_permissions
test_rd1_validation.ToolContracts.test_extraction_rejects_escape_links_special_files_and_link_parents
test_rd1_validation.ToolContracts.test_manifest_and_both_locks_validate
test_rd1_validation.ToolContracts.test_missing_and_modified_artifacts_fail_digest_verification
test_rd1_validation.ToolContracts.test_runtime_environment_omits_ambient_credentials_and_ansible_inputs
test_secret_policy.GitByteSources.test_candidate_checks_unstaged_and_nonignored_untracked_bytes
test_secret_policy.GitByteSources.test_candidate_reports_removals
test_secret_policy.GitByteSources.test_committed_tree_ignores_index_worktree_replaces_and_ambient_git
test_secret_policy.GitByteSources.test_index_finds_secret_with_clean_worktree
test_secret_policy.GitByteSources.test_index_rejects_intent_to_add_assume_unchanged_and_sparse_flags
test_secret_policy.GitByteSources.test_local_git_configuration_cannot_start_helpers_or_hide_files
test_secret_policy.GitByteSources.test_object_alternates_and_corrupt_index_are_rejected
test_secret_policy.GitByteSources.test_pre_commit_honors_the_legitimate_effective_index
test_secret_policy.GitByteSources.test_same_size_corrupt_blob_is_not_attributed_to_the_commit
test_secret_policy.GitByteSources.test_service_token_in_directory_across_git_views
test_secret_policy.GitByteSources.test_service_token_in_filename_across_git_views
test_secret_policy.GitByteSources.test_symlink_entry_and_nonregular_inputs_fail_closed
test_secret_policy.GitByteSources.test_vault_in_json_string_across_git_views
test_secret_policy.GitByteSources.test_vault_in_quoted_yaml_across_git_views
test_secret_policy.SecretRules.test_diagnostics_redact_file_names_and_matched_material
test_secret_policy.SecretRules.test_exact_historical_exception_and_valid_documentation
test_secret_policy.SecretRules.test_invalid_cli_arguments_are_redacted
test_secret_policy.SecretRules.test_modified_malformed_moved_missing_and_mode_changed_historical
test_secret_policy.SecretRules.test_recognized_key_and_tokens_outside_conventional_paths
test_secret_policy.SecretRules.test_rejects_case_aliases_and_ambiguous_names
test_secret_policy.SecretRules.test_vault_files_and_inline_ciphertext_are_not_generally_allowed
test_rd9a_policy.PolicyCases.test_initial_policy
test_rd9a_policy.PolicyCases.test_strict_json
test_rd9a_policy.PolicyCases.test_schema_shape_and_version
test_rd9a_policy.PolicyCases.test_authentication_invariants
test_rd9a_policy.PolicyCases.test_singleton_hybrid_kex
test_rd9a_policy.PolicyCases.test_cipher_and_signature_sets
test_rd9a_policy.PolicyCases.test_no_verification_or_forwarding_overrides
test_rd9a_policy.PolicyCases.test_policy_and_projection_identity
test_rd9a_policy.PolicyCases.test_workflow_identity
test_rd9a_policy.PolicyCases.test_lock_identity
test_rd9a_policy.PolicyCases.test_renderers_and_typed_inputs
test_rd9a_policy.PolicyCases.test_rejection_and_receipt_accounting
'''.split())


class MandatoryResult(unittest.TestResult):
    """Record one outcome per case, without collecting diagnostic text."""

    def __init__(self):
        super().__init__()
        self.active = None
        self.cases = []
        self.fixtures = []

    def startTest(self, test):
        super().startTest(test)
        self.active = [test.id(), None]

    def stopTest(self, test):
        self.cases.append(self.active)
        self.active = None
        super().stopTest(test)

    def record(self, outcome):
        if self.active is None:
            self.fixtures.append(outcome)
        else:
            previous = self.active[1]
            if previous is None or TEST_OUTCOMES.index(outcome) > TEST_OUTCOMES.index(previous):
                self.active[1] = outcome

    def addSuccess(self, test):
        self.record('passed')

    def addFailure(self, test, err):
        self.record('failed')

    def addError(self, test, err):
        self.record('errored')

    def addSkip(self, test, reason):
        self.record('skipped')

    def addExpectedFailure(self, test, err):
        self.record('expected_failure')

    def addUnexpectedSuccess(self, test):
        self.record('unexpected_success')

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.record('failed' if issubclass(err[0], test.failureException) else 'errored')


def test_ids(tests):
    for test in tests:
        if isinstance(test, unittest.TestSuite):
            yield from test_ids(test)
        else:
            yield test.id()


def collect_test_report(tests, required):
    discovered = list(test_ids(tests))
    result = MandatoryResult()
    if required and len(discovered) == len(required) and set(discovered) == required:
        tests.run(result)
    return {'discovered': discovered, 'started': result.testsRun, 'cases': result.cases, 'fixtures': result.fixtures}


def evaluate_test_report(raw, required):
    report = tools.load_json(raw)
    tools.require(isinstance(report, dict) and report.keys() == {'discovered', 'started', 'cases', 'fixtures'},
                  'invalid mandatory test receipt')
    discovered, started, cases, fixtures = (report[key] for key in ('discovered', 'started', 'cases', 'fixtures'))
    tools.require(isinstance(discovered, list) and all(isinstance(item, str) and item for item in discovered) and
                  len(discovered) == len(set(discovered)) and isinstance(cases, list) and
                  type(started) is int and started == len(cases) and isinstance(fixtures, list) and
                  all(outcome in ('errored', 'skipped') for outcome in fixtures), 'incomplete mandatory test receipt')
    observed = {}
    for case in cases:
        tools.require(isinstance(case, list) and len(case) == 2 and isinstance(case[0], str) and
                      case[0] in discovered and case[0] not in observed and case[1] in TEST_OUTCOMES,
                      'ambiguous mandatory test case')
        observed[case[0]] = case[1]
    counts = {'discovered': len(discovered), 'executed': started}
    for outcome in TEST_OUTCOMES:
        counts[outcome] = sum(actual == outcome for actual in observed.values())
    counts['fixture_errored'] = fixtures.count('errored')
    counts['fixture_skipped'] = fixtures.count('skipped')
    accepted = bool(required) and set(discovered) == required and counts['passed'] == len(required) and not fixtures
    return counts, observed, accepted


def write_test_report(path):
    tests = unittest.defaultTestLoader.discover(str(ROOT / 'tests'))
    report = json.dumps(collect_test_report(tests, MANDATORY_TESTS)).encode('utf-8')
    with path.open('xb') as receipt:
        receipt.write(report)
    _, _, accepted = evaluate_test_report(report, MANDATORY_TESTS)
    return 0 if accepted else 1


def run_mandatory_tests(env, scratch):
    receipt = scratch / 'test-results.json'
    command = [sys.executable, '-I', '-B', str(Path(__file__)), 'test-report', '--output', str(receipt)]
    result = subprocess.run(command, env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=180, check=False)
    print(f'synthetic-regressions: status {result.returncode} (expected 0)', flush=True)
    try:
        with receipt.open('rb') as stream:
            raw = stream.read(65537)
        tools.require(len(raw) <= 65536, 'oversize mandatory test receipt')
        counts, observed, accepted = evaluate_test_report(raw, MANDATORY_TESTS)
    except (OSError, ValueError, tools.ToolError):
        if result.returncode:
            raise subprocess.CalledProcessError(result.returncode, command) from None
        raise tools.ToolError('invalid or missing mandatory test receipt') from None
    for name in sorted(MANDATORY_TESTS.intersection(observed)):
        print(f'{name}: {observed[name]}', flush=True)
    print('mandatory tests: ' + ', '.join(f'{key}={value}' for key, value in counts.items()), flush=True)
    if result.returncode:
        raise subprocess.CalledProcessError(result.returncode, command)
    tools.require(accepted, 'mandatory test suite did not pass in full')


def probe_ip(expected_errno):
    for family, address in [(socket.AF_INET, ('127.0.0.1', 1)), (socket.AF_INET6, ('::1', 1))]:
        with socket.socket(family) as connection:
            connection.settimeout(2)
            status = connection.connect_ex(address)
        tools.require(status in expected_errno, 'IP networking is outside the expected boundary')


def probe_private_socket(directory):
    address = str(directory / 'rpc-test')
    with socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as client:
        listener.settimeout(2)
        client.settimeout(2)
        listener.bind(address)
        listener.listen(1)
        client.connect(address)
        peer, _ = listener.accept()
        with peer:
            client.sendall(b'x')
            tools.require(peer.recv(1) == b'x', 'private Unix socket exchange failed')
    Path(address).unlink()


def linux_isolation(tool_root):
    tools.require(tool_root == Path('/tools') and os.getuid() != 0 and
                  not Path('/home').exists() and not Path('/root').exists(), 'requires the isolated Linux root')
    readonly = os.ST_RDONLY
    tools.require(os.statvfs('/source').f_flag & readonly and os.statvfs('/tools').f_flag & readonly,
                  'source and installed tools must be read-only')
    status = Path('/proc/self/status').read_text(encoding='ascii')
    tools.require(re.search(r'^CapEff:\s+0+$', status, re.M) and re.search(r'^NoNewPrivs:\s+1$', status, re.M),
                  'unexpected Linux process privileges')
    tools.require({name for _, name in socket.if_nameindex()} == {'lo'}, 'unexpected Linux network interfaces')
    probe_ip({errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL})


def verify_linux_shm():
    shm = '/dev/shm'
    mounts = []
    for line in Path('/proc/self/mountinfo').read_text(encoding='ascii').splitlines():
        mount, _, filesystem = line.partition(' - ')
        fields = mount.split()
        if len(fields) >= 6 and fields[4] == shm:
            mounts.append((fields, filesystem.split()))
    tools.require(len(mounts) == 1, 'Linux requires exactly one private /dev/shm mount')
    fields, filesystem = mounts[0]
    tools.require(fields[3] == '/' and filesystem[:1] == ['tmpfs'] and
                  {'rw', 'nosuid', 'nodev', 'noexec'} <= set(fields[5].split(',')) and
                  not any(tag.startswith(('shared:', 'master:', 'propagate_from:')) for tag in fields[6:]),
                  'Linux /dev/shm mount policy failed')
    directory = os.lstat(shm)
    size = os.statvfs(shm)
    tools.require(directory.st_uid == directory.st_gid == 0 and stat.S_ISDIR(directory.st_mode) and
                  stat.S_IMODE(directory.st_mode) == 0o1777 and size.f_blocks * size.f_frsize == LINUX_SHM_BYTES,
                  'Linux /dev/shm ownership, mode or capacity policy failed')


def probe_multiprocessing():
    # Ansible Core constructs a fork-context SimpleQueue before executing any playbook task.
    queue = multiprocessing.get_context('fork').SimpleQueue()
    try:
        payload = b'rd1-ipc-probe'
        queue.put(payload)
        tools.require(queue.get() == payload, 'Linux multiprocessing queue exchange failed')
    finally:
        queue.close()


def verify_linux_ipc():
    verify_linux_shm()
    command = [sys.executable, '-I', '-B', str(Path(__file__)), 'ipc-probe']
    checked('linux-multiprocessing-queue', command, dict(os.environ), ROOT, timeout=10)
    print('isolation: private 64 MiB /dev/shm and multiprocessing queue round trip passed', flush=True)


def verify_boundary(tool_root, scratch, outside):
    allowed = tools.environment(scratch, tool_root)
    if sys.platform == 'darwin':
        os.environ.pop('__CF_USER_TEXT_ENCODING', None)
    tools.require(os.environ == allowed, 'unexpected inherited execution environment')
    if sys.platform == 'darwin':
        probe_ip({errno.EPERM, errno.EACCES})
        try:
            list(Path(pwd.getpwuid(os.getuid()).pw_dir).iterdir())
        except PermissionError:
            pass
        else:
            raise tools.ToolError('operator home is readable')
    else:
        linux_isolation(tool_root)
    try:
        fd = os.open(outside, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError as error:
        tools.require(error.errno in {errno.EPERM, errno.EACCES, errno.EROFS}, 'ambiguous write-denial result')
    else:
        os.close(fd)
        raise tools.ToolError('write outside scratch was permitted')
    probe_private_socket(scratch / 'tmp')
    print('isolation: IP denial, private Unix RPC, clean environment, protected paths and write denial passed', flush=True)


def verify_tools(root, data):
    key = tools.native_platform()
    tools.require(tools.load_json((root / 'installed.json').read_bytes()) == tools.stamp(key), 'stale tool install')
    tools.require(Path(sys.prefix).resolve() == (root / 'venv').resolve() and
                  '.'.join(map(str, sys.version_info[:3])) == data['python_version'], 'unexpected Python executable')
    expected = {package: values[0] for package, values in tools.read_lock(tools.platform_lock(key)).items()}
    expected['pip'] = data['pip_version']
    installed = {tools.normalize(dist.metadata['Name']): dist.version for dist in importlib.metadata.distributions()}
    tools.require(installed == expected, 'installed wheel identities differ from the lock')


def worker(tool_root, scratch, outside, apple_identity=None):
    from jsonschema.exceptions import SchemaError
    from yaml import YAMLError

    verify_boundary(tool_root, scratch, outside)
    data = tools.manifest()
    verify_tools(tool_root, data)
    if sys.platform == 'linux':
        verify_linux_ipc()
    try:
        for name in GUARDS:
            check_guard(name, (ROOT / name).read_bytes())
        check_bootstrap((ROOT / 'bootstrap.sh').read_bytes())
        tools.require((ROOT / 'tests/fixtures/ansible.cfg').read_bytes() == ANSIBLE_CFG, 'unexpected Ansible test config')
        check_workflow((ROOT / WORKFLOW).read_bytes())
        check_ssh_workflow((ROOT / SSH_WORKFLOW).read_bytes())
        import ssh_policy
        ssh_policy.load_policy(ROOT)
        check_desired(tools.load_json((ROOT / 'schemas/desired-v1.schema.json').read_bytes()),
                      tools.load_json((ROOT / 'examples/desired.example.json').read_bytes()))
    except (YAMLError, SchemaError):
        raise tools.ToolError('invalid YAML or schema') from None
    print('guard, workflow and desired source contracts: passed', flush=True)
    env = dict(os.environ)
    env['ANSIBLE_CONFIG'] = str(ROOT / 'tests/fixtures/ansible.cfg')
    venv = tool_root / 'venv/bin'
    galaxy = venv / 'ansible-galaxy'
    checked('offline-requirements', [sys.executable, '-I', '-m', 'pip', 'check'], env, ROOT)
    checked('offline-collections', [galaxy, 'collection', 'verify', '--offline', 'hetzner.hcloud', 'ansible.posix'], env, ROOT)
    sdk = tool_root / 'collections/ansible_collections/hetzner/hcloud/plugins/module_utils/_vendor/hcloud/_version.py'
    sdk_version = re.search(rb"^__version__ = ['\"]([0-9.]+)['\"]", sdk.read_bytes(), re.M)
    sdk_pin = next(record['vendored_hcloud_sdk'] for record in data['collections'] if record['name'] == 'hetzner.hcloud')
    tools.require(sdk_version and sdk_version[1].decode() == sdk_pin, 'vendored SDK mismatch')
    checked('module-discovery', [venv / 'ansible-doc', '-t', 'module', 'hetzner.hcloud.firewall',
                                 'hetzner.hcloud.server', 'ansible.posix.authorized_key'], env, ROOT)
    shellcheck = tool_root / 'bin/shellcheck'
    checked('shellcheck-version', [shellcheck, '--version'], env, ROOT, message='version: ' + data['shellcheck_version'])
    checked('shellcheck', [shellcheck, 'bootstrap.sh'], env, ROOT)
    checked('bootstrap-syntax', ['/bin/sh', '-n', 'bootstrap.sh'], env, ROOT)
    checked('yaml-lint', [venv / 'yamllint', '--strict', *YAML_FILES], env, ROOT)
    checked('ansible-lint', [venv / 'ansible-lint', '--offline', '--project-dir', str(scratch),
                             *(ROOT / name for name in GUARDS)], env, scratch)
    checked('bootstrap-refusal', ['/bin/sh', 'bootstrap.sh'], env, ROOT, 64, guard_message('bootstrap.sh'))
    checked('bootstrap-help-refusal', ['/bin/sh', 'bootstrap.sh', '--help'], env, ROOT, 64, guard_message('bootstrap.sh'))
    verify_guard_execution(venv, env, scratch)
    run_mandatory_tests(env, scratch)
    if sys.platform == 'darwin':
        verify_apple_client(env, scratch, apple_identity)


def apple_provenance(env, scratch):
    # Floors reflect the Apple releases linked in the runbook. Review new release trains explicitly.
    floors = {15: (15, 8, 3), 26: (26, 7, 3), 27: (27, 2, 1)}
    status, output, capped = capture_command(['/usr/bin/sw_vers', '-productVersion'], env, scratch, 10)
    version = output.strip()
    tools.require(not capped and status == 0 and re.fullmatch(rb'[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}', version),
                  'cannot establish Apple maintenance version')
    status, output, capped = capture_command(['/usr/bin/sw_vers', '-buildVersion'], env, scratch, 10)
    build = output.strip()
    tools.require(not capped and status == 0 and re.fullmatch(rb'[0-9]{2,3}[A-Z][0-9]{1,6}[a-z]?', build),
                  'cannot establish Apple build identity')
    architecture = os.uname().machine
    tools.require(architecture == 'arm64', 'native Apple arm64 is required')
    parts = tuple(map(int, version.split(b'.')))
    parts += (0,) * (3 - len(parts))
    maintained = parts[0] in floors and parts >= floors[parts[0]]
    executable = Path('/usr/bin/ssh')
    before = tools.digest(executable)
    try:
        status, _, capped = capture_command(
            ['/usr/bin/codesign', '--verify', '--strict', '--all-architectures',
             '-R=anchor apple and identifier "com.apple.ssh"', str(executable)], env, scratch, 10)
        trusted = status == 0 and not capped and tools.digest(executable) == before
    except subprocess.TimeoutExpired:
        trusted = False
    print('Apple SSH provenance: ' + json.dumps({
        'product_version': version.decode('ascii'), 'build': build.decode('ascii'),
        'architecture': architecture, 'executable_sha256': before,
        'apple_signature_verified': trusted, 'maintenance_baseline_satisfied': maintained,
    }, sort_keys=True), flush=True)
    return before if maintained and trusted else None


def verify_apple_client(env, scratch, accepted_identity=None):
    import ssh_policy

    executable = '/usr/bin/ssh'
    policy = ssh_policy.load_policy(ROOT)
    profile = ssh_policy.client_options(policy, platform='apple', alias='rd9a-fixture',
                                        address='127.0.0.1', port=2222, user='rd9a-admin',
                                        known_hosts=scratch / 'rd9a-known-hosts',
                                        identity=scratch / 'rd9a-identity')
    config = scratch / 'rd9a-ssh-config'
    config.write_text(ssh_policy.render_client(profile), encoding='utf-8')
    identity = tools.digest(Path(executable))
    report = {
        'openssh_version': None, 'executable_sha256': identity, 'observed_required_algorithms': {},
        'capabilities': 'unavailable', 'effective_profile': 'unavailable',
        'accepted_provenance_digest_matched': False,
    }
    try:
        if accepted_identity is not None:
            tools.require(accepted_identity == identity, 'Apple SSH executable changed after trust preflight')
            report['accepted_provenance_digest_matched'] = True
        report['capabilities'] = 'failed'
        version_status, version_raw, version_capped = capture_command([executable, '-V'], env, scratch, 10)
        version = version_raw.strip()
        match = re.fullmatch(
            rb'OpenSSH_([0-9]{1,3})\.([0-9]{1,3})(?:p[0-9]{1,3})?(?:, [A-Za-z0-9. +_-]{1,80})?', version)
        if version_status == 0 and not version_capped and match is not None:
            report['openssh_version'] = version.decode('ascii')
        tools.require(report['openssh_version'] is not None and tuple(map(int, match.groups())) >= (9, 6),
                      'Apple OpenSSH strict KEX support unverified')
        for query, expected in (
            ('kex', policy.kex),
            ('key-sig', (*policy.host_key_algorithms, *policy.user_key_algorithms)),
            ('cipher-auth', policy.ciphers),
        ):
            status, output, capped = capture_command([executable, '-Q', query], env, scratch, 10)
            tools.require(not capped and status == 0, 'cannot observe Apple OpenSSH capabilities')
            observed = sorted(set(expected).intersection(output.decode('ascii').splitlines()))
            report['observed_required_algorithms'][query] = observed
            tools.require(set(observed) == set(expected), 'missing Apple OpenSSH capability')
        report['capabilities'] = 'passed'
        report['effective_profile'] = 'failed'
        status, output, capped = capture_command(
            [executable, '-F', str(config), '-G', '-T', 'rd9a-fixture', '/usr/bin/true'], env, scratch, 10)
        tools.require(status == 0 and not capped, 'cannot evaluate Apple SSH profile')
        ssh_policy.verify_client_effective(output.decode('utf-8'), profile)
        tools.require(tools.digest(Path(executable)) == identity, 'Apple SSH executable changed during capability check')
        report['effective_profile'] = 'passed'
    finally:
        print('Apple SSH capability: ' + json.dumps(report, sort_keys=True), flush=True)


def verify_guard_execution(venv, env, scratch):
    commands = scratch / 'guard-canaries'
    commands.mkdir()
    marker = scratch / 'unexpected-command'
    for name in ('ssh', 'scp', 'sftp', 'apt', 'apt-get', 'git', 'hcloud', 'aws'):
        command = commands / name
        command.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(name)} >> {shlex.quote(str(marker))}\nexit 97\n")
        command.chmod(0o700)
    env = {**env, 'PATH': str(commands) + ':' + env['PATH']}
    inventory = scratch / 'misleading-inventory.ini'
    inventory.write_text('[all]\nlocalhost ansible_host=192.0.2.1 ansible_connection=ssh\n')
    for name in GUARDS:
        command = [venv / 'ansible-playbook', '-i', 'localhost,', name]
        checked(f'{name}-syntax', [*command, '--syntax-check'], env, ROOT)
        for label, args in [('normal', []), ('check', ['--check']), ('tagged', ['--tags', 'update'])]:
            checked(f'{name}-{label}', [*command, *args], env, ROOT, 2, guard_message(name))
        checked(f'{name}-skipped', [*command, '--skip-tags', 'always'], env, ROOT)
        checked(f'{name}-misleading-inventory', [venv / 'ansible-playbook', '-i', inventory, name], env, ROOT, 2,
                guard_message(name))
    tools.require(not marker.exists(), 'a guard attempted an unexpected external command')
    print('legacy external command canaries: untouched', flush=True)


def mac_profile(scratch, project):
    def quote(path):
        return json.dumps(str(path), ensure_ascii=False)

    tmp = quote(scratch / 'tmp')
    home = quote(Path(pwd.getpwuid(os.getuid()).pw_dir).resolve())
    return f'''(version 1)
(allow default)
(deny network*)
(allow network-bind (local unix-socket (subpath {tmp})))
(allow network-inbound (local unix-socket (subpath {tmp})))
(allow network-outbound (remote unix-socket (subpath {tmp})))
(deny file-read* (subpath {home}))
(deny file-write*)
(allow file-write* (subpath {quote(scratch)}))
(allow file-write* (literal "/dev/null"))
(deny file-write* (subpath {quote(project)}))
'''


def suite(tool_root, commit):
    tool_root = tool_root.resolve(strict=True)
    verify_tools(tool_root, tools.manifest())
    mode = 'commit' if commit else 'candidate'
    if sys.platform != 'darwin':
        tools.require(ROOT == Path('/source'), 'expected the read-only Linux checkout')
        linux_isolation(tool_root)
    index, files = secrets.observe(ROOT, mode, commit)
    print(f'secret policy: passed ({mode}, {len(index)} Git entries, {len(files)} selected entries)', flush=True)
    with tempfile.TemporaryDirectory(prefix='rd1-v-', dir='/private/tmp' if sys.platform == 'darwin' else '/tmp') as tmp:
        outer = Path(tmp)
        scratch = outer / 'run'
        scratch.mkdir(mode=0o700)
        project = scratch / 'source'
        for name in INPUTS:
            tools.require(name in files, f'missing validation input: {name}')
            target = project / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(files[name].data)
        env = tools.environment(scratch, tool_root)
        outside = outer / 'forbidden-write' if sys.platform == 'darwin' else ROOT / '.rd1-forbidden-write'
        command = [str(tool_root / 'venv/bin/python'), '-I', '-B', str(project / 'scripts/validate.py'),
                   'worker', '--root', str(tool_root), '--scratch', str(scratch), '--outside', str(outside)]
        if sys.platform == 'darwin':
            tools.require(not tool_root.is_relative_to(Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()),
                          'Mac qualification tool root must be outside the protected home')
            # The platform trust service is outside the IP-denied worker. Bind its observed executable
            # identity to the capability check performed inside the worker.
            apple_identity = apple_provenance(env, scratch)
            if apple_identity:
                command.extend(['--apple-identity', apple_identity])
            command[:0] = ['/usr/bin/sandbox-exec', '-p', mac_profile(scratch, project)]
        result = subprocess.run(command, env=env, cwd=project, check=False)
        if result.returncode:
            raise subprocess.CalledProcessError(result.returncode, command)
        tools.require(all((project / name).read_bytes() == files[name].data for name in INPUTS),
                      'validation inputs changed during execution')
        tools.require((index, files) == secrets.observe(ROOT, mode, commit), 'source changed during validation')
        if sys.platform == 'darwin':
            print('Apple SSH native acceptance: ' + json.dumps({
                'status': 'passed' if apple_identity is not None else 'pending',
                'reason': None if apple_identity is not None else 'maintenance-or-provenance-prerequisite',
            }, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    outer = sub.add_parser('suite')
    outer.add_argument('--root', required=True, type=Path)
    selection = outer.add_mutually_exclusive_group(required=True)
    selection.add_argument('--candidate', action='store_true')
    selection.add_argument('--commit')
    inner = sub.add_parser('worker', help=argparse.SUPPRESS)
    for name in ('root', 'scratch', 'outside'):
        inner.add_argument('--' + name, required=True, type=Path)
    inner.add_argument('--apple-identity')
    test_report = sub.add_parser('test-report', help=argparse.SUPPRESS)
    test_report.add_argument('--output', required=True, type=Path)
    sub.add_parser('ipc-probe', help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.operation == 'suite':
            suite(args.root, args.commit)
        elif args.operation == 'test-report':
            return write_test_report(args.output)
        elif args.operation == 'ipc-probe':
            probe_multiprocessing()
            return 0
        else:
            worker(args.root, args.scratch, args.outside, args.apple_identity)
    except (tools.ToolError, secrets.CheckError) as error:
        print(f'RD1 validation failed: {error}', file=sys.stderr)
        return error.status if isinstance(error, secrets.CheckError) else 2
    except subprocess.CalledProcessError as error:
        return error.returncode if error.returncode > 0 else 128 - error.returncode
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f'RD1 validation failed: {type(error).__name__}', file=sys.stderr)
        return 2
    print('RD1 validation passed.', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
