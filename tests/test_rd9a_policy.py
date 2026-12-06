"""Portable checks for the RD9a policy, source, and qualification contracts."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import copy
import errno
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import rd1_tools as tools
import ssh_policy as ssh
import validate as validation


_DIAGNOSTIC_CANARY = 'synthetic-private-diagnostic-marker'


class _FragmentedResponse(io.RawIOBase):
    """The synthetic response can split at any socket read boundary."""

    def __init__(self, data, fragment_size):
        super().__init__()
        self.data = memoryview(data)
        self.fragment_size = fragment_size
        self.on_eof = None

    def readable(self):
        return True

    def readinto(self, buffer):
        size = min(len(self.data), len(buffer), self.fragment_size)
        if size:
            buffer[:size] = self.data[:size]
            self.data = self.data[size:]
        elif self.on_eof is not None:
            callback, self.on_eof = self.on_eof, None
            callback()
        return size


class _ResponseSocket:
    def __init__(self, data, fragment_size):
        self.raw = _FragmentedResponse(data, fragment_size)
        self.reader = io.BufferedReader(self.raw)
        self.request = bytearray()
        self.closed = False
        self.interrupted = False

    def makefile(self, mode):
        assert mode == 'rb'
        return self.reader

    def sendall(self, data):
        self.request.extend(data)

    def shutdown(self, _how):
        self.interrupted = True

    def close(self):
        self.closed = True


class PolicyCases(unittest.TestCase):
    def setUp(self):
        self.raw = (ROOT / ssh.POLICY_PATH).read_bytes()
        self.schema = (ROOT / ssh.SCHEMA_PATH).read_bytes()
        self.values = tools.load_json(self.raw)
        self.policy = ssh.load_policy(ROOT)

    def reject_value(self, value):
        with self.assertRaises(tools.ToolError):
            ssh.validate_policy(json.dumps(value).encode(), self.schema)

    def reject_ssh_values(self, key, values):
        for value in values:
            with self.subTest(key=key, value=value):
                modified = copy.deepcopy(self.values)
                modified['ssh'][key] = value
                self.reject_value(modified)

    def client(self, **overrides):
        fields = {'platform': 'apple', 'alias': 'holy-server', 'address': '127.0.0.1',
                  'port': 2222, 'user': 'rd9a', 'known_hosts': '/tmp/rd9a/known_hosts', 'identity': '/tmp/rd9a/id'}
        return ssh.client_options(self.policy, **(fields | overrides))

    def server(self, **overrides):
        fields = {'address': '127.0.0.1', 'port': 2222, 'group': 'rd9a',
                  'host_key': '/tmp/rd9a/host', 'authorized_keys_file': '/tmp/rd9a/authorized/%u'}
        return ssh.server_options(self.policy, **(fields | overrides))

    def test_initial_policy(self):
        policy = ssh.validate_policy(self.raw, self.schema)
        self.assertEqual(self.policy, policy)
        self.assertEqual(1, policy.revision)
        self.assertEqual(('sntrup761x25519-sha512@openssh.com',), policy.kex)
        self.assertEqual(('ssh-ed25519',), policy.host_key_algorithms)
        self.assertEqual(('ssh-ed25519',), policy.user_key_algorithms)
        self.assertEqual(('chacha20-poly1305@openssh.com', 'aes256-gcm@openssh.com'), policy.ciphers)

    def test_strict_json(self):
        for invalid in (b'{"schema_version":1,"schema_version":1}',
                        b'{"ssh":{"ciphers":[],"ciphers":[]}}', b'{"policy_revision":NaN}',
                        b'{"policy_revision":Infinity}', b'{"policy_revision":-Infinity}', b'{', b'\xff',
                        self.raw.decode().encode('utf-16'), self.raw + b' ' * ssh.MAX_POLICY_BYTES):
            with self.subTest(size=len(invalid)), self.assertRaises(tools.ToolError):
                ssh.validate_policy(invalid, self.schema)
        self.reject_value(self.values | {'unexpected': 'extra'})
        self.reject_ssh_values('unexpected', ['extra'])

    def test_schema_shape_and_version(self):
        for key in ('schema_version', 'policy_revision', 'ssh'):
            modified = copy.deepcopy(self.values)
            del modified[key]
            self.reject_value(modified)
        for key in self.values['ssh']:
            modified = copy.deepcopy(self.values)
            del modified['ssh'][key]
            self.reject_value(modified)
        for key, values in (('schema_version', [0, 2, 1.0, True, '1']),
                            ('policy_revision', [0, -1, 1.0, True, '1']), ('ssh', [None, []])):
            for value in values:
                self.reject_value(self.values | {key: value})
        for reference in ('$ref', '$recursiveRef', '$dynamicRef'):
            schema = tools.load_json(self.schema)
            schema['properties']['ssh'][reference] = 'https://example.invalid/schema'
            with self.assertRaisesRegex(tools.ToolError, 'schema reference forbidden'):
                ssh.validate_policy(self.raw, json.dumps(schema).encode())

    def test_authentication_invariants(self):
        for key, values in {'authentication': ['password', 'publickey,keyboard-interactive'],
                            'permit_root_login': [True], 'password_authentication': [True],
                            'gssapi_authentication': [True], 'hostbased_authentication': [True]}.items():
            self.reject_ssh_values(key, values)
        client, server = self.client().options, self.server()
        self.assertEqual('publickey', client['PreferredAuthentications'])
        self.assertEqual('publickey', server['AuthenticationMethods'])
        self.assertEqual('no', server['PermitRootLogin'])
        for key in ('PasswordAuthentication', 'KbdInteractiveAuthentication',
                    'HostbasedAuthentication', 'GSSAPIAuthentication'):
            self.assertEqual('no', client[key])
            self.assertEqual('no', server[key])

    def test_singleton_hybrid_kex(self):
        approved = self.policy.kex[0]
        self.reject_ssh_values('kex', [[], ['curve25519-sha256'], [approved, 'curve25519-sha256'],
                                      [approved, approved], ['sntrup761x25519-sha512'],
                                      ['mlkem768x25519-sha256'], ['sntrup*'],
                                      ['+' + approved], ['^' + approved], ['-' + approved], approved])

    def test_cipher_and_signature_sets(self):
        self.reject_ssh_values('ciphers', [['aes256-ctr', self.policy.ciphers[0]],
                                          [self.policy.ciphers[0]] * 2, [self.policy.ciphers[0]],
                                          [*self.policy.ciphers, 'aes128-gcm@openssh.com']])
        for key in ('host_key_algorithms', 'user_key_algorithms'):
            self.reject_ssh_values(key, [[], ['ssh-rsa'], ['rsa-sha2-512'], ['ecdsa-sha2-nistp256'],
                                         ['ssh-ed25519-cert-v01@openssh.com'], ['ssh-ed25519', 'ssh-ed25519']])

    def test_no_verification_or_forwarding_overrides(self):
        for key, values in {'host_verification': ['accept-new', 'no'], 'update_host_keys': [True],
                            'forwarding': ['agent', 'tcp'], 'compression': [True],
                            'identity_agent': ['/tmp/socket']}.items():
            self.reject_ssh_values(key, values)
        for platform in ('apple', 'noble'):
            profile = self.client(platform=platform)
            expected = {'Host': profile.alias, **profile.options, 'RekeyLimit': '0 0',
                        'SessionType': 'default', 'ForkAfterAuthentication': 'no'}
            raw = ssh.render_server(expected)
            ssh.verify_client_effective(raw, profile)
            # Apple and Noble omit some explicit "none" options in their dumps.
            absent = ('LocalCommand', 'RemoteCommand', 'UseKeychain')
            ssh.verify_client_effective(
                ssh.render_server({key: value for key, value in expected.items() if key not in absent}), profile)
            for good, bad in (('StrictHostKeyChecking yes', 'StrictHostKeyChecking accept-new'),
                              ('UpdateHostKeys no', 'UpdateHostKeys yes'), ('ControlPath none', 'ControlPath /tmp/socket'),
                              ('IdentityAgent none', 'IdentityAgent /tmp/socket'), ('ProxyJump none', 'ProxyJump other'),
                              ('CertificateFile none', 'CertificateFile /tmp/cert'),
                              ('GlobalKnownHostsFile none', 'GlobalKnownHostsFile /tmp/alternate'),
                              ('LocalCommand none', 'LocalCommand /usr/bin/false'),
                              ('RemoteCommand none', 'RemoteCommand /usr/bin/false'),
                              ('SessionType default', 'SessionType subsystem'),
                              ('ForkAfterAuthentication no', 'ForkAfterAuthentication yes')):
                with self.subTest(platform=platform, option=good), self.assertRaises(tools.ToolError):
                    ssh.verify_client_effective(raw.replace(good, bad), profile)
            for option in ('SendEnv LC_*', 'SendEnv none', 'SetEnv RD9A_PROBE=client',
                           'IgnoreUnknown *', 'DynamicForward 9999'):
                with self.subTest(platform=platform, option=option), self.assertRaises(tools.ToolError):
                    ssh.verify_client_effective(raw + option + '\n', profile)

    def test_policy_and_projection_identity(self):
        import qualify_ssh as qualification

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for relative in qualification.PROJECTION:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            identity = qualification.projection_digest(root)
            qualification.verify_projection(root, identity)
            for relative in (ssh.POLICY_PATH, ssh.SCHEMA_PATH):
                target = root / relative
                original = target.read_bytes()
                target.write_bytes(original + b' ')
                with self.assertRaisesRegex(tools.ToolError, 'unreviewed SSH policy or schema identity'):
                    ssh.load_policy(root)
                with self.assertRaises(RuntimeError):
                    qualification.verify_projection(root, identity)
                target.write_bytes(original)
            (root / 'extra').touch()
            with self.assertRaises(RuntimeError):
                qualification.verify_projection(root, identity)

    def test_workflow_identity(self):
        workflow_path = ROOT / '.github/workflows/ssh-qualification.yml'
        raw = workflow_path.read_bytes()
        validation.check_ssh_workflow(raw)
        for original, replacement in ((b'pull_request:', b'pull_request_target:'),
                                      (b'contents: read', b'contents: write'),
                                      (b'contents: read', b'contents: read\n  id-token: write'),
                                      (b'ubuntu-24.04', b'self-hosted'),
                                      (b'persist-credentials: false', b'persist-credentials: true'),
                                      (validation.CHECKOUT.encode(), b'actions/checkout@v7')):
            changed = raw.replace(original, replacement, 1)
            self.assertNotEqual(raw, changed)
            with self.assertRaises(tools.ToolError):
                validation.check_ssh_workflow(changed)
        workflow = validation.strict_yaml(raw)
        job, = workflow['jobs'].values()
        for index in (1, 2):
            candidate = copy.deepcopy(workflow)
            changed_job, = candidate['jobs'].values()
            self.assertIn('run', job['steps'][index])
            changed_job['steps'][index]['run'] = 'true\n'
            with self.assertRaises(tools.ToolError):
                validation.check_ssh_workflow(yaml.safe_dump(candidate, sort_keys=False).encode())

    def diagnostic_failure(self, qualification, operation, scenario=None, *, root='/tmp/rd9a-fixture', exit_status=1):
        output = io.StringIO()
        errors = io.StringIO()
        execute = (patch.object(qualification, 'operation', side_effect=lambda *args: scenario(args[-1]))
                   if scenario is not None else nullcontext())
        with (patch.object(sys, 'argv', ['qualify_ssh.py', operation, '--root', root, '--candidate']), execute,
              redirect_stdout(output), redirect_stderr(errors)):
            self.assertEqual(exit_status, qualification.main())
        rendered = output.getvalue() + errors.getvalue()
        self.assertNotIn(_DIAGNOSTIC_CANARY, rendered)
        records = []
        for line in rendered.splitlines():
            self.assertLessEqual(len(line), 512 if '"stage":"public-ca-file"' in line else 400)
            self.assertTrue(line.startswith('RD9a diagnostic '), 'unexpected diagnostic output')
            record = json.loads(line.removeprefix('RD9a diagnostic '))
            self.assertEqual(operation, record['operation'])
            self.assertLessEqual(set(record), {'operation', 'stage', 'status', 'classification', 'category',
                                              'exit_status', 'http_status', 'errno', 'truncated',
                                              'artifact_ordinal', 'ca_package_version', 'certificate_count',
                                              'inventory_sha256', 'certificate_ordinal',
                                              'certificate_name_sha256', 'ca_failures', 'file_mode',
                                              'root_owned', 'file_size', 'file_size_capped'})
            records.append(record)
        self.assertTrue(records)
        self.assertTrue(any(record['status'] in {'failed', 'pending'} for record in records))
        return records

    def failed_stage(self, records, name, **details):
        found = [record for record in records if record['stage'] == name and record['status'] == 'failed']
        self.assertEqual(1, len(found), f'expected one failing record for {name}')
        for key, value in details.items():
            self.assertEqual(value, found[0][key], f'{name}: unexpected {key}')
        self.assertFalse(any(record['stage'] == name and record['status'] == 'passed' for record in records))
        return found[0]

    def check_acquisition_diagnostics(self, qualification):
        projection = {name: SimpleNamespace(mode='100644', data=b'synthetic public file')
                      for name in qualification.PROJECTION}
        projection[qualification.LOCK].data = b'{"synthetic": "' + _DIAGNOSTIC_CANARY.encode()
        with (tempfile.TemporaryDirectory() as root, patch.object(qualification, 'SAFE_ROOT'),
              patch.object(qualification, 'native_preflight'), patch.object(qualification, 'Controller'),
              patch.object(qualification, 'source_view', return_value=({}, projection)),
              patch.object(qualification, 'pull_public_image') as pull):
            records = self.diagnostic_failure(qualification, 'acquire', root=root)
            self.failed_stage(records, 'dependency-lock', category='invalid-data')
            pull.assert_not_called()
            self.assertFalse((Path(root) / 'acquisition.json').exists())

        with patch.object(qualification, '_LocalEngine') as constructor:
            engine = constructor.return_value
            engine.connect.side_effect = ConnectionRefusedError(errno.ECONNREFUSED, _DIAGNOSTIC_CANARY)

            def pull(diagnostics):
                with diagnostics.stage('registry-image-pull'):
                    qualification.pull_public_image()

            records = self.diagnostic_failure(qualification, 'acquire', pull)
            self.failed_stage(records, 'registry-image-pull', category='http-connection-error',
                              errno=errno.ECONNREFUSED)
            engine.close.assert_called_once()
            engine.getresponse.assert_not_called()

        def fail_archive(diagnostics):
            controller = Mock(root=Path('/tmp/rd9a-fixture'))
            controller.container.return_value = nullcontext('0' * 64)
            controller.checked.return_value = _DIAGNOSTIC_CANARY.encode()
            with diagnostics.stage('archive-signature'):
                qualification.verify_archive_signatures(controller, qualification.IMAGE['configuration'])

        self.failed_stage(self.diagnostic_failure(qualification, 'acquire', fail_archive),
                          'archive-signature', classification='archive-signer')

    def check_worker_diagnostics(self, qualification):
        completed_checks = b'acquisition-worker-initialized\nacquisition-worker-isolation-checked\n'
        trusted_failure = completed_checks + b'acquisition-worker-failed artifact-download 1 17\n'
        for receipt, status, valid in ((trusted_failure, 17, True),
                                       (trusted_failure + _DIAGNOSTIC_CANARY.encode(), 17, False),
                                       (completed_checks + b'acquisition-worker-failed artifact-download 4 17\n',
                                        17, False),
                                       (trusted_failure, 0, False)):
            def failed_worker(diagnostics):
                with diagnostics.stage('acquisition-worker-execution'):
                    qualification.check_acquisition_worker(receipt, status, False, 3, diagnostics)

            with self.subTest(valid_receipt=valid, status=status):
                records = self.diagnostic_failure(qualification, 'acquire', failed_worker)
                details = ({'category': 'subprocess-exit', 'exit_status': 17} if status else
                           {'classification': 'acquisition-worker-receipt'})
                self.failed_stage(records, 'acquisition-worker-execution', **details)
                stage = 'acquisition-worker-artifact-download'
                if valid:
                    self.failed_stage(records, stage, artifact_ordinal=1, exit_status=17)
                else:
                    self.assertFalse(any(record['stage'] == stage for record in records))

    @contextmanager
    def docker_response(self, qualification, wire, *, fragment_size=8192, expire=False):
        # Exercise HTTPConnection and HTTPResponse unchanged, including their buffered
        # reads, without opening a socket in the network-denied portable suite.
        stream = _ResponseSocket(wire, fragment_size)
        timer = Mock()

        def connect(engine):
            engine.sock = stream

        def timer_for(seconds, callback):
            self.assertEqual(180, qualification.REGISTRY_PULL_SECONDS)
            self.assertGreater(seconds, 0)
            self.assertLessEqual(seconds, 180)
            # Imitate a timer callback that was already queued as cancellation began.
            timer.cancel.side_effect = callback
            if expire:
                stream.raw.on_eof = callback
            return timer

        with (patch.object(qualification._LocalEngine, 'connect', connect),
              patch.object(qualification.threading, 'Timer', side_effect=timer_for)):
            yield stream
        timer.start.assert_called_once()
        timer.cancel.assert_called_once()
        timer.join.assert_called_once()
        self.assertTrue(stream.closed)
        self.assertTrue(stream.reader.closed)
        self.assertEqual(expire, stream.interrupted)
        endpoint, headers = qualification.anonymous_registry_request()
        self.assertTrue(stream.request.startswith(f'POST {endpoint} HTTP/1.1\r\n'.encode('ascii')))
        for name, value in headers.items():
            self.assertIn(f'{name}: {value}\r\n'.encode('ascii'), stream.request)

    def check_docker_pull_completion(self, qualification):
        def message(status):
            return json.dumps({'status': status}).encode('ascii') + b'\r\n'

        def http(body, headers=None, status=b'200 OK'):
            if headers is None:
                headers = f'Content-Length: {len(body)}\r\n'.encode('ascii')
            return b'HTTP/1.1 ' + status + b'\r\n' + headers + b'\r\n' + body

        def chunk(data):
            return f'{len(data):x}\r\n'.encode('ascii') + data + b'\r\n'

        def chunked(data):
            return http(data, b'Transfer-Encoding: chunked\r\n')

        manifest = qualification.IMAGE['manifest']
        reference = f'ubuntu@{manifest}'
        digest = message(f'Digest: {manifest}')
        download = message(f'Status: Downloaded newer image for {reference}')
        cached = message(f'Status: Image is up to date for {reference}')
        progress = message('Pulling') + message('Downloading')
        complete = progress + digest + download
        error = json.dumps({'errorDetail': {'message': _DIAGNOSTIC_CANARY}}).encode('ascii') + b'\r\n'
        size = f'Content-Length: {len(complete)}\r\n'.encode('ascii')
        fragmented = chunked(chunk(complete[:13]) + chunk(complete[13:49]) + chunk(complete[49:]) + b'0\r\n\r\n')
        cases = (
            ('malformed HTTP status', http(complete, status=b'not-a-status'), 'registry-invalid-http-framing'),
            ('short content length after progress', http(progress, size), 'registry-premature-eof'),
            ('short content length after success evidence',
             http(complete, f'Content-Length: {len(complete) + 1}\r\n'.encode('ascii')), 'registry-premature-eof'),
            ('short chunk contents after progress', chunked(chunk(progress) + b'100\r\n' + digest),
             'registry-incomplete-chunked-response'),
            ('missing zero chunk', chunked(chunk(complete)), 'registry-incomplete-chunked-response'),
            ('missing trailer terminator', chunked(chunk(complete) + b'0\r\n'), 'registry-incomplete-chunked-response'),
            ('malformed chunk size', chunked(chunk(progress) + b'nope\r\n'), 'registry-invalid-http-framing'),
            ('malformed chunk delimiter', chunked(chunk(complete)[:-2] + b'xx0\r\n\r\n'),
             'registry-invalid-http-framing'),
            ('conflicting length and coding', http(chunk(complete) + b'0\r\n\r\n',
                                                  size + b'Transfer-Encoding: chunked\r\n'),
             'registry-invalid-http-framing'),
            ('duplicate content-length', http(complete, size * 2), 'registry-invalid-http-framing'),
            ('invalid content-length', http(complete, b'Content-Length: +9\r\n'), 'registry-invalid-http-framing'),
            ('ambiguous transfer coding', http(complete, b'Transfer-Encoding: gzip, chunked\r\n'),
             'registry-invalid-http-framing'),
            ('eof framing', http(complete, b'Connection: close\r\n'), 'registry-invalid-http-framing'),
            ('malformed trailer', chunked(chunk(complete) + b'0\r\nnon-field\r\n\r\n'),
             'registry-invalid-http-framing'),
            ('missing trailer terminator after a trailer field', chunked(chunk(complete) + b'0\r\nX-Probe: ok\r\n'),
             'registry-incomplete-chunked-response'),
            ('progress only', http(progress), 'registry-missing-operation-completion'),
            ('only digest', http(progress + digest), 'registry-missing-operation-completion'),
            ('status before digest', http(progress + download + digest), 'registry-completion-identity'),
            ('incorrect reference', http(progress + digest + message(f'Status: Image is up to date for other@{manifest}')),
             'registry-completion-identity'),
            ('incorrect digest', http(progress + message('Digest: sha256:' + '0' * 64) + download),
             'registry-completion-identity'),
            ('Docker error after progress', http(progress + error), 'registry-docker-error'),
            ('Docker error after success evidence',
             http(complete + json.dumps({'error': _DIAGNOSTIC_CANARY}).encode('ascii') + b'\r\n'),
             'registry-docker-error'),
            ('invalid JSON', http(progress + b'{"private":"' + _DIAGNOSTIC_CANARY.encode('ascii') + b'\r\n'),
             'registry-invalid-docker-message'),
            ('oversized response framing', http(complete,
                                                f'Content-Length: {qualification.REGISTRY_MAX_BODY + 1}\r\n'.encode('ascii')),
             'registry-response-oversize'),
            ('oversized record', http(message('x' * 16385)), 'registry-response-oversize'),
            ('excessive message count', http(message('Pulling') * 4097 + digest + download), 'registry-response-oversize'),
            ('deadline during trailer', chunked(chunk(complete) + b'0\r\n'), 'registry-deadline-expired'),
        )
        projection = {name: SimpleNamespace(mode='100644', data=(ROOT / name).read_bytes())
                      for name in qualification.PROJECTION}
        image = qualification.IMAGE
        inspection = {'RepoDigests': [image['repository'] + '@' + manifest], 'Id': image['configuration'],
                      'Os': 'linux', 'Architecture': 'amd64', 'RootFS': {'Layers': [image['diff_id']]},
                      'Config': {'Env': qualification.BASE_ENV}}
        with (tempfile.TemporaryDirectory() as folder, patch.object(qualification, 'SAFE_ROOT'),
              patch.object(qualification, 'native_preflight'), patch.object(qualification.Controller, 'server'),
              patch.object(qualification.Controller, 'object', return_value=inspection) as inspect,
              patch.object(qualification, 'source_view', return_value=({}, projection)),
              patch.object(qualification, 'download_bundle') as acquire,
              patch.object(qualification, 'verify_archive_signatures'), patch.object(qualification, 'verify_metadata')):
            receipt = Path(folder) / 'acquisition.json'
            for label, wire, classification in cases:
                with (self.subTest(response=label),
                      self.docker_response(qualification, wire, expire=label == 'deadline during trailer')):
                    records = self.diagnostic_failure(qualification, 'acquire', root=folder)
                    self.failed_stage(records, 'registry-image-pull', classification=classification)
                    self.assertFalse(receipt.exists())
                    # Even a correctly cached image must not rescue a failed pull.
                    inspect.assert_not_called()
                    acquire.assert_not_called()
            with self.docker_response(qualification, http(error, status=b'503 Service Unavailable')):
                records = self.diagnostic_failure(qualification, 'acquire', root=folder)
                self.failed_stage(records, 'registry-image-pull', category='http-status-error', http_status=503)
                self.assertFalse(receipt.exists())
                inspect.assert_not_called()
                acquire.assert_not_called()
            for label, wire, fragment_size in (
                ('complete content length', http(complete), 8192),
                ('complete chunked with cached status and trailer',
                 chunked(chunk(progress + digest + cached) + b'0\r\nX-Probe: ok\r\n\r\n'), 8192),
                ('HTTP read and chunk fragmentation', fragmented, 5),
            ):
                with (self.subTest(response=label), self.docker_response(qualification, wire, fragment_size=fragment_size),
                      redirect_stdout(io.StringIO()), patch.object(sys, 'argv',
                          ['qualify_ssh.py', 'acquire', '--root', folder, '--candidate'])):
                    self.assertEqual(0, qualification.main())
                inspect.assert_called_with('image', image['repository'] + '@' + manifest)
                self.assertEqual({'commit', 'source', 'projection'}, set(json.loads(receipt.read_bytes())))
                receipt.unlink()
            inspect.reset_mock()
            acquire.reset_mock()
            inspect.return_value = inspection | {'Id': 'sha256:' + '0' * 64}
            with self.docker_response(qualification, http(complete)):
                records = self.diagnostic_failure(qualification, 'acquire', root=folder)
                self.assertTrue(any(record['stage'] == 'registry-image-pull' and record['status'] == 'passed'
                                    for record in records))
                self.failed_stage(records, 'base-image-identity', classification='base-image-identity')
                inspect.assert_called_once()
                acquire.assert_not_called()
                self.assertFalse(receipt.exists())

    def check_public_ca_inventory(self, qualification):
        # Exercise the package, metadata and fd-based admission path. The fixture
        # virtualizes root ownership because portable users cannot create it.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            approved = root / 'mozilla'
            approved.mkdir()
            outside = root / 'operator.crt'
            outside.write_bytes(b'-----BEGIN CERTIFICATE-----\nT1VU\n-----END CERTIFICATE-----\n')
            nested = approved / 'nested'
            nested.mkdir()
            (nested / 'ignored.crt').write_bytes(outside.read_bytes())
            certificates = {
                'ASCII_A.crt': b'-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n',
                'NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt':
                    b'-----BEGIN CERTIFICATE-----\nQkJC\n-----END CERTIFICATE-----\n',
                'Line\u2028Separator.crt': b'-----BEGIN CERTIFICATE-----\nQ0ND\n-----END CERTIFICATE-----\n',
                'ASCII_Z.crt': b'-----BEGIN CERTIFICATE-----\nRERE\n-----END CERTIFICATE-----\n',
            }
            for name, certificate in certificates.items():
                (approved / name).write_bytes(certificate)
            controller = SimpleNamespace(environment={'LC_ALL': 'C'}, root=root)
            original_lstat = Path.lstat
            original_open = qualification.os.open
            original_fstat = qualification.os.fstat
            original_read = qualification.os.read
            original_close = qualification.os.close
            version = b'20261130ubuntu0.24.04.1\n'

            def invoke(inventory, *, package_version=version, verification=b'', verification_status=0,
                       metadata=None, metadata_errors=None, open_errors=None, read_errors=None,
                       close_errors=None, fstat_changes=None, swap_on_open=None):
                calls = []
                opened = []
                reads = []
                descriptors = {}
                metadata = metadata or {}
                metadata_errors = metadata_errors or {}
                open_errors = open_errors or {}
                read_errors = read_errors or {}
                close_errors = close_errors or {}
                fstat_changes = fstat_changes or {}
                swap_on_open = swap_on_open or {}

                def capture(command, environment, cwd, timeout):
                    self.assertEqual(controller.environment, environment)
                    self.assertEqual(root, cwd)
                    self.assertEqual(15, timeout)
                    calls.append(command)
                    if command == ['/usr/bin/dpkg-query', '-L', 'ca-certificates']:
                        return 0, inventory, False
                    if command == ['/usr/bin/dpkg-query', '-W', '--showformat=${Version}\\n', 'ca-certificates']:
                        return 0, package_version, False
                    self.assertEqual(['/usr/bin/dpkg', '--verify', 'ca-certificates'], command)
                    return verification_status, verification, False

                def fixture_lstat(path):
                    if path in metadata_errors:
                        raise metadata_errors[path]
                    info = original_lstat(path)
                    if path.parent == approved:
                        changes = metadata.get(path, {})
                        return SimpleNamespace(**{
                            name: changes.get(name, 0 if name == 'st_uid' else getattr(info, name))
                            for name in ('st_mode', 'st_uid', 'st_size', 'st_dev', 'st_ino')
                        })
                    return info

                def fixture_open(path, flags, *args, **kwargs):
                    if path in swap_on_open:
                        path.unlink()
                        path.symlink_to(swap_on_open[path])
                    opened.append(path)
                    if path in open_errors:
                        raise open_errors[path]
                    descriptor = original_open(path, flags, *args, **kwargs)
                    descriptors[descriptor] = path
                    return descriptor

                def fixture_fstat(descriptor):
                    info = original_fstat(descriptor)
                    path = descriptors.get(descriptor)
                    if path is None:
                        return info
                    changes = {**metadata.get(path, {}), **fstat_changes.get(path, {})}
                    return SimpleNamespace(**{
                        name: changes.get(name, 0 if name == 'st_uid' else getattr(info, name))
                        for name in ('st_mode', 'st_uid', 'st_size', 'st_dev', 'st_ino')
                    })

                def fixture_read(descriptor, amount):
                    path = descriptors.get(descriptor)
                    if path is not None:
                        reads.append(path)
                        if path in read_errors:
                            raise read_errors[path]
                    return original_read(descriptor, amount)

                def fixture_close(descriptor):
                    path = descriptors.pop(descriptor, None)
                    original_close(descriptor)
                    if path in close_errors:
                        raise close_errors[path]

                output = io.StringIO()
                diagnostics = qualification.StageDiagnostics('acquire')
                result = error = None
                with (patch.object(qualification, 'PUBLIC_CA_DIRECTORY', approved),
                      patch.object(qualification.validate, 'capture_command', side_effect=capture),
                      patch.object(Path, 'lstat', fixture_lstat),
                      patch.object(qualification.os, 'open', fixture_open),
                      patch.object(qualification.os, 'fstat', fixture_fstat),
                      patch.object(qualification.os, 'read', fixture_read),
                      patch.object(qualification.os, 'close', fixture_close),
                      redirect_stdout(output)):
                    try:
                        with diagnostics.stage('public-ca'):
                            result = qualification.public_ca_bundle(controller, diagnostics)
                    except qualification.QualificationError as caught:
                        error = caught
                rendered = output.getvalue()
                self.assertNotIn(_DIAGNOSTIC_CANARY, rendered)
                self.assertNotIn(str(approved), rendered)
                rows = []
                for line in rendered.splitlines():
                    self.assertLessEqual(len(line), 512 if '"stage":"public-ca-file"' in line else 400)
                    self.assertTrue(line.startswith('RD9a diagnostic '))
                    rows.append(json.loads(line.removeprefix('RD9a diagnostic ')))
                self.assertLessEqual(sum(row['stage'] == 'public-ca-file' for row in rows), 299)
                return SimpleNamespace(result=result, error=error, rows=rows, calls=calls,
                                       opened=opened, reads=reads)

            def listing_for(names):
                return ('\n'.join(str(approved / name) for name in names) + '\n').encode('utf-8')

            def expected_inventory_hash(names):
                selected = sorted(str(approved / name).encode('utf-8') for name in names)
                return hashlib.sha256(b'RD9a public CA inventory v1\0' + b'\0'.join(selected) + b'\0').hexdigest()

            def rejected(listing, reason, *, category='verification-error', **options):
                outcome = invoke(listing, **options)
                self.assertIsNone(outcome.result)
                self.assertIsInstance(outcome.error, qualification.QualificationError)
                self.assertEqual(reason, outcome.rows[-1]['classification'])
                self.assertEqual(category, outcome.rows[-1]['category'])
                self.assertFalse(any(row['stage'] == 'public-ca' and row['status'] == 'passed'
                                     for row in outcome.rows))
                return outcome

            def file_rows(outcome):
                rows = [row for row in outcome.rows if row['stage'] == 'public-ca-file']
                self.assertTrue(rows)
                for row in rows:
                    self.assertEqual('failed', row['status'])
                    self.assertEqual('public-ca-file', row['classification'])
                    self.assertEqual('verification-error', row['category'])
                    self.assertTrue(1 <= row['certificate_ordinal'] <= 299)
                    self.assertRegex(row['certificate_name_sha256'], r'^[0-9a-f]{64}$')
                    self.assertTrue(set(row['ca_failures']) <= qualification.CA_FAILURES)
                return rows

            names = list(certificates)
            listed = [str(approved / name) for name in reversed(names)]
            listed += [str(outside), str(nested / 'ignored.crt'), str(root), str(approved)]
            complete = ('\n'.join(listed) + '\n').encode('utf-8')
            positive = invoke(complete)
            self.assertIsNone(positive.error)
            self.assertEqual(b''.join(certificates[name] for name in sorted(names)), positive.result)
            self.assertEqual([['/usr/bin/dpkg-query', '-L', 'ca-certificates'],
                              ['/usr/bin/dpkg-query', '-W', '--showformat=${Version}\\n', 'ca-certificates'],
                              ['/usr/bin/dpkg', '--verify', 'ca-certificates']], positive.calls)
            self.assertEqual(sorted(approved / name for name in names), positive.opened)
            self.assertEqual(sorted(approved / name for name in names), list(dict.fromkeys(positive.reads)))
            summary = [row for row in positive.rows if row['stage'] == 'public-ca-inventory']
            self.assertEqual(1, len(summary))
            self.assertEqual({'ca_package_version': version.decode('ascii').rstrip('\n'),
                              'certificate_count': len(names),
                              'inventory_sha256': expected_inventory_hash(names)},
                             {key: summary[0][key] for key in
                              ('ca_package_version', 'certificate_count', 'inventory_sha256')})
            ascii_only = (str(approved / 'ASCII_A.crt') + '\n').encode('ascii')
            self.assertEqual(certificates['ASCII_A.crt'], invoke(ascii_only).result)

            invalid = (
                (complete + b'/' + _DIAGNOSTIC_CANARY.encode() + b'\xff.crt\n',
                 'public-ca-inventory-encoding'),
                (ascii_only + b'/tmp/embedded\x00nul.crt\n', 'public-ca-inventory'),
                (ascii_only + b'/tmp/embedded\rreturn.crt\n', 'public-ca-inventory'),
                (ascii_only + b'\n', 'public-ca-inventory'),
                (ascii_only + b'relative.crt\n', 'public-ca-inventory'),
                (ascii_only.rstrip(b'\n'), 'public-ca-inventory'),
                (ascii_only + ascii_only, 'public-ca-inventory'),
                ((str(outside) + '\n').encode('utf-8'), 'public-ca-inventory'),
                ((str(approved) + '//ASCII_A.crt\n').encode('utf-8'), 'public-ca-inventory-encoding'),
            )
            for inventory, reason in invalid:
                with self.subTest(inventory=hashlib.sha256(inventory).hexdigest()[:12]):
                    rejected(inventory, reason, category='verification-error' if inventory in
                             (ascii_only + ascii_only, (str(outside) + '\n').encode('utf-8'))
                             else 'invalid-data')

            non_ascii = (str(approved / 'NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt') + '\n').encode('utf-8')
            rejected(non_ascii, 'public-ca-package-integrity', category='verification-error',
                     verification=non_ascii)
            rejected(non_ascii, 'public-ca-package-integrity', category='subprocess-exit',
                     verification_status=1, verification=non_ascii)

            for bad_version in (b'', b'1.2', b'1.2\nextra\n', b'1.2/invalid\n',
                                b'9' * 65 + b'\n', _DIAGNOSTIC_CANARY.encode() + b'\n',
                                b'1.2-\xff\n'):
                with self.subTest(package_version=hashlib.sha256(bad_version).hexdigest()[:12]):
                    outcome = rejected(ascii_only, 'public-ca-package-version', category='invalid-data',
                                       package_version=bad_version)
                    self.assertFalse(any(row['stage'] == 'public-ca-inventory' for row in outcome.rows))

            guard = (str(approved / 'ASCII_A.crt') + '\n').encode('ascii')
            tested = approved / 'ASCII_A.crt'
            original = tested.read_bytes()
            for condition, expected, failure in (
                ('directory', 'public-ca-file', 'nonregular'),
                ('symlink', 'public-ca-file', 'symlink'),
                ('owner', 'public-ca-file', 'incorrect-owner'),
                ('group-writable', 'public-ca-file', 'group-writable'),
                ('other-writable', 'public-ca-file', 'other-writable'),
                ('empty', 'public-ca-file', 'empty'),
                ('oversize', 'public-ca-file', 'oversize'),
                ('invalid-size', 'public-ca-file', 'invalid-size'),
                ('metadata-error', 'public-ca-file', 'metadata-error'),
                ('open-error', 'public-ca-file', 'read-error'),
                ('read-error', 'public-ca-file', 'read-error'),
                ('changed-during-read', 'public-ca-file', 'changed-during-read'),
                ('symlink-race', 'public-ca-file', 'symlink'),
                ('invalid-pem', 'public-ca-pem', 'invalid-pem'),
            ):
                with self.subTest(file_guard=condition):
                    tested.unlink()
                    options = {}
                    if condition == 'directory':
                        tested.mkdir()
                    elif condition == 'symlink':
                        tested.symlink_to(outside)
                    else:
                        tested.write_bytes(b'' if condition == 'empty' else
                                           b'X' * 16384 if condition == 'oversize' else
                                           b'not a PEM' if condition == 'invalid-pem' else original)
                        tested.chmod(0o660 if condition == 'group-writable' else
                                     0o606 if condition == 'other-writable' else 0o600)
                        if condition == 'owner':
                            options['metadata'] = {tested: {'st_uid': 1000}}
                        if condition == 'invalid-size':
                            options['metadata'] = {tested: {'st_size': -1}}
                        if condition == 'metadata-error':
                            options['metadata_errors'] = {
                                tested: PermissionError(errno.EACCES, _DIAGNOSTIC_CANARY)}
                        if condition == 'open-error':
                            options['open_errors'] = {
                                tested: PermissionError(errno.EACCES, _DIAGNOSTIC_CANARY)}
                        if condition == 'read-error':
                            options['read_errors'] = {
                                tested: PermissionError(errno.EACCES, _DIAGNOSTIC_CANARY)}
                        if condition == 'changed-during-read':
                            options['fstat_changes'] = {tested: {'st_ino': tested.stat().st_ino + 1}}
                        if condition == 'symlink-race':
                            options['swap_on_open'] = {tested: outside}
                    outcome = rejected(guard, expected, **options)
                    row, = file_rows(outcome)
                    self.assertIn(failure, row['ca_failures'])
                    self.assertEqual(1, row['certificate_ordinal'])
                    self.assertEqual(hashlib.sha256(str(tested).encode('utf-8')).hexdigest(),
                                     row['certificate_name_sha256'])
                    if condition == 'metadata-error':
                        self.assertEqual(errno.EACCES, row['errno'])
                        self.assertNotIn('file_mode', row)
                    if condition in ('open-error', 'read-error'):
                        self.assertEqual(errno.EACCES, row['errno'])
                    if condition not in ('open-error', 'read-error', 'changed-during-read',
                                         'symlink-race', 'invalid-pem'):
                        self.assertFalse(outcome.opened)
                        self.assertFalse(outcome.reads)
                    if condition == 'directory':
                        tested.rmdir()
                    else:
                        tested.unlink()
                    tested.write_bytes(original)

            # Metadata for every selected path is checked before any trusted read.
            second = approved / 'ASCII_Z.crt'
            tested.write_bytes(b'')
            tested.chmod(0o666)
            multi = rejected(listing_for(['ASCII_A.crt', 'ASCII_Z.crt']), 'public-ca-file',
                             metadata={tested: {'st_uid': 1000}, second: {'st_uid': 1000}})
            rows = file_rows(multi)
            self.assertEqual([1, 2], [row['certificate_ordinal'] for row in rows])
            self.assertEqual({'incorrect-owner', 'group-writable', 'other-writable', 'empty'},
                             set(rows[0]['ca_failures']))
            self.assertEqual(['incorrect-owner'], rows[1]['ca_failures'])
            self.assertEqual([], multi.opened)
            self.assertEqual([], multi.reads)
            tested.write_bytes(original)
            tested.chmod(0o600)

            large = rejected(guard, 'public-ca-file', metadata={tested: {'st_size': 100000}})
            capped, = file_rows(large)
            self.assertEqual('oversize', capped['ca_failures'][0])
            self.assertEqual(65536, capped['file_size'])
            self.assertTrue(capped['file_size_capped'])

            tested.write_bytes(b'not a PEM')
            close_failed = rejected(guard, 'public-ca-file',
                                    close_errors={tested: PermissionError(errno.EACCES, _DIAGNOSTIC_CANARY)})
            both, = file_rows(close_failed)
            self.assertEqual({'invalid-pem', 'read-error'}, set(both['ca_failures']))
            self.assertEqual(errno.EACCES, both['errno'])
            tested.write_bytes(original)

            output = io.StringIO()
            with redirect_stdout(output):
                qualification.StageDiagnostics('acquire').record(
                    'public-ca-file', 'failed', classification='public-ca-file', category='verification-error',
                    ca_package_version=_DIAGNOSTIC_CANARY, certificate_ordinal=300,
                    certificate_name_sha256=_DIAGNOSTIC_CANARY, ca_failures=[_DIAGNOSTIC_CANARY],
                    file_mode=0o200000, root_owned='yes', file_size=65537, file_size_capped='yes')
            bounded = json.loads(output.getvalue().removeprefix('RD9a diagnostic '))
            self.assertEqual({'operation', 'stage', 'status', 'classification', 'category'}, set(bounded))
            self.assertNotIn(_DIAGNOSTIC_CANARY, output.getvalue())

            second.write_bytes(b'not a PEM')
            mixed = rejected(listing_for(['ASCII_A.crt', 'ASCII_Z.crt']), 'public-ca-file',
                             metadata={tested: {'st_uid': 1000}})
            mixed_rows = file_rows(mixed)
            self.assertEqual([1, 2], [row['certificate_ordinal'] for row in mixed_rows])
            self.assertEqual(['incorrect-owner'], mixed_rows[0]['ca_failures'])
            self.assertEqual(['invalid-pem'], mixed_rows[1]['ca_failures'])
            self.assertNotIn(tested, mixed.opened)
            self.assertNotIn(tested, mixed.reads)
            self.assertEqual([second], mixed.opened)
            self.assertIn(second, mixed.reads)
            second.write_bytes(certificates['ASCII_Z.crt'])

            bulk = [f'bulk_{number:03d}.crt' for number in range(299)]
            for name in bulk:
                (approved / name).write_bytes(original)
            (approved / bulk[-1]).write_bytes(b'')
            full = rejected(listing_for(reversed(bulk)), 'public-ca-file',
                            metadata={approved / bulk[64]: {'st_uid': 1000}})
            self.assertEqual([65, 299], [row['certificate_ordinal'] for row in file_rows(full)])
            self.assertEqual(expected_inventory_hash(bulk),
                             next(row['inventory_sha256'] for row in full.rows
                                  if row['stage'] == 'public-ca-inventory'))
            for rejected_name in (bulk[64], bulk[298]):
                self.assertNotIn(approved / rejected_name, full.opened)
                self.assertNotIn(approved / rejected_name, full.reads)
            self.assertEqual(297, len(full.opened))
            self.assertEqual(297, len(set(full.reads)))

            # A failed admission prevents the outer acquisition operation from
            # creating its success receipt, even with a valid cached base image.
            admission = mixed
            self.assertIsInstance(admission.error, qualification.QualificationError)
            projection = {name: SimpleNamespace(mode='100644', data=(ROOT / name).read_bytes())
                          for name in qualification.PROJECTION}
            image = qualification.IMAGE
            inspection = {'RepoDigests': [image['repository'] + '@' + image['manifest']],
                          'Id': image['configuration'], 'Os': 'linux', 'Architecture': 'amd64',
                          'RootFS': {'Layers': [image['diff_id']]},
                          'Config': {'Env': qualification.BASE_ENV}}

            def reject_bundle(worker, _base, _lock):
                with worker.diagnostics.stage('public-ca'):
                    raise admission.error

            with (tempfile.TemporaryDirectory() as acquisition_root,
                  patch.object(qualification, 'SAFE_ROOT'),
                  patch.object(qualification, 'native_preflight'),
                  patch.object(qualification.Controller, 'server'),
                  patch.object(qualification.Controller, 'object', return_value=inspection),
                  patch.object(qualification, 'source_view', return_value=({}, projection)),
                  patch.object(qualification, 'pull_public_image'),
                  patch.object(qualification, 'download_bundle', side_effect=reject_bundle)):
                records = self.diagnostic_failure(qualification, 'acquire', root=acquisition_root)
                self.failed_stage(records, 'public-ca', classification='public-ca-file')
                self.assertFalse((Path(acquisition_root) / 'acquisition.json').exists())

    def test_lock_identity(self):
        import qualify_ssh as qualification

        lock_path = ROOT / 'toolchain/rd9a-noble-amd64.lock.json'
        raw = lock_path.read_bytes()
        lock = qualification.parse_lock(raw)
        self.check_acquisition_diagnostics(qualification)
        self.check_docker_pull_completion(qualification)
        self.check_public_ca_inventory(qualification)
        self.check_worker_diagnostics(qualification)
        endpoint, headers = qualification.anonymous_registry_request()
        self.assertEqual(headers, {'X-Registry-Auth': 'e30=', 'Content-Length': '0'})
        self.assertEqual(endpoint, '/v1.48/images/create?fromImage=docker.io%2Flibrary%2Fubuntu%40'
                         + qualification.IMAGE['manifest'].replace(':', '%3A') + '&platform=linux%2Famd64')
        registry = {'RegistryConfig': {'IndexConfigs': {'docker.io': {'Secure': True}},
                                       'InsecureRegistryCIDRs': ['127.0.0.0/8', '::1/128'], 'Mirrors': []}}
        qualification.verify_registry_config(registry)
        unsafe_registries = (
            {'HttpsProxy': 'http://synthetic-proxy.invalid'},
            {'RegistryConfig': registry['RegistryConfig'] | {'Mirrors': ['https://mirror.invalid']}},
            {'RegistryConfig': registry['RegistryConfig'] | {'InsecureRegistryCIDRs': ['192.0.2.0/24']}},
            {'RegistryConfig': registry['RegistryConfig'] | {'IndexConfigs': {'docker.io': {'Secure': False}}}},
        )
        for override in unsafe_registries:
            with self.assertRaisesRegex(RuntimeError, 'daemon-registry-trust'):
                qualification.verify_registry_config(registry | override)
        inventory = qualification.bundle_inventory(lock)
        self.assertEqual(qualification.acquisition_plan(lock).splitlines(),
                         [f"{name} {qualification.SNAPSHOT_URL}{source} {artifact['sha256']} {artifact['size']}"
                          for name, (source, artifact) in sorted(inventory.items())])
        inputs, output = Path('/tmp/fixture/input'), Path('/tmp/fixture/output')
        options = qualification.acquisition_options(inputs, output, 1000, 1001)
        self.assertEqual([options[index + 1] for index, option in enumerate(options) if option == '--mount'],
                         ['type=bind,source=/tmp/fixture/input,target=/acquire-input,readonly',
                          'type=bind,source=/tmp/fixture/output,target=/output'])
        for option in ('--pull=never', '--cap-drop=ALL', '--read-only', '--security-opt=no-new-privileges'):
            self.assertIn(option, options)
        with self.assertRaisesRegex(RuntimeError, 'acquisition-worker-user'):
            qualification.acquisition_options(inputs, output, 0, 1001)
        for field in ('image', 'snapshot', 'metadata', 'packages', 'installed', 'executables', 'linked_libraries'):
            missing = copy.deepcopy(lock)
            del missing[field]
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                qualification.parse_lock(json.dumps(missing).encode())
        changed = copy.deepcopy(lock)
        changed['packages'][0]['sha256'] = 'not-a-digest'
        with self.assertRaises(RuntimeError):
            qualification.parse_lock(json.dumps(changed).encode())
        changed = copy.deepcopy(lock)
        changed['packages'].append(changed['packages'][0])
        with self.assertRaises(RuntimeError):
            qualification.parse_lock(json.dumps(changed).encode())
        changed = copy.deepcopy(lock)
        changed['linked_libraries']['/tmp/libcrypto.so.3'] = '0' * 64
        with self.assertRaises(RuntimeError):
            qualification.parse_lock(json.dumps(changed).encode())
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder)
            fixture = b'public artifact fixture'
            identity = {'size': len(fixture), 'sha256': hashlib.sha256(fixture).hexdigest()}
            synthetic = {
                **lock,
                'metadata': [record | identity for record in lock['metadata']],
                'packages': [record | identity for record in lock['packages']],
            }
            for name in [record['name'] for record in synthetic['metadata']] + [
                    Path(record['path']).name for record in synthetic['packages']]:
                (bundle / name).write_bytes(fixture)
            qualification.verify_bundle(bundle, synthetic)
            target = bundle / synthetic['metadata'][0]['name']
            target.write_bytes(b'changed' + fixture[7:])

            def invalid_artifact(diagnostics):
                with diagnostics.stage('artifact-identity'):
                    qualification.verify_bundle(bundle, synthetic)

            self.failed_stage(self.diagnostic_failure(qualification, 'acquire', invalid_artifact),
                              'artifact-identity', classification='bundle-byte-identity')
            with self.assertRaises(RuntimeError):
                qualification.verify_bundle(bundle, synthetic)
            target.unlink()
            with self.assertRaises(RuntimeError):
                qualification.verify_bundle(bundle, synthetic)
            target.write_bytes(fixture)
            (bundle / 'unexpected.deb').write_bytes(fixture)
            with self.assertRaises(RuntimeError):
                qualification.verify_bundle(bundle, synthetic)

    def test_renderers_and_typed_inputs(self):
        apple, noble, server = self.client(), self.client(platform='noble'), self.server()
        self.assertNotIn('GSSAPIKeyExchange', apple.options)
        self.assertEqual('no', apple.options['UseKeychain'])
        self.assertNotIn('UseKeychain', noble.options)
        self.assertEqual('no', noble.options['GSSAPIKeyExchange'])
        self.assertEqual('no', server['GSSAPIKeyExchange'])
        self.assertEqual('/tmp/rd9a/authorized/%u', server['AuthorizedKeysFile'])
        self.assertEqual(self.policy.kex[0], server['KexAlgorithms'])
        self.assertEqual(','.join(self.policy.ciphers), noble.options['Ciphers'])
        self.assertTrue(ssh.render_client(noble).startswith('Host holy-server\n'))
        raw = ssh.render_server(server | {'ListenAddress': '127.0.0.1:2222', 'RekeyLimit': '0 0'})
        ssh.verify_server_effective(raw, server)
        ssh.verify_server_effective(raw + 'ForceCommand none\nSubsystem sftp /usr/lib/openssh/sftp-server\n', server)
        for change in ('AuthorizedKeysFile /tmp/extra\n', 'HostKey /tmp/alternate\n',
                       'HostCertificate /tmp/cert\n', 'ListenAddress 0.0.0.0:2222\n',
                       'AcceptEnv LANG\nAcceptEnv LC_*\n', 'AcceptEnv none\n', 'SetEnv RD9A_PROBE=server\n',
                       'ForceCommand /usr/bin/false\n', 'Subsystem sftp /usr/bin/false\n'):
            with self.subTest(change=change), self.assertRaises(tools.ToolError):
                ssh.verify_server_effective(raw + change, server)
        with self.assertRaisesRegex(tools.ToolError, 'ExposeAuthInfo'):
            ssh.verify_server_effective(raw.replace('ExposeAuthInfo no', 'ExposeAuthInfo yes'), server)
        for fields in ({'alias': '*'}, {'alias': '-F'}, {'user': 'root'}, {'port': True},
                       {'port': 65536}, {'known_hosts': '/tmp/key file'}, {'identity': '/tmp/%h'},
                       {'identity': '../local'}, {'identity': '/tmp/../local'},
                       {'identity': '/tmp/key\nProxyCommand true'}, {'address': '0.0.0.0'}):
            with self.subTest(fields=fields), self.assertRaises(tools.ToolError):
                self.client(**fields)
        for fields in ({'address': '*'}, {'address': '0.0.0.0'}, {'group': 'ops,root'},
                       {'host_key': '/tmp/keys#comments'}):
            with self.subTest(fields=fields), self.assertRaises(tools.ToolError):
                self.server(**fields)
        for path in ('/tmp/keys/shared', '/%u', '/tmp/%u/keys', '/tmp/%u/%u',
                     '/tmp/authorized/%u-backup', '/tmp/authorized/%h', '/tmp/../authorized/%u',
                     '/tmp/authorized/%u\nAcceptEnv RD9A_PROBE'):
            with self.subTest(path=path), self.assertRaises(tools.ToolError):
                self.server(authorized_keys_file=path)

    def check_subprocess_diagnostics(self, qualification):
        for outcome, category, details in (
            ((17, _DIAGNOSTIC_CANARY.encode(), False), 'subprocess-exit',
             {'exit_status': 17, 'truncated': False}),
            (subprocess.TimeoutExpired([_DIAGNOSTIC_CANARY], 2, output=_DIAGNOSTIC_CANARY.encode(),
                                       stderr=_DIAGNOSTIC_CANARY.encode()), 'subprocess-timeout', {}),
            ((0, _DIAGNOSTIC_CANARY.encode(), True), 'subprocess-output-truncated', {'truncated': True}),
        ):
            def fail_command(diagnostics):
                controller = object.__new__(qualification.Controller)
                controller.diagnostics = diagnostics
                if isinstance(outcome, Exception):
                    controller.capture = Mock(side_effect=outcome)
                else:
                    controller.capture = Mock(return_value=outcome)
                with diagnostics.stage('offline-package-installation'):
                    controller.checked('offline-package-install', 'start', '--attach')

            with self.subTest(category=category):
                records = self.diagnostic_failure(qualification, 'qualify', fail_command)
                self.failed_stage(records, 'offline-package-installation', category=category, **details)

        def dual_failure(diagnostics):
            controller = object.__new__(qualification.Controller)
            controller.diagnostics = diagnostics
            controller.checked = Mock(return_value=b'0' * 64)
            controller.capture = Mock(side_effect=OSError(errno.EIO, _DIAGNOSTIC_CANARY))
            with controller.container([], 'sha256:' + '0' * 64, [], create_stage='acquisition-container-creation'):
                with diagnostics.stage('artifact-identity'):
                    raise qualification.QualificationError(_DIAGNOSTIC_CANARY)

        records = self.diagnostic_failure(qualification, 'acquire', dual_failure)
        primary = self.failed_stage(records, 'artifact-identity', classification='verification-failed')
        cleanup = self.failed_stage(records, 'cleanup', category='os-error', errno=errno.EIO)
        self.assertLess(records.index(primary), records.index(cleanup))

        def fixture_cleanup_failure(diagnostics):
            receipt = {'worker_cleanup_failed': True, 'receipt': {'preflight': 'runtime-library-identity'}}
            with diagnostics.stage('mandatory-receipt'):
                qualification.render_protocol_report(json.dumps(receipt), 2, diagnostics=diagnostics)

        records = self.diagnostic_failure(qualification, 'qualify', fixture_cleanup_failure)
        self.failed_stage(records, 'cleanup', classification='fixture-runtime-cleanup')
        self.failed_stage(records, 'linked-library-identity', classification='runtime-library-identity', exit_status=2)

        def unsafe_details(diagnostics):
            with diagnostics.stage('fixture-isolation'):
                raise qualification.QualificationError(_DIAGNOSTIC_CANARY, category=_DIAGNOSTIC_CANARY,
                                                       errno=2 ** 80, http_status=2 ** 80)

        failure = self.failed_stage(self.diagnostic_failure(qualification, 'qualify', unsafe_details),
                                    'fixture-isolation')
        self.assertNotIn('errno', failure)
        self.assertNotIn('http_status', failure)

    def test_rejection_and_receipt_accounting(self):
        import qualify_ssh as qualification

        self.check_subprocess_diagnostics(qualification)

        refused = (b'debug1: Connection established.\n'
                   b'debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1\n'
                   b'Unable to negotiate with 127.0.0.1 port 22000: no matching key exchange method found. '
                   b'Their offer: curve25519-sha256\n')
        self.assertEqual('no-common-kex', qualification.classify_ssh_failure(255, refused, False))
        for status, output, truncated in ((0, refused, False), (124, refused, False),
                                          (255, refused, True), (255, refused.splitlines()[-1], False),
                                          (255, b'Connection refused\n', False),
                                          (255, b'Bad SSH2 KexAlgorithms\n', False),
                                          (255, refused + b'Connection refused\n', False)):
            self.assertIsNone(qualification.classify_ssh_failure(status, output, truncated))
        required = {'fixture.case'}
        complete = {'discovered': ['fixture.case'], 'started': 1, 'cases': [['fixture.case', 'passed']],
                    'fixtures': []}
        self.assertTrue(validation.evaluate_test_report(json.dumps(complete), required)[2])
        for outcome in ('skipped', 'failed', 'errored'):
            unsuccessful = complete | {'cases': [['fixture.case', outcome]]}
            self.assertFalse(validation.evaluate_test_report(json.dumps(unsuccessful), required)[2])
        missing = complete | {'started': 0, 'cases': []}
        self.assertFalse(validation.evaluate_test_report(json.dumps(missing), required)[2])
        duplicate = complete | {'started': 2, 'cases': complete['cases'] * 2}
        with self.assertRaises(tools.ToolError):
            validation.evaluate_test_report(json.dumps(duplicate), required)
        ids = sorted(qualification.PROTOCOL_IDS)
        no_events = {'cases': {'discovered': ids, 'started': len(ids),
                               'cases': [[name, 'passed'] for name in ids], 'fixtures': []},
                     'events': [], 'observations': [], 'linked_libraries': {'/usr/lib/libfixture.so': '0' * 64}}
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, 'fixture-missing-security-evidence'):
            qualification.render_protocol_report(json.dumps(no_events).encode(), 0)

        # A synthetic transcript exercises the parser. Its contents are never printed.
        case = qualification.ProtocolCases('test_P04_secondary_aead_and_completed_rekey')
        case.policy = self.policy
        case.observations = []
        case.host_key = Path('/run/rd9a/synthetic-host')
        case.fingerprint = lambda key: b'SHA256:fixture'
        kex, host = self.policy.kex[0], self.policy.host_key_algorithms[0]
        cipher = self.policy.ciphers[1]
        handshake = (
            f'debug1: kex: algorithm: {kex}\n'
            f'debug1: kex: host key algorithm: {host}\n'
            f'debug1: kex: server->client cipher: {cipher} MAC: <implicit> compression: none\n'
            f'debug1: kex: client->server cipher: {cipher} MAC: <implicit> compression: none\n'
            f'debug1: Server host key: {host} SHA256:fixture\n'
            'debug1: SSH2_MSG_NEWKEYS sent\n'
            'debug1: SSH2_MSG_NEWKEYS received\n'
        )
        transcript = (
            'debug1: Connection established.\n'
            'debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1\n'
            'debug3: kex_choose_conf: will use strict KEX ordering\n' + handshake +
            'Authenticated to 127.0.0.1 ([127.0.0.1]:22223) using "publickey".\n' + handshake
        ).encode()
        case.transport(qualification._ProtocolCapture(0, b'', transcript, False), cipher=cipher)
        observation = case.observations[0][1]
        self.assertTrue(qualification.verified_observation(observation, self.policy))
        self.assertEqual([False, True], [epoch['after_authentication'] for epoch in observation['exchanges']])
        self.assertEqual(cipher, observation['exchanges'][1]['directions'][0][1])
        for invalid in (
            observation | {'raw_transcript': 'fixture-private-diagnostics'},
            observation | {'strict_kex': False},
            {'kind': 'refusal', 'classification': 'no-common-kex', 'peer_offer': ['unchecked-algorithm']},
            {'kind': 'authenticated', 'method': 'publickey', 'user_signature': host,
             'observed_uid': 0, 'expected_uid': 1500},
        ):
            self.assertFalse(qualification.verified_observation(invalid, self.policy))
        incomplete = transcript.removesuffix(b'debug1: SSH2_MSG_NEWKEYS received\n')
        with self.assertRaisesRegex(qualification.ProtocolFailure, 'exchange-newkeys-proof'):
            case.transport(qualification._ProtocolCapture(0, b'', incomplete, False), cipher=cipher)
