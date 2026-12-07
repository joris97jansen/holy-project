"""Portable checks for the RD9a policy, source, and qualification contracts."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import copy
import errno
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import subprocess
import sys
import tarfile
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
            ca = root / 'toolchain/rd9a-public-ca.pem'
            self.assertIn('toolchain/rd9a-public-ca.pem', qualification.PROJECTION)
            original = ca.read_bytes()
            ca.write_bytes(original + b' ')
            with self.assertRaises(RuntimeError):
                qualification.verify_projection(root, identity)
            ca.write_bytes(original)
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
            self.assertLessEqual(len(line), 400)
            self.assertTrue(line.startswith('RD9a diagnostic '), 'unexpected diagnostic output')
            record = json.loads(line.removeprefix('RD9a diagnostic '))
            self.assertEqual(operation, record['operation'])
            self.assertLessEqual(set(record), {'operation', 'stage', 'status', 'classification', 'category',
                                              'exit_status', 'http_status', 'errno', 'truncated',
                                              'artifact_ordinal', 'certificate_count', 'ca_bundle_sha256'})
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

    def check_source_pinned_ca(self, qualification, lock):
        source_relative = 'toolchain/rd9a-public-ca.pem'
        source = (ROOT / source_relative).read_bytes()
        certificates = re.findall(
            rb'-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n',
            source, flags=re.DOTALL)
        self.assertGreaterEqual(len(certificates), 2)
        self.assertEqual(len(certificates), lock['public_ca']['certificate_count'])
        self.assertEqual(b''.join(certificates), source)
        self.assertEqual(len(source), lock['public_ca']['bundle_size'])
        self.assertEqual(hashlib.sha256(source).hexdigest(), lock['public_ca']['bundle_sha256'])
        self.assertIn(source_relative, qualification.PROJECTION)

        directory = './usr/share/ca-certificates/mozilla/'
        ascii_name = directory + 'ASCII_A.crt'
        utf8_name = directory + 'NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt'
        nested_name = directory + 'nested/ignored.crt'
        other_name = './usr/share/ca-certificates/other/ignored.crt'

        def member(name, data, **overrides):
            return {'name': name, 'data': data, 'mode': 0o644, 'uid': 0,
                    'gid': 0, 'type': tarfile.REGTYPE} | overrides

        def archive(entries, *, fmt=tarfile.PAX_FORMAT):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w', format=fmt) as container:
                for entry in entries:
                    info = tarfile.TarInfo(entry['name'])
                    info.uid = entry['uid']
                    info.gid = entry['gid']
                    info.mode = entry['mode']
                    info.type = entry['type']
                    info.linkname = entry.get('linkname', '')
                    data = entry['data']
                    if info.isreg():
                        info.size = len(data)
                        container.addfile(info, io.BytesIO(data))
                    else:
                        container.addfile(info)
            return output.getvalue()

        selected = [member(utf8_name, certificates[1]),
                    member(ascii_name, certificates[0])]
        raw = archive(selected + [member(other_name, certificates[0])])
        bundle, rows = qualification.derive_public_ca_from_tar(raw)
        self.assertEqual(b''.join(certificates[:2]), bundle)
        self.assertEqual([ascii_name.removeprefix('.'), utf8_name.removeprefix('.')],
                         [row['path'] for row in rows])
        self.assertEqual([{'path', 'size', 'sha256'}] * 2, [set(row) for row in rows])
        for row, certificate in zip(rows, certificates):
            self.assertEqual(len(certificate), row['size'])
            self.assertEqual(hashlib.sha256(certificate).hexdigest(), row['sha256'])
        self.assertEqual((bundle, rows), qualification.derive_public_ca_from_tar(raw))
        self.assertEqual((bundle, rows), qualification.derive_public_ca_from_tar(archive(list(reversed(selected)))))
        names = [row['path'].encode('utf-8') for row in rows]
        inventory_sha256 = hashlib.sha256(
            b'RD9a public CA inventory v1\0' + b'\0'.join(names) + b'\0').hexdigest()
        manifest_sha256 = hashlib.sha256(
            b'RD9a public CA certificate manifest v1\0' +
            json.dumps(rows, ensure_ascii=False, sort_keys=True,
                       separators=(',', ':')).encode('utf-8')).hexdigest()
        self.assertEqual(64, len(inventory_sha256))
        self.assertEqual(64, len(manifest_sha256))

        def reject(entries, *, fmt=tarfile.PAX_FORMAT, positive=True):
            with self.assertRaises((RuntimeError, ValueError, tarfile.TarError)):
                qualification.derive_public_ca_from_tar(archive(
                    ([selected[0]] if positive else []) + entries, fmt=fmt))

        for label, entries in (
            ('empty', []),
            ('duplicate member', [selected[0], selected[0]]),
            ('noncanonical alias', [member(utf8_name.removeprefix('./'), certificates[1])]),
            ('traversal', [member(directory + '../escape.crt', certificates[0])]),
            ('embedded traversal', [member(directory + 'nested/../escape.crt', certificates[0])]),
            ('nested selected directory', [member(nested_name, certificates[0])]),
            ('empty certificate stem', [member(directory + '.crt', certificates[0])]),
            ('symlink', [member(ascii_name, b'', type=tarfile.SYMTYPE,
                                linkname=other_name)]),
            ('hardlink', [member(ascii_name, b'', type=tarfile.LNKTYPE,
                                 linkname=other_name)]),
            ('special file', [member(ascii_name, b'', type=tarfile.FIFOTYPE)]),
            ('nonroot uid', [member(ascii_name, certificates[0], uid=1000)]),
            ('nonroot gid', [member(ascii_name, certificates[0], gid=1000)]),
            ('group writable', [member(ascii_name, certificates[0], mode=0o664)]),
            ('world writable', [member(ascii_name, certificates[0], mode=0o646)]),
            ('empty certificate', [member(ascii_name, b'')]),
            ('oversized certificate', [member(ascii_name, b'X' * 16384)]),
            ('invalid PEM', [member(ascii_name, b'not a certificate\n')]),
            ('invalid X509', [member(ascii_name,
                                    b'-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n')]),
        ):
            with self.subTest(archive=label):
                reject(entries, positive=label != 'empty')
        bulk = [member(directory + f'bulk_{number:03d}.crt', certificates[0])
                for number in range(300)]
        with self.subTest(archive='certificate count bound'):
            reject(bulk)

        second_ascii = directory + 'ASCII_B.crt'
        ustar = bytearray(archive([member(ascii_name, certificates[0]),
                                   member(second_ascii, certificates[1])], fmt=tarfile.USTAR_FORMAT))
        second_header = 512 + ((len(certificates[0]) + 511) // 512) * 512
        name_offset = ustar.index(b'ASCII_B.crt', second_header, second_header + 100)
        ustar[name_offset] = 0xff
        ustar[second_header + 148:second_header + 156] = b' ' * 8
        ustar[second_header + 148:second_header + 156] = (
            f'{sum(ustar[second_header:second_header + 512]):06o}\0 '.encode('ascii'))
        with self.subTest(archive='malformed UTF-8'):
            with self.assertRaises((RuntimeError, ValueError, UnicodeError, tarfile.TarError)):
                qualification.derive_public_ca_from_tar(bytes(ustar))
        with self.subTest(archive='truncated selected member'):
            two_members = archive([selected[0], selected[1]])
            second_header = 512 + ((len(certificates[1]) + 511) // 512) * 512
            with self.assertRaises((RuntimeError, ValueError, tarfile.TarError)):
                qualification.derive_public_ca_from_tar(two_members[:second_header + 600])

        package_bytes = b'synthetic authenticated public package bytes'
        synthetic = copy.deepcopy(lock)
        synthetic['public_ca']['package']['size'] = len(package_bytes)
        synthetic['public_ca']['package']['sha256'] = hashlib.sha256(package_bytes).hexdigest()
        qualification.verify_public_ca_package(package_bytes, synthetic)
        for changed in (package_bytes + b'!', b'changed' + package_bytes[7:]):
            with self.subTest(package='wrong size or SHA-256'), self.assertRaises(RuntimeError):
                qualification.verify_public_ca_package(changed, synthetic)

        with tempfile.TemporaryDirectory() as folder:
            project = Path(folder)
            pinned = project / source_relative
            pinned.parent.mkdir(parents=True)
            pinned.write_bytes(source)
            ambient = project / 'usr/share/ca-certificates/mozilla/ambient.crt'
            ambient.parent.mkdir(parents=True)
            ambient.write_bytes(certificates[0])
            ambient.chmod(0o777)
            original_open = qualification.os.open
            opened = []

            def pinned_only(path, *args, **kwargs):
                opened.append(Path(path))
                self.assertEqual(pinned, Path(path), 'ambient CA inventory was accessed')
                return original_open(path, *args, **kwargs)

            observed = io.StringIO()
            with redirect_stdout(observed), patch.object(qualification.os, 'open', side_effect=pinned_only):
                admitted = qualification.admit_public_ca(
                    project, lock, qualification.StageDiagnostics('acquire'))
            self.assertEqual(source, admitted)
            self.assertEqual([pinned], opened)
            observed_records = [json.loads(line.removeprefix('RD9a diagnostic '))
                                for line in observed.getvalue().splitlines()]
            self.assertEqual([{'operation': 'acquire', 'stage': 'public-ca-bundle', 'status': 'passed',
                               'certificate_count': len(certificates),
                               'ca_bundle_sha256': hashlib.sha256(source).hexdigest()}], observed_records)
            pinned.write_bytes(b'X' + source[1:])
            with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                qualification.admit_public_ca(project, lock, qualification.StageDiagnostics('acquire'))
            pinned.unlink()
            with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                qualification.admit_public_ca(project, lock, qualification.StageDiagnostics('acquire'))
            pinned.symlink_to(ambient)
            with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                qualification.admit_public_ca(project, lock, qualification.StageDiagnostics('acquire'))
            pinned.unlink()
            malformed = b'-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n'
            pinned.write_bytes(malformed)
            bad_lock = copy.deepcopy(lock)
            bad_lock['public_ca']['bundle_size'] = len(malformed)
            bad_lock['public_ca']['bundle_sha256'] = hashlib.sha256(malformed).hexdigest()
            bad_lock['public_ca']['certificate_count'] = 1
            with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                qualification.admit_public_ca(project, bad_lock, qualification.StageDiagnostics('acquire'))
            pinned.write_bytes(source)
            pinned.chmod(0o666)
            with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                qualification.admit_public_ca(project, lock, qualification.StageDiagnostics('acquire'))

        projection = {name: SimpleNamespace(mode='100644', data=(ROOT / name).read_bytes())
                      for name in qualification.PROJECTION}
        projection[source_relative].data = b'X' + source[1:]
        with (tempfile.TemporaryDirectory() as folder, patch.object(qualification, 'SAFE_ROOT'),
              patch.object(qualification, 'native_preflight'), patch.object(qualification, 'Controller'),
              patch.object(qualification, 'source_view', return_value=({}, projection)),
              patch.object(qualification, 'pull_public_image') as pull):
            records = self.diagnostic_failure(qualification, 'acquire', root=folder)
            self.failed_stage(records, 'public-ca', classification='public-ca-source')
            pull.assert_not_called()
            self.assertFalse((Path(folder) / 'acquisition.json').exists())

        ca_package = lock['public_ca']['package']
        self.assertEqual('noble-security', ca_package['pocket'])
        self.assertEqual('ca-certificates', ca_package['name'])
        self.assertEqual('all', ca_package['architecture'])
        self.assertNotIn(ca_package['path'], {row['path'] for row in lock['packages']})
        self.assertNotIn('ca-certificates', {row['name'] for row in lock['packages']})
        self.assertEqual(32, len(lock['packages']))
        self.assertEqual(38, len(qualification.bundle_inventory(lock)))
        self.assertNotIn(Path(ca_package['path']).name, qualification.bundle_inventory(lock))

        def stanza(package):
            return ''.join(f'{key}: {value}\n' for key, value in (
                ('Package', package['name']), ('Architecture', package['architecture']),
                ('Version', package['version']), ('Filename', package['path']),
                ('Size', package['size']), ('SHA256', package['sha256']))) + '\n'

        with tempfile.TemporaryDirectory() as folder:
            metadata = Path(folder)
            signed_lock = copy.deepcopy(lock)
            signed_lock['packages'] = []
            indexes = {pocket: '' for pocket in qualification.POCKETS}
            indexes[ca_package['pocket']] = stanza(ca_package)

            def write_metadata(contents):
                for pocket, index in contents.items():
                    encoded = lzma.compress(index.encode('utf-8'))
                    (metadata / f'{pocket}.Packages.xz').write_bytes(encoded)
                    (metadata / f'{pocket}.InRelease').write_text(
                        'Date: Fri, 04 Dec 2026 05:45:27 +0000\nOrigin: Ubuntu\nLabel: Ubuntu\n'
                        f'Suite: {pocket}\nCodename: noble\nComponents: main\nArchitectures: amd64\nSHA256:\n'
                        f' {hashlib.sha256(encoded).hexdigest()} {len(encoded)} {qualification.INDEX}\n',
                        encoding='ascii')

            write_metadata(indexes)
            qualification.verify_metadata(metadata, signed_lock)
            bad = dict(indexes)
            bad[ca_package['pocket']] = ''
            bad[next(pocket for pocket in qualification.POCKETS
                     if pocket != ca_package['pocket'])] = stanza(ca_package)
            write_metadata(bad)
            with self.assertRaises(RuntimeError):
                qualification.verify_metadata(metadata, signed_lock)
            for field, value in (
                ('Package', 'other-package'), ('Architecture', 'amd64'),
                ('Version', '0'), ('Filename', 'pool/main/other/other_0_all.deb'),
                ('Size', '1'), ('SHA256', '0' * 64)):
                with self.subTest(signed_package_field=field):
                    bad = dict(indexes)
                    bad[ca_package['pocket']] = stanza(ca_package).replace(
                        f'{field}: {ca_package[{"Package": "name", "Architecture": "architecture", "Version": "version", "Filename": "path", "Size": "size", "SHA256": "sha256"}[field]]}\n',
                        f'{field}: {value}\n', 1)
                    write_metadata(bad)
                    with self.assertRaises(RuntimeError):
                        qualification.verify_metadata(metadata, signed_lock)
            write_metadata(indexes)
            index_path = metadata / f'{ca_package["pocket"]}.Packages.xz'
            index_path.write_bytes(index_path.read_bytes() + b'!')
            with self.assertRaises(RuntimeError):
                qualification.verify_metadata(metadata, signed_lock)
            write_metadata(indexes)
            signed_path = metadata / f'{ca_package["pocket"]}.InRelease'
            valid_release = signed_path.read_text(encoding='ascii')
            for label, changed in (
                ('snapshot before release', valid_release.replace(
                    'Fri, 04 Dec 2026 05:45:27 +0000', 'Sat, 05 Dec 2026 00:00:00 +0000')),
                ('snapshot after expiry', valid_release.replace(
                    'SHA256:\n', 'Valid-Until: Fri, 04 Dec 2026 19:59:59 +0000\nSHA256:\n')),
                ('wrong origin label', valid_release.replace('Label: Ubuntu\n', 'Label: Other\n')),
                ('missing component', valid_release.replace('Components: main\n', 'Components: restricted\n')),
                ('missing architecture', valid_release.replace('Architectures: amd64\n', 'Architectures: arm64\n')),
            ):
                with self.subTest(signed_release=label):
                    signed_path.write_text(changed, encoding='ascii')
                    with self.assertRaises(RuntimeError):
                        qualification.verify_metadata(metadata, signed_lock)
            signed_path.write_text(valid_release, encoding='ascii')

        # The archive-keyring and signer check is separate from signed index
        # parsing; these synthetic receipts test rejection logic, not Canonical provenance.
        controller = Mock(root=Path('/tmp/rd9a-synthetic-signature'))
        controller.container.return_value = nullcontext('0' * 64)
        signature = (f'{qualification.KEYRING_SHA256}  {qualification.KEYRING}\n'.encode() +
                     b''.join(f'[GNUPG:] VALIDSIG {qualification.ARCHIVE_SIGNER} synthetic\n'.encode()
                              for _ in qualification.POCKETS))
        controller.checked.return_value = signature
        qualification.verify_archive_signatures(controller, qualification.IMAGE['configuration'])
        for bad in (signature.replace(qualification.ARCHIVE_SIGNER.encode(), b'0' * 40, 1),
                    signature.replace(qualification.KEYRING_SHA256.encode(), b'0' * 64, 1),
                    signature + b'[GNUPG:] REVKEYSIG synthetic\n'):
            with self.subTest(signature='rejected synthetic signer or keyring'):
                controller.checked.return_value = bad
                with self.assertRaises(RuntimeError):
                    qualification.verify_archive_signatures(
                        controller, qualification.IMAGE['configuration'])

    def test_lock_identity(self):
        import qualify_ssh as qualification

        lock_path = ROOT / 'toolchain/rd9a-noble-amd64.lock.json'
        raw = lock_path.read_bytes()
        lock = qualification.parse_lock(raw)
        duplicated = raw.replace(b'"public_ca": {', b'"public_ca": {}, "public_ca": {', 1)
        self.assertNotEqual(raw, duplicated)
        with self.assertRaises(tools.ToolError):
            qualification.parse_lock(duplicated)
        self.check_acquisition_diagnostics(qualification)
        self.check_docker_pull_completion(qualification)
        self.check_source_pinned_ca(qualification, lock)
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
        class WorkerReached(RuntimeError):
            pass

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            checked = {}

            @contextmanager
            def observe_worker(worker_options, _base, _argv, *, create_stage):
                self.assertEqual('acquisition-container-creation', create_stage)
                mount = next(worker_options[index + 1] for index, option in enumerate(worker_options)
                             if option == '--mount' and worker_options[index + 1].endswith(
                                 ',target=/acquire-input,readonly'))
                input_path = Path(mount.split(',')[1].removeprefix('source='))
                self.assertEqual((ROOT / 'toolchain/rd9a-public-ca.pem').read_bytes(),
                                 (input_path / 'public-ca.pem').read_bytes())
                self.assertEqual(0o644, (input_path / 'public-ca.pem').stat().st_mode & 0o777)
                self.assertEqual({'plan', 'apt.conf', 'public-ca.pem', 'empty'},
                                 {path.name for path in input_path.iterdir()})
                checked['scratch'] = input_path.parent
                raise WorkerReached()
                yield

            controller = SimpleNamespace(root=root, diagnostics=qualification.StageDiagnostics('acquire'),
                                         container=observe_worker)
            with redirect_stdout(io.StringIO()), self.assertRaises(WorkerReached):
                qualification.download_bundle(controller, qualification.IMAGE['configuration'], lock,
                                              (ROOT / 'toolchain/rd9a-public-ca.pem').read_bytes())
            self.assertFalse(checked['scratch'].exists())
            self.assertFalse((root / 'bundle').exists())
        self.assertEqual(2, lock['schema_version'])
        self.assertEqual({'package', 'certificate_count', 'inventory_sha256',
                          'certificate_manifest_sha256', 'bundle_size', 'bundle_sha256'},
                         set(lock['public_ca']))
        self.assertEqual({'pocket', 'name', 'architecture', 'version', 'path', 'size', 'sha256'},
                         set(lock['public_ca']['package']))
        for field in ('image', 'snapshot', 'metadata', 'packages', 'installed', 'executables',
                      'linked_libraries', 'public_ca'):
            missing = copy.deepcopy(lock)
            del missing[field]
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                qualification.parse_lock(json.dumps(missing).encode())
        for mutation in ('unknown public CA field', 'missing public CA identity',
                         'wrong bundle digest', 'wrong package pocket', 'wrong schema revision'):
            changed = copy.deepcopy(lock)
            if mutation == 'unknown public CA field':
                changed['public_ca']['extra'] = True
            elif mutation == 'missing public CA identity':
                del changed['public_ca']['certificate_manifest_sha256']
            elif mutation == 'wrong bundle digest':
                changed['public_ca']['bundle_sha256'] = 'not-a-digest'
            elif mutation == 'wrong package pocket':
                changed['public_ca']['package']['pocket'] = 'noble-updates'
            else:
                changed['schema_version'] = 1
            with self.subTest(lock=mutation), self.assertRaises(RuntimeError):
                qualification.parse_lock(json.dumps(changed).encode())
        changed = copy.deepcopy(lock)
        changed['packages'][0]['sha256'] = 'not-a-digest'
        with self.assertRaises(RuntimeError):
            qualification.parse_lock(json.dumps(changed).encode())
        changed = copy.deepcopy(lock)
        changed['packages'].append(changed['packages'][0])
        with self.assertRaises(RuntimeError):
            qualification.parse_lock(json.dumps(changed).encode())
        changed = copy.deepcopy(lock)
        changed['packages'].append({key: value for key, value in lock['public_ca']['package'].items()
                                    if key != 'pocket'})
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

    def check_fixture_install_receipts(self, qualification):
        lock = qualification.parse_lock((ROOT / qualification.LOCK).read_bytes())
        phases = qualification.FIXTURE_PHASES
        self.assertEqual((
            'offline-dependency-inventory', 'service-start-suppression',
            'apt-transaction-preparation', 'apt-dependency-resolution',
            'apt-dpkg-installation', 'generated-host-key-removal',
            'synthetic-account-creation', 'synthetic-pam-configuration',
        ), phases)

        def marker(phase, status):
            return f'RD9a fixture phase={phase} status={status}\n'.encode('ascii')

        def complete():
            return b''.join(marker(phase, status) for phase in phases for status in ('started', 'passed'))

        output = io.StringIO()
        with redirect_stdout(output):
            qualification.parse_fixture_install(complete(), 0, False,
                                                qualification.StageDiagnostics('qualify'), lock)
        rows = [json.loads(line.removeprefix('RD9a diagnostic ')) for line in output.getvalue().splitlines()]
        self.assertEqual([(phase, 'passed') for phase in phases],
                         [(row['stage'], row['status']) for row in rows if row['status'] == 'passed'])
        self.assertTrue(all(len(line) <= 400 and line.startswith('RD9a diagnostic ')
                            for line in output.getvalue().splitlines()))

        def fail(receipt, status=0, truncated=False):
            def scenario(diagnostics):
                with diagnostics.stage('offline-package-installation'):
                    qualification.parse_fixture_install(receipt, status, truncated, diagnostics, lock)
            return self.diagnostic_failure(qualification, 'qualify', scenario)

        for index, phase in enumerate(phases):
            preceding = b''.join(marker(name, state) for name in phases[:index]
                                 for state in ('started', 'passed'))
            with self.subTest(failed_phase=phase):
                records = fail(preceding + marker(phase, 'started') +
                               b'E: ' + _DIAGNOSTIC_CANARY.encode() + b'\n', 43)
                self.failed_stage(records, phase, classification='fixture-unclassified-failure',
                                  category='subprocess-exit', exit_status=43)
                self.failed_stage(records, 'offline-package-installation', exit_status=43)

        for label, receipt, status, truncated in (
            ('missing', b'', 0, False),
            ('progress-only', marker(phases[0], 'started'), 0, False),
            ('duplicate', marker(phases[0], 'started') * 2, 0, False),
            ('out-of-order', marker(phases[1], 'started') + complete(), 0, False),
            ('malformed', b'RD9a fixture phase=' + _DIAGNOSTIC_CANARY.encode() + b' status=passed\n', 0, False),
            ('nonzero-after-complete', complete(), 100, False),
            ('truncated', complete(), 0, True),
        ):
            with self.subTest(label=label):
                records = fail(receipt, status, truncated)
                self.failed_stage(records, 'offline-package-installation')
                self.assertFalse(any(row['stage'] == 'fixture-image-sealing' and row['status'] == 'passed'
                                     for row in records))

        before_apt = b''.join(marker(phase, state) for phase in phases[:4]
                              for state in ('started', 'passed'))
        apt_started = before_apt + marker('apt-dpkg-installation', 'started')
        inventory_names = sorted(qualification.bundle_inventory(lock))
        package_rows = {row['name']: row for row in lock['packages']}
        def artifact_ordinal(name):
            return inventory_names.index(Path(package_rows[name]['path']).name) + 1
        adduser_ordinal = artifact_ordinal('adduser')
        adduser_archive = Path(package_rows['adduser']['path']).name.encode('ascii')
        cases = (
            ('apt-local-path-not-absolute',
             b"E: Internal Error, Pathname to install is not absolute 'adduser_3.137ubuntu1_all.deb'\n",
             'apt-local-path-not-absolute', adduser_ordinal),
            ('apt-dependency-resolution',
             b'E: Unable to correct problems, you have held broken packages.\n',
             'apt-dependency-resolution', None),
            ('package-configuration-failed',
             b'dpkg: error processing package adduser (--configure):\n',
             'package-configuration-failed', adduser_ordinal),
            ('package-unpack-failed',
             b'dpkg: error processing archive /deps/' + adduser_archive + b' (--install):\n',
             'apt-dpkg-install-failed', adduser_ordinal),
            ('dpkg-generic-failure',
             b'E: Sub-process /usr/bin/dpkg returned an error code (1)\n',
             'apt-dpkg-install-failed', None),
            ('unknown-error', b'E: ' + _DIAGNOSTIC_CANARY.encode() + b'\n',
             'fixture-unclassified-failure', None),
        )
        for label, detail, classification, ordinal in cases:
            with self.subTest(label=label):
                records = fail(apt_started + detail, 100)
                fields = {'classification': classification, 'category': 'subprocess-exit', 'exit_status': 100}
                if ordinal is not None:
                    fields['artifact_ordinal'] = ordinal
                self.failed_stage(records, 'apt-dpkg-installation', **fields)
                self.failed_stage(records, 'offline-package-installation', exit_status=100)

        for name, expected in (('openssh-client', 26), ('openssh-server', 27), ('python3', 35)):
            with self.subTest(package=name):
                self.assertEqual(expected, artifact_ordinal(name))
                archive = Path(package_rows[name]['path']).name.encode('ascii')
                for detail, classification in (
                    (b'dpkg: error processing package ' + name.encode('ascii') + b' (--configure):\n',
                     'package-configuration-failed'),
                    (b'dpkg: error processing archive /deps/' + archive + b' (--install):\n',
                     'apt-dpkg-install-failed'),
                ):
                    records = fail(apt_started + detail, 100)
                    self.failed_stage(records, 'apt-dpkg-installation', classification=classification,
                                      artifact_ordinal=expected)

        records = fail(apt_started + b'E: ' + _DIAGNOSTIC_CANARY.encode() + b'\n', 100)
        self.assertTrue(all(_DIAGNOSTIC_CANARY not in json.dumps(row) for row in records))

        def fixture_controller(diagnostics, receipt, status, *, cleanup_error=False):
            controller = Mock(root=Path('/tmp/rd9a-fixture'), diagnostics=diagnostics)
            controller.container.return_value = nullcontext('0' * 64)
            controller.object.return_value = {
                'Image': qualification.IMAGE['configuration'],
                'Config': {'Image': qualification.IMAGE['configuration']},
                'HostConfig': {'NetworkMode': 'none', 'Privileged': False,
                               'SecurityOpt': ['no-new-privileges', 'apparmor=docker-default'], 'PortBindings': {},
                               'PublishAllPorts': False, 'PidMode': '', 'UTSMode': ''},
                'Mounts': [{'Type': 'bind', 'Destination': '/deps', 'RW': False,
                            'Source': str(controller.root / 'bundle')}],
                'AppArmorProfile': 'docker-default',
            }
            start = receipt if isinstance(receipt, Exception) else (status, receipt, False)
            controller.capture.side_effect = [start, (0, b'', False)]

            def checked(reason, *args, **_kwargs):
                if reason == 'fixture-seal':
                    return ('sha256:' + '0' * 64).encode('ascii')
                if reason == 'fixture-image-cleanup' and cleanup_error:
                    raise OSError(errno.EIO, _DIAGNOSTIC_CANARY)
                return b''

            controller.checked.side_effect = checked
            return controller

        diagnostics = qualification.StageDiagnostics('qualify')
        controller = fixture_controller(diagnostics, complete(), 0)
        with redirect_stdout(io.StringIO()), qualification.fixture_image(controller,
                qualification.IMAGE['configuration'], lock) as image:
            self.assertEqual('sha256:' + '0' * 64, image)
        self.assertEqual(1, sum(call.args[0] == 'fixture-seal' for call in controller.checked.call_args_list))
        create_options, _image, argv = controller.container.call_args.args
        self.assertIn('--security-opt=apparmor=docker-default', create_options)
        self.assertIn('--security-opt=no-new-privileges', create_options)
        self.assertEqual(qualification.INSTALL_APPARMOR_GUARD + qualification.INSTALL, argv[1])

        for field in ('Image', 'Config.Image'):
            controller = None

            def wrong_base(diagnostics):
                nonlocal controller
                controller = fixture_controller(diagnostics, complete(), 0)
                if field == 'Image':
                    controller.object.return_value['Image'] = 'sha256:' + '1' * 64
                else:
                    controller.object.return_value['Config']['Image'] = 'sha256:' + '1' * 64
                with qualification.fixture_image(controller, qualification.IMAGE['configuration'], lock):
                    self.fail('unexpected base image must not construct a fixture')

            with self.subTest(wrong_base_field=field):
                records = self.diagnostic_failure(qualification, 'qualify', wrong_base)
                self.failed_stage(records, 'fixture-container-isolation',
                                  classification='fixture-effective-isolation')
                self.assertFalse(any(call.args[0] == 'fixture-seal' for call in controller.checked.call_args_list))
                self.assertFalse(any(call.args[0] == 'start' for call in controller.capture.call_args_list))

        for profile in (None, '', 'unconfined', 'wrong-profile'):
            controller = None

            def wrong_apparmor(diagnostics):
                nonlocal controller
                controller = fixture_controller(diagnostics, complete(), 0)
                controller.object.return_value['AppArmorProfile'] = profile
                with qualification.fixture_image(controller, qualification.IMAGE['configuration'], lock):
                    self.fail('unapproved AppArmor profile must not construct a fixture')

            with self.subTest(apparmor_profile=profile):
                records = self.diagnostic_failure(qualification, 'qualify', wrong_apparmor)
                self.failed_stage(records, 'fixture-container-isolation',
                                  classification='fixture-effective-isolation')
                self.assertFalse(any(call.args[0] == 'start' for call in controller.capture.call_args_list))
                self.assertFalse(any(call.args[0] == 'fixture-seal' for call in controller.checked.call_args_list))
        for options in (['no-new-privileges'],
                        ['no-new-privileges', 'apparmor=unconfined'],
                        ['apparmor=docker-default']):
            controller = None

            def wrong_options(diagnostics):
                nonlocal controller
                controller = fixture_controller(diagnostics, complete(), 0)
                controller.object.return_value['HostConfig']['SecurityOpt'] = options
                with qualification.fixture_image(controller, qualification.IMAGE['configuration'], lock):
                    self.fail('unapproved security option must not construct a fixture')

            with self.subTest(security_options=options):
                records = self.diagnostic_failure(qualification, 'qualify', wrong_options)
                self.failed_stage(records, 'fixture-container-isolation',
                                  classification='fixture-effective-isolation')
                self.assertFalse(any(call.args[0] == 'start' for call in controller.capture.call_args_list))
                self.assertFalse(any(call.args[0] == 'fixture-seal' for call in controller.checked.call_args_list))

        failures = (
            ('apt-error', apt_started + b'E: ' + _DIAGNOSTIC_CANARY.encode() + b'\n', 100, False),
            ('missing-receipt', b'', 0, False),
            ('timeout', subprocess.TimeoutExpired([_DIAGNOSTIC_CANARY], 2,
                                                 output=_DIAGNOSTIC_CANARY.encode()), 0, False),
            ('apt-error-plus-cleanup', apt_started + b'E: ' + _DIAGNOSTIC_CANARY.encode() + b'\n', 100, True),
        )
        for label, receipt, status, cleanup_error in failures:
            controller = None

            def failed_fixture(diagnostics):
                nonlocal controller
                controller = fixture_controller(diagnostics, receipt, status, cleanup_error=cleanup_error)
                with qualification.fixture_image(controller, qualification.IMAGE['configuration'], lock):
                    self.fail('failed installation must not produce an image')

            with self.subTest(label=label):
                records = self.diagnostic_failure(qualification, 'qualify', failed_fixture)
                self.failed_stage(records, 'offline-package-installation', **(
                    {'category': 'subprocess-timeout'} if label == 'timeout' else
                    {'classification': 'fixture-install-receipt'} if label == 'missing-receipt' else
                    {'exit_status': 100}))
                self.assertEqual(0, sum(call.args[0] == 'fixture-seal'
                                        for call in controller.checked.call_args_list))
                self.assertFalse(any(row['stage'] == 'fixture-image-sealing' for row in records))
                cleanup = [row for row in records if row['stage'] == 'cleanup'
                           and row['status'] in {'passed', 'failed'}]
                self.assertEqual(1, len(cleanup))
                self.assertEqual('failed' if cleanup_error else 'passed', cleanup[0]['status'])
                if cleanup_error:
                    self.failed_stage(records, 'cleanup', category='os-error', errno=errno.EIO)

    def check_actual_fixture_shell_guards(self, qualification):
        """Execute the shipped guard expressions with disposable paths and identities."""
        lock = qualification.parse_lock((ROOT / qualification.LOCK).read_bytes())
        lines = qualification.INSTALL.splitlines()
        functions = '\n'.join(line for line in lines if line.startswith(('phase_start()', 'phase_pass()')))
        self.assertEqual(2, len(functions.splitlines()))

        def phase_body(phase):
            begin = lines.index(f'phase_start {phase}')
            end = lines.index(f'phase_pass {phase}', begin)
            return lines[begin + 1:end]

        def marker(phase, status):
            return f'RD9a fixture phase={phase} status={status}\n'.encode('ascii')

        with tempfile.TemporaryDirectory(prefix='rd9a-shell-guards-') as scratch:
            scratch = Path(scratch)
            def run(phase, commands, environment, *, passes, prelude=''):
                script = (functions + '\n' + prelude + '\nphase_start ' + phase + '\n'
                          + commands + '\nphase_pass ' + phase + '\n')
                result = subprocess.run(['/bin/sh', '-ec', script], cwd=scratch,
                                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', **environment},
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5, check=False)
                self.assertLessEqual(len(result.stdout), 4096)
                self.assertIn(marker(phase, 'started'), result.stdout)
                if passes:
                    self.assertEqual(0, result.returncode)
                    self.assertIn(marker(phase, 'passed'), result.stdout)
                else:
                    self.assertNotEqual(0, result.returncode)
                    self.assertNotIn(marker(phase, 'passed'), result.stdout)
                    prefix = b''.join(marker(name, state) for name in qualification.FIXTURE_PHASES[
                        :qualification.FIXTURE_PHASES.index(phase)] for state in ('started', 'passed'))
                    diagnostics = qualification.StageDiagnostics('qualify')
                    observed = io.StringIO()
                    with redirect_stdout(observed), self.assertRaises(qualification.QualificationError):
                        qualification.parse_fixture_install(prefix + result.stdout, result.returncode,
                                                            False, diagnostics, lock)
                    self.assertNotIn('fixture-image-sealing', observed.getvalue())
                return result

            # The entire dependency guard block is extracted from INSTALL. Only the
            # glob root is replaced, so /bin/sh evaluates the actual test commands.
            deps = scratch / 'deps'
            deps.mkdir()
            archives = [deps / f'{index:02}.deb' for index in range(32)]
            for archive in archives:
                archive.write_bytes(b'fixture')
            dependency = '\n'.join(phase_body('offline-dependency-inventory'))
            self.assertIn('for archive do', dependency)
            self.assertIn('[ -f "$archive" ] || exit 1', dependency)
            self.assertIn('[ -r "$archive" ] || exit 1', dependency)
            dependency = dependency.replace('/deps/*.deb', '"$RD9A_TEST_DEPS"/*.deb')
            env = {'RD9A_TEST_DEPS': str(deps)}
            run('offline-dependency-inventory', dependency, env, passes=True)
            archives[-1].unlink()
            run('offline-dependency-inventory', dependency, env, passes=False)
            archives[-1].write_bytes(b'fixture')
            for index in (0, 31):
                with self.subTest(dependency='regular-file', position=index):
                    archives[index].unlink()
                    archives[index].mkdir()
                    run('offline-dependency-inventory', dependency, env, passes=False)
                    archives[index].rmdir()
                    archives[index].write_bytes(b'fixture')
                with self.subTest(dependency='readable-file', position=index):
                    archives[index].chmod(0)
                    try:
                        run('offline-dependency-inventory', dependency, env, passes=False)
                    finally:
                        archives[index].chmod(0o600)

            bin_dir = scratch / 'bin'
            var_dir = scratch / 'var'
            bin_dir.mkdir()
            (var_dir / 'dpkg').mkdir(parents=True)
            (var_dir / 'archives').mkdir()
            for name in ('apt-get', 'dpkg'):
                program = bin_dir / name
                program.write_text('#!/bin/sh\nexit 0\n')
                program.chmod(0o700)
            preparation = '\n'.join(phase_body('apt-transaction-preparation'))
            for source, target in (('/usr/bin/apt-get', '"$RD9A_TEST_BIN/apt-get"'),
                                   ('/usr/bin/dpkg', '"$RD9A_TEST_BIN/dpkg"'),
                                   ('/var/lib/dpkg', '"$RD9A_TEST_VAR/dpkg"'),
                                   ('/var/cache/apt/archives', '"$RD9A_TEST_VAR/archives"')):
                self.assertIn(source, preparation)
                preparation = preparation.replace(source, target)
            env = {'RD9A_TEST_BIN': str(bin_dir), 'RD9A_TEST_VAR': str(var_dir)}
            run('apt-transaction-preparation', preparation, env, passes=True)
            for path in (bin_dir / 'apt-get', bin_dir / 'dpkg', var_dir / 'dpkg', var_dir / 'archives'):
                with self.subTest(preparation=path.name, location=path.parent.name):
                    if path.is_dir():
                        path.rmdir()
                    else:
                        path.unlink()
                    run('apt-transaction-preparation', preparation, env, passes=False)
                    if path.parent == bin_dir:
                        path.write_text('#!/bin/sh\nexit 0\n')
                        path.chmod(0o700)
                    else:
                        path.mkdir()

            host = phase_body('generated-host-key-removal')
            start = host.index('set -- /etc/ssh/ssh_host_*')
            postremoval = '\n'.join(host[start:])
            postremoval = postremoval.replace('set -- /etc/ssh/ssh_host_*',
                                              'set -- "$RD9A_TEST_ETC"/ssh_host_*')
            postremoval = postremoval.replace("'/etc/ssh/ssh_host_*'", '"$RD9A_TEST_ETC/ssh_host_*"')
            postremoval = postremoval.replace('/usr/sbin/policy-rc.d',
                                              '"$RD9A_TEST_ETC/policy-rc.d"')
            etc = scratch / 'etc'
            etc.mkdir()
            env = {'RD9A_TEST_ETC': str(etc)}
            run('generated-host-key-removal', postremoval, env, passes=True)
            for count in (1, 2):
                for number in range(count):
                    (etc / f'ssh_host_{number}').write_bytes(b'fixture')
                with self.subTest(remaining_host_keys=count):
                    run('generated-host-key-removal', postremoval, env, passes=False)
                for number in range(count):
                    (etc / f'ssh_host_{number}').unlink()
            policy_path = etc / 'policy-rc.d'
            policy_path.write_text('#!/bin/sh\nexit 101\n')
            policy_path.chmod(0o700)
            run('generated-host-key-removal', postremoval, env, passes=False)
            before_removal = next(line for line in host if line.startswith('[ -x /usr/sbin/policy-rc.d ]'))
            before_removal = before_removal.replace('/usr/sbin/policy-rc.d',
                                                    '"$RD9A_TEST_ETC/policy-rc.d"')
            run('generated-host-key-removal', before_removal, env, passes=True)
            policy_path.unlink()
            run('generated-host-key-removal', before_removal, env, passes=False)

            account = phase_body('synthetic-account-creation')
            uid_checks = [line for line in account if '/usr/bin/id -u' in line]
            self.assertEqual(2, len(uid_checks))
            uid_checks = '\n'.join(uid_checks).replace('/usr/bin/id', 'rd9a_test_id')
            uid_prelude = ("rd9a_test_id() { case \"$2\" in "
                           "rd9a) printf '%s\\n' \"$RD9A_TEST_UID1\" ;; "
                           "rd9a-client) printf '%s\\n' \"$RD9A_TEST_UID2\" ;; "
                           "*) exit 1 ;; esac; }")
            run('synthetic-account-creation', uid_checks,
                {'RD9A_TEST_UID1': '1500', 'RD9A_TEST_UID2': '1501'}, passes=True,
                prelude=uid_prelude)
            for first, second in (('1499', '1501'), ('1500', '1499')):
                with self.subTest(account_uids=(first, second)):
                    run('synthetic-account-creation', uid_checks,
                        {'RD9A_TEST_UID1': first, 'RD9A_TEST_UID2': second}, passes=False,
                        prelude=uid_prelude)

            # The worker must observe an enforced Docker profile before INSTALL.
            self.assertIn('/proc/self/attr/current', qualification.INSTALL_APPARMOR_GUARD)
            profile = scratch / 'apparmor-profile'
            guard = qualification.INSTALL_APPARMOR_GUARD.replace('/proc/self/attr/current',
                                                                 '"$RD9A_TEST_PROFILE"')
            for value, passes in (('docker-default (enforce)\n', True),
                                  ('unconfined\n', False),
                                  ('docker-default (complain)\n', False)):
                with self.subTest(worker_apparmor=value.strip()):
                    profile.write_text(value)
                    result = subprocess.run(['/bin/sh', '-ec', guard + '\nprintf "admitted\\n"\n'],
                                            cwd=scratch, env={'PATH': '/usr/bin:/bin',
                                                              'RD9A_TEST_PROFILE': str(profile)},
                                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                            timeout=5, check=False)
                    self.assertEqual(0 if passes else 1, result.returncode)
                    self.assertEqual(b'admitted\n' if passes else b'', result.stdout)
            profile.unlink()
            missing = subprocess.run(['/bin/sh', '-ec', guard + '\nprintf "admitted\\n"\n'],
                                     cwd=scratch, env={'PATH': '/usr/bin:/bin',
                                                       'RD9A_TEST_PROFILE': str(profile)},
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5,
                                     check=False)
            self.assertNotEqual(0, missing.returncode)
            self.assertNotIn(b'admitted', missing.stdout)

    def check_p10_executable_scratch(self, qualification):
        """Admit only the fixture's single executable private /dev tmpfs."""
        row = '32 21 0:7 / /dev rw,nosuid,relatime - tmpfs tmpfs rw\n'
        self.assertTrue(qualification.p10_private_executable_mount(row))
        for invalid in (
            row.replace('rw,nosuid,relatime', 'rw,nosuid,noexec,relatime'),
            row.replace('rw,nosuid,relatime', 'ro,nosuid,relatime'),
            row.replace('rw,nosuid,relatime', 'rw,relatime'),
            row.replace(' - tmpfs tmpfs rw', ' - ext4 /dev/synthetic rw'),
            row + row.replace('32 21', '33 21'),
            '32 21 0:7 / /tmp rw,nosuid,relatime - tmpfs tmpfs rw\n',
        ):
            with self.subTest(mountinfo=invalid):
                self.assertFalse(qualification.p10_private_executable_mount(invalid))

    def check_p10_fallback_evidence(self, qualification):
        """Keep comparator and policy-client proof independently attributable and fail closed."""
        q = qualification
        canary = _DIAGNOSTIC_CANARY.encode()
        methods = b'debug1: Authentications that can continue: publickey,password,keyboard-interactive\n'
        selected = b'debug1: Next authentication method: password\n'
        denied = b'rd9a@127.0.0.1: Permission denied (publickey,password,keyboard-interactive).\n'
        comparator_raw = methods + selected + methods + canary + b'\n' + denied
        comparator_receipt = q._ProtocolCapture(255, b'', comparator_raw, False)
        comparator = q.p10_comparator_evidence(comparator_receipt, True, True)
        self.assertEqual({
            'exit_status': 255, 'output_empty': True, 'askpass_marker_created': True,
            'method_advertisement_present': True, 'advertised_methods_expected': True,
            'password_selected': True, 'server_password_refused': True, 'expected_refusal': True,
            'failure_classification': 'passed',
        }, comparator)
        q.require_p10_comparator(comparator)
        self.assertNotIn(_DIAGNOSTIC_CANARY, json.dumps(comparator))
        self.assertTrue(q.verified_observation({'kind': 'fallback-comparator', **comparator}, self.policy))
        for field, value, reason in (
            ('exit_status', 0, 'fallback-comparator-exit-status'),
            ('output_empty', False, 'fallback-comparator-output'),
            ('askpass_marker_created', False, 'fallback-comparator-askpass-marker'),
            ('method_advertisement_present', False, 'fallback-comparator-advertisement-missing'),
            ('advertised_methods_expected', False, 'fallback-comparator-advertised-methods'),
            ('password_selected', False, 'fallback-comparator-password-not-selected'),
            ('server_password_refused', False, 'fallback-comparator-server-password-not-refused'),
            ('expected_refusal', False, 'fallback-comparator-refusal'),
        ):
            with self.subTest(comparator_field=field):
                altered = comparator | {field: value}
                self.assertEqual(reason, q.p10_comparator_classification(altered))
                with self.assertRaisesRegex(q.ProtocolFailure, 'fallback-comparator-classification-inconsistent'):
                    q.require_p10_comparator(altered)
                altered['failure_classification'] = reason
                with self.assertRaisesRegex(q.ProtocolFailure, reason):
                    q.require_p10_comparator(altered)
        for raw, marker, server_refused, field in (
            (comparator_raw.replace(methods, b''), True, True, 'method_advertisement_present'),
            (comparator_raw.replace(methods, b'debug1: Authentications that can continue: publickey,password\n'),
             True, True, 'advertised_methods_expected'),
            (comparator_raw.replace(selected, b''), True, True, 'password_selected'),
            (comparator_raw.replace(denied, b'Connection refused\n'), True, True, 'expected_refusal'),
            (comparator_raw, False, True, 'askpass_marker_created'),
            (comparator_raw, True, False, 'server_password_refused'),
        ):
            with self.subTest(comparator_observation=field):
                observed = q.p10_comparator_evidence(q._ProtocolCapture(255, b'', raw, False),
                                                     marker, server_refused)
                self.assertFalse(observed[field])
                self.assertNotIn(_DIAGNOSTIC_CANARY, json.dumps(observed))
        server_audit = SimpleNamespace(matches=lambda pattern: re.search(
            pattern, b'Failed password for rd9a from 127.0.0.1 port 41234 ssh2') is not None)
        self.assertTrue(q.p10_server_password_refused(server_audit))
        with patch.object(q.time, 'monotonic', side_effect=(0.0, 0.0, 3.0)), patch.object(
                q.time, 'sleep') as sleep:
            self.assertFalse(q.p10_server_password_refused(SimpleNamespace(matches=lambda _pattern: False)))
            sleep.assert_called_once()
        with self.assertRaisesRegex(q.ProtocolFailure, 'daemon-diagnostic-cap'):
            q.p10_server_password_refused(SimpleNamespace(
                matches=Mock(side_effect=q.ProtocolFailure('daemon-diagnostic-cap'))))
        unrelated = q.p10_comparator_evidence(
            q._ProtocolCapture(255, b'', b'Connection refused\n', False), False, False)
        self.assertFalse(unrelated['expected_refusal'])
        with self.assertRaises(q.ProtocolFailure):
            q.require_p10_comparator(unrelated)

        fingerprint = b'SHA256:fixture'
        key_offer = b'debug1: Offering public key: /run/synthetic ED25519 SHA256:fixture explicit\n'
        policy_raw = methods + key_offer + denied
        policy_receipt = q._ProtocolCapture(255, b'', policy_raw, False)
        policy = q.p10_policy_client_evidence(policy_receipt, False, fingerprint)
        self.assertEqual({
            'exit_status': 255, 'output_empty': True, 'askpass_marker_created': False,
            'explicit_key_offered': True, 'expected_refusal': True, 'fallback_selected': False,
            'failure_classification': 'passed',
        }, policy)
        q.require_p10_policy_client(policy)
        self.assertTrue(q.verified_observation({'kind': 'fallback-policy-client', **policy}, self.policy))
        for field, value, reason in (
            ('exit_status', 0, 'policy-client-exit-status'),
            ('output_empty', False, 'policy-client-output'),
            ('askpass_marker_created', True, 'policy-client-askpass-marker'),
            ('explicit_key_offered', False, 'policy-client-explicit-key-not-offered'),
            ('expected_refusal', False, 'policy-client-refusal'),
            ('fallback_selected', True, 'policy-client-fallback-selected'),
        ):
            with self.subTest(policy_field=field):
                altered = policy | {field: value}
                self.assertEqual(reason, q.p10_policy_client_classification(altered))
                with self.assertRaisesRegex(q.ProtocolFailure, 'policy-client-classification-inconsistent'):
                    q.require_p10_policy_client(altered)
                altered['failure_classification'] = reason
                with self.assertRaisesRegex(q.ProtocolFailure, reason):
                    q.require_p10_policy_client(altered)
        fallback = q.p10_policy_client_evidence(
            q._ProtocolCapture(255, b'', methods + key_offer + selected + denied, False),
            False, fingerprint)
        self.assertTrue(fallback['fallback_selected'])
        with self.assertRaisesRegex(q.ProtocolFailure, 'policy-client-fallback-selected'):
            q.require_p10_policy_client(fallback)
        absent_key = q.p10_policy_client_evidence(
            q._ProtocolCapture(255, b'', methods + denied, False), False, fingerprint)
        self.assertFalse(absent_key['explicit_key_offered'])

        inconsistent_comparator = {'kind': 'fallback-comparator', **comparator,
                                   'server_password_refused': False}
        self.assertFalse(q.verified_observation(inconsistent_comparator, self.policy))
        inconsistent_policy = {'kind': 'fallback-policy-client', **policy,
                               'fallback_selected': True}
        self.assertFalse(q.verified_observation(inconsistent_policy, self.policy))
        for valid in ({'kind': 'fallback-comparator', **comparator},
                      {'kind': 'fallback-policy-client', **policy}):
            for invalid in (
                valid | {'raw_transcript': _DIAGNOSTIC_CANARY},
                {key: value for key, value in valid.items() if key != 'exit_status'},
                valid | {'exit_status': True},
                valid | {'exit_status': 256},
                valid | {'output_empty': 1},
                valid | {'failure_classification': _DIAGNOSTIC_CANARY},
                {key: value for key, value in valid.items() if key != 'failure_classification'},
            ):
                with self.subTest(invalid_fallback_observation=invalid):
                    self.assertFalse(q.verified_observation(invalid, self.policy))

        case_id = 'rd9a.protocol.test_P10_no_authentication_fallback'
        cipher = self.policy.ciphers[0]
        transport = {'kind': 'transport', 'strict_kex': True, 'exchanges': [{
            'kex': self.policy.kex[0], 'host_key': self.policy.host_key_algorithms[0],
            'directions': [['server->client', cipher, '<implicit>', 'none'],
                           ['client->server', cipher, '<implicit>', 'none']],
            'newkeys_sent': True, 'newkeys_received': True, 'after_authentication': False,
        }]}
        authentication = {'kind': 'authenticated', 'method': 'publickey', 'user_signature': 'ssh-ed25519',
                          'observed_uid': 1500, 'expected_uid': 1500}
        refusal = {'kind': 'refusal', 'classification': 'publickey-refused', 'peer_offer': []}
        report = {
            'cases': {'discovered': [case_id], 'started': 1, 'cases': [[case_id, 'passed']], 'fixtures': []},
            'events': [[case_id, event] for event in ('cleanup-ok', 'case-scratch-cleanup',
                                                     'askpass-scratch-cleanup', 'askpass-control',
                                                     'publickey-refused')],
            'observations': [[case_id, value] for value in (transport, authentication, refusal,
                               {'kind': 'fallback-comparator', **comparator},
                               {'kind': 'fallback-policy-client', **policy})],
            'linked_libraries': {'/usr/lib/libfixture.so': '0' * 64},
        }
        def render(value, status=0):
            with redirect_stdout(io.StringIO()) as output, patch.object(
                    q, 'PROTOCOL_IDS', frozenset({case_id})):
                q.render_protocol_report(json.dumps(value).encode(), status)
            return output.getvalue()

        self.assertNotIn(_DIAGNOSTIC_CANARY, render(report))
        missing_cleanup = copy.deepcopy(report)
        missing_cleanup['events'] = [row for row in missing_cleanup['events']
                                     if row[1] != 'askpass-scratch-cleanup']
        with self.assertRaisesRegex(RuntimeError, 'fixture-missing-security-evidence'):
            render(missing_cleanup)
        for kind in ('fallback-comparator', 'fallback-policy-client'):
            missing = copy.deepcopy(report)
            missing['observations'] = [row for row in missing['observations'] if row[1]['kind'] != kind]
            with self.subTest(missing_kind=kind), self.assertRaisesRegex(
                    RuntimeError, 'fixture-missing-fallback-evidence'):
                render(missing)
        for field, value in (('askpass_marker_created', False),
                             ('advertised_methods_expected', False),
                             ('password_selected', False),
                             ('server_password_refused', False),
                             ('expected_refusal', False)):
            failed = copy.deepcopy(report)
            row = next(item[1] for item in failed['observations']
                       if item[1]['kind'] == 'fallback-comparator')
            row[field] = value
            row['failure_classification'] = q.p10_comparator_classification(row)
            with self.subTest(incomplete_comparator=field), self.assertRaisesRegex(
                    RuntimeError, 'fixture-missing-fallback-evidence'):
                render(failed)
        failed = copy.deepcopy(report)
        failed['observations'][-1][1]['fallback_selected'] = True
        failed['observations'][-1][1]['failure_classification'] = q.p10_policy_client_classification(
            failed['observations'][-1][1])
        with self.assertRaisesRegex(RuntimeError, 'fixture-missing-fallback-evidence'):
            render(failed)
        malformed = copy.deepcopy(report)
        malformed['observations'][-1][1]['raw_transcript'] = _DIAGNOSTIC_CANARY
        with self.assertRaisesRegex(RuntimeError, 'fixture-observation-shape'):
            render(malformed)
        with self.assertRaisesRegex(RuntimeError, 'fixture-mandatory-tests'):
            render(report, status=1)

    def test_rejection_and_receipt_accounting(self):
        import qualify_ssh as qualification

        self.check_subprocess_diagnostics(qualification)
        self.check_fixture_install_receipts(qualification)
        self.check_actual_fixture_shell_guards(qualification)
        self.check_p10_executable_scratch(qualification)
        self.check_p10_fallback_evidence(qualification)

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
