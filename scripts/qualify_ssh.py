"""Acquire locked Noble inputs and run disposable RD9a protocol qualification."""

import argparse
from io import BytesIO
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import errno
from contextlib import contextmanager
import hashlib
import http.client
import ipaddress
import json
import lzma
import os
from pathlib import Path
import platform
import re
import secrets as random_names
import selectors
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import tarfile
import threading
import time
import unittest
from urllib.parse import urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_secrets
import rd1_tools
import validate


ROOT = Path(__file__).resolve().parents[1]
LOCK = 'toolchain/rd9a-noble-amd64.lock.json'
PUBLIC_CA = 'toolchain/rd9a-public-ca.pem'
PROJECTION = (
    'policy/crypto-v1.json', 'schemas/crypto-v1.schema.json', LOCK, PUBLIC_CA,
    'scripts/ssh_policy.py', 'scripts/qualify_ssh.py', 'scripts/validate.py',
    'scripts/check_secrets.py', 'scripts/rd1_tools.py',
)
SNAPSHOT = '20261204T200000Z'
SNAPSHOT_URL = f'https://snapshot.ubuntu.com/ubuntu/{SNAPSHOT}/'
POCKETS = ('noble', 'noble-security', 'noble-updates')
INDEX = 'main/binary-amd64/Packages.xz'
METADATA_PATHS = {
    name: path for pocket in POCKETS for name, path in (
        (f'{pocket}.InRelease', f'dists/{pocket}/InRelease'),
        (f'{pocket}.Packages.xz', f'dists/{pocket}/{INDEX}'),
    )
}
IMAGE = {
    'repository': 'docker.io/library/ubuntu',
    'manifest': 'sha256:b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486',
    'configuration': 'sha256:c847a562cd51fccc7a4a756c7afe6fba01e5249a7c8d611e7501137f4bcbb7bd',
    'layer': 'sha256:245c91b0e5fdf53496508e0512203aedfb2d8e88a84e17c78745832cfec9fa71',
    'diff_id': 'sha256:2dbe8c98febd7694a110964da523db76d0540c7a6477b38c2f25122d81b5b24a',
}
KEYRING = '/usr/share/keyrings/ubuntu-archive-keyring.gpg'
KEYRING_SHA256 = '80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31'
ARCHIVE_SIGNER = 'F6ECB3762474EDA9D21B7022871920D1991BC93C'
SSH_PACKAGE_VERSION = '1:9.6p1-3ubuntu13.20'
PACKAGE_ROOTS = {
    'openssh-client': SSH_PACKAGE_VERSION, 'openssh-server': SSH_PACKAGE_VERSION,
    'openssh-sftp-server': SSH_PACKAGE_VERSION, 'python3': '3.12.3-0ubuntu2.1',
    'python3-jsonschema': '4.10.3-2ubuntu1',
}
EXECUTABLES = ('/usr/bin/ssh', '/usr/sbin/sshd', '/usr/bin/ssh-keygen', '/usr/bin/ssh-agent', '/usr/bin/python3')
CAPABILITIES = ('CHOWN', 'DAC_OVERRIDE', 'KILL', 'SETGID', 'SETUID', 'SYS_CHROOT')
CAPABILITY_MASK = 0x400E3
DOCKER = '/usr/bin/docker'
SOCKET = '/var/run/docker.sock'
DOCKER_CONFIG = b'{"auths":{"https://index.docker.io/v1/":{}}}\n'
BASE_ENV = ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']
PUBLIC_CA_DIRECTORY = Path('/usr/share/ca-certificates/mozilla')
DAEMON_REGISTRY_CERTIFICATES = Path('/etc/docker/certs.d')
ACQUISITION_TMPFS = 'rw,nosuid,nodev,noexec,size=16m,mode=1777'
HASH = re.compile(r'[0-9a-f]{64}\Z')
PACKAGE = re.compile(r'[a-z0-9][a-z0-9.+-]+\Z')
VERSION = re.compile(r'[0-9][a-zA-Z0-9.:+~\-]*\Z')
PACKAGE_PATH = re.compile(r'pool/main/(?:[a-z0-9]|lib[a-z0-9])/[a-z0-9.+-]+/[A-Za-z0-9_.+~-]+\.deb\Z')
SAFE_ROOT = re.compile(r'/tmp/[a-zA-Z0-9._-]+\Z')
MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_CA_CERTIFICATES = 299
MAX_CA_CERTIFICATE_BYTES = 16384
MAX_CA_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_CA_ARCHIVE_MEMBERS = 512
CA_INVENTORY_DOMAIN = b'RD9a public CA inventory v1\0'
CA_MANIFEST_DOMAIN = b'RD9a public CA certificate manifest v1\0'


class QualificationError(RuntimeError):
    """An incomplete or nonconforming input or observation."""

    def __init__(self, reason, *, category=None, exit_status=None, http_status=None, errno=None,
                 truncated=None, artifact_ordinal=None):
        super().__init__(reason)
        self.category = category
        self.details = {'exit_status': exit_status, 'http_status': http_status, 'errno': errno,
                        'truncated': truncated, 'artifact_ordinal': artifact_ordinal}


class NativeUnavailable(QualificationError):
    """The approved native controller is unavailable."""


DIAGNOSTIC_STAGES = frozenset('''
command-line operation native-controller source-observation private-workspace docker-preflight
frozen-projection dependency-lock registry-image-pull base-image-identity public-ca public-ca-bundle
acquisition-worker-preparation acquisition-container-creation acquisition-container-isolation
acquisition-worker-execution acquisition-worker-initialization acquisition-worker-isolation
acquisition-worker-artifact-download acquisition-worker-artifact-size acquisition-worker-artifact-output artifact-identity
archive-signature signed-package-metadata source-reconciliation acquisition-receipt cleanup
container-creation fixture-container-isolation offline-package-installation
offline-dependency-inventory service-start-suppression apt-transaction-preparation
apt-dependency-resolution apt-dpkg-installation generated-host-key-removal
synthetic-account-creation synthetic-pam-configuration fixture-image-sealing
installed-package-identity executable-identity
linked-library-identity fixture-isolation protocol-execution mandatory-receipt
'''.split())
DIAGNOSTIC_CATEGORIES = frozenset('''
unavailable internal-error verification-error invalid-data os-error http-connection-error
http-status-error http-response-error http-timeout subprocess-exit subprocess-timeout subprocess-output-truncated
'''.split())
# Only classifications selected in reviewed source can enter a public receipt.
DIAGNOSTIC_CLASSIFICATIONS = frozenset('''
operation-failed verification-failed invalid-command-line native-noble-x86-64-required
native-noble-required native-cpu-unestablished unprivileged-controller-user-required
local-docker-unavailable invalid-source-commit private-workspace docker-native-security-profile
local-docker-info daemon-registry-trust daemon-registry-certificate-overrides ambient-docker-config
missing-projection-input projection-drift lock-profile lock-metadata lock-packages lock-missing-roots
lock-public-ca public-ca-source public-ca-package-identity
public-image-acquisition registry-response-oversize registry-invalid-http-framing
registry-premature-eof registry-incomplete-chunked-response registry-missing-operation-completion
registry-completion-identity registry-docker-error registry-deadline-expired registry-invalid-docker-message
base-image-identity
public-ca-inventory public-ca-inventory-encoding public-ca-file public-ca-pem
acquisition-worker-user acquisition-worker-preparation acquisition-worker-initialization
acquisition-worker-isolation acquisition-worker-mounts acquisition-worker-artifact-download
acquisition-worker-artifact-size acquisition-worker-artifact-output acquisition-worker-receipt
snapshot-acquisition-worker bundle-already-present bundle-inventory bundle-byte-identity
archive-signature archive-signer release-metadata-identity signed-package-index-identity
signed-package-identity unsigned-package-path source-changed-during-qualification
source-acquisition-drift acquisition-receipt-exists container-create container-id
container-cleanup-inspection container-cleanup fixture-image-cleanup offline-package-install fixture-install-receipt fixture-unclassified-failure
apt-local-path-not-absolute apt-dependency-resolution apt-dpkg-install-failed
package-configuration-failed
fixture-seal fixture-image-identity installed-identity-inventory installed-package-identity
installed-executable-identity missing-executable-identity installed-closure-drift
installed-executable-drift fixture-effective-isolation fixture-effective-mounts
fixture-evidence-too-large fixture-preflight-receipt fixture-receipt-shape
fixture-linked-library-evidence fixture-mandatory-tests fixture-missing-security-evidence
fixture-missing-positive-protocol-evidence fixture-missing-refusal-evidence
fixture-missing-complementary-offer fixture-missing-rekey-observation fixture-evidence-shape
fixture-observation-shape fixture-process-exit fixture-runtime-cleanup
runtime-library-identity runtime-prerequisite protocol-suite-deadline
'''.split())


class StageDiagnostics:
    """Report fixed, bounded observations at qualification boundaries."""

    def __init__(self, operation):
        self.operation = operation if operation in ('acquire', 'qualify') else 'unknown'
        self._reported = []

    def record(self, stage, status, *, classification=None, category=None, exit_status=None,
               http_status=None, errno=None, truncated=None, artifact_ordinal=None,
               certificate_count=None, ca_bundle_sha256=None):
        if stage not in DIAGNOSTIC_STAGES or status not in ('started', 'passed', 'failed', 'pending'):
            raise ValueError('unknown diagnostic stage or status')
        row = {'operation': self.operation, 'stage': stage, 'status': status}
        if classification is not None:
            row['classification'] = (classification if type(classification) is str and
                                     classification in DIAGNOSTIC_CLASSIFICATIONS else 'verification-failed')
        if category is not None:
            row['category'] = (category if type(category) is str and category in DIAGNOSTIC_CATEGORIES
                               else 'internal-error')
        for name, value, low, high in (
            ('exit_status', exit_status, -255, 255), ('http_status', http_status, 100, 599),
            ('errno', errno, 1, 255), ('artifact_ordinal', artifact_ordinal, 1, 64),
            ('certificate_count', certificate_count, 1, MAX_CA_CERTIFICATES),
        ):
            if type(value) is int and low <= value <= high:
                row[name] = value
        if type(truncated) is bool:
            row['truncated'] = truncated
        if type(ca_bundle_sha256) is str and HASH.fullmatch(ca_bundle_sha256):
            row['ca_bundle_sha256'] = ca_bundle_sha256
        rendered = 'RD9a diagnostic ' + json.dumps(row, sort_keys=True, separators=(',', ':'))
        print(rendered, flush=True)

    def failure(self, stage, error):
        if any(previous is error for previous in self._reported):
            return
        self._reported.append(error)
        details = {}
        classification = 'operation-failed'
        status = 'failed'
        if isinstance(error, QualificationError):
            classification = error.args[0] if error.args else None
            category = error.category or 'verification-error'
            details = error.details
            if isinstance(error, NativeUnavailable):
                status, category = 'pending', 'unavailable'
        elif isinstance(error, subprocess.TimeoutExpired):
            category = 'subprocess-timeout'
        elif isinstance(error, http.client.HTTPException):
            category = 'http-response-error'
        elif isinstance(error, OSError):
            category = 'http-connection-error' if stage == 'registry-image-pull' else 'os-error'
            details['errno'] = error.errno
        elif isinstance(error, (ValueError, KeyError, TypeError, rd1_tools.ToolError, check_secrets.CheckError)):
            category = 'invalid-data'
        else:
            category = 'internal-error'
        self.record(stage, status, classification=classification, category=category, **details)

    @contextmanager
    def stage(self, name):
        self.record(name, 'started')
        try:
            yield
        except (Exception, KeyboardInterrupt) as error:
            self.failure(name, error)
            raise
        else:
            self.record(name, 'passed')

    @contextmanager
    def cleanup(self, primary):
        try:
            with self.stage('cleanup'):
                yield
        except Exception:
            if not primary:
                raise

    @contextmanager
    def temporary_directory(self, **options):
        directory = tempfile.TemporaryDirectory(**options)
        primary = False
        try:
            yield Path(directory.name)
        except BaseException:
            primary = True
            raise
        finally:
            with self.cleanup(primary):
                directory.cleanup()


def command_result(reason, status, truncated):
    if status != 0 or truncated:
        category = 'subprocess-output-truncated' if truncated else 'subprocess-exit'
        raise QualificationError(reason, category=category, exit_status=status, truncated=truncated)


def require(condition, reason):
    if not condition:
        raise QualificationError(reason)


def closed(record, fields):
    return isinstance(record, dict) and record.keys() == set(fields)


def valid_digest(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def valid_identity(name, arch, version):
    return (isinstance(name, str) and PACKAGE.fullmatch(name) is not None
            and arch in ('amd64', 'all') and isinstance(version, str) and VERSION.fullmatch(version) is not None)


def parse_lock(raw):
    lock = rd1_tools.load_json(raw)
    require(closed(lock, ('schema_version', 'snapshot', 'image', 'keyring_sha256', 'metadata', 'packages', 'installed', 'executables',
                          'linked_libraries', 'public_ca'))
            and type(lock['schema_version']) is int and lock['schema_version'] == 2
            and lock['snapshot'] == SNAPSHOT and lock['image'] == IMAGE and lock['keyring_sha256'] == KEYRING_SHA256,
            'lock-profile')
    metadata = lock['metadata']
    require(isinstance(metadata, list) and all(closed(row, ('name', 'size', 'sha256'))
            and isinstance(row['name'], str) and type(row['size']) is int and 0 < row['size'] <= MAX_FILE_SIZE
            and valid_digest(row['sha256']) for row in metadata), 'lock-metadata')
    require([row['name'] for row in metadata] == sorted(METADATA_PATHS), 'lock-metadata-inventory')
    installed = lock['installed']
    require(isinstance(installed, list) and all(isinstance(row, list) and len(row) == 3
            and valid_identity(*row) for row in installed), 'lock-installed')
    expected = {(name, arch): version for name, arch, version in installed}
    require(installed == sorted(installed) and len(expected) == len(installed), 'lock-installed-inventory')
    packages = lock['packages']
    require(isinstance(packages, list) and all(closed(row, ('name', 'architecture', 'version', 'path', 'size', 'sha256'))
            and valid_identity(row['name'], row['architecture'], row['version']) and isinstance(row['path'], str)
            and PACKAGE_PATH.fullmatch(row['path']) is not None and type(row['size']) is int
            and 0 < row['size'] <= MAX_FILE_SIZE and valid_digest(row['sha256']) for row in packages), 'lock-packages')
    identities = [(row['name'], row['architecture']) for row in packages]
    require(identities == sorted(set(identities)) and len({Path(row['path']).name for row in packages}) == len(packages)
            and all(expected.get((row['name'], row['architecture'])) == row['version'] for row in packages)
            and all(row['name'] != 'ca-certificates' for row in packages)
            and all(name != 'ca-certificates' for name, _arch, _version in installed),
            'lock-package-inventory')
    roots = {row['name']: row['version'] for row in packages}
    require(all(roots.get(name) == version for name, version in PACKAGE_ROOTS.items()), 'lock-missing-roots')
    require(closed(lock['executables'], EXECUTABLES) and all(valid_digest(digest)
            for digest in lock['executables'].values()), 'lock-executables')
    libraries = lock['linked_libraries']
    require(isinstance(libraries, dict) and 0 < len(libraries) <= 64 and
            all(LIBRARY_PATH.fullmatch(path) and valid_digest(digest) for path, digest in libraries.items()),
            'lock-linked-runtime')
    ca = lock['public_ca']
    require(closed(ca, ('package', 'certificate_count', 'inventory_sha256',
                        'certificate_manifest_sha256', 'bundle_size', 'bundle_sha256')),
            'lock-public-ca')
    package = ca['package']
    require(closed(package, ('pocket', 'name', 'architecture', 'version', 'path', 'size', 'sha256'))
            and package['pocket'] == 'noble-security' and package['name'] == 'ca-certificates'
            and package['architecture'] == 'all' and valid_identity(package['name'], package['architecture'], package['version'])
            and isinstance(package['path'], str) and PACKAGE_PATH.fullmatch(package['path']) is not None
            and type(package['size']) is int and 0 < package['size'] <= MAX_FILE_SIZE
            and valid_digest(package['sha256']) and package['path'] not in {row['path'] for row in packages}
            and type(ca['certificate_count']) is int and 0 < ca['certificate_count'] <= MAX_CA_CERTIFICATES
            and valid_digest(ca['inventory_sha256']) and valid_digest(ca['certificate_manifest_sha256'])
            and type(ca['bundle_size']) is int and 0 < ca['bundle_size'] <
            ca['certificate_count'] * MAX_CA_CERTIFICATE_BYTES
            and valid_digest(ca['bundle_sha256']), 'lock-public-ca')
    return lock


def file_sha(path):
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def bundle_inventory(lock):
    return {**{row['name']: (METADATA_PATHS[row['name']], row) for row in lock['metadata']},
            **{Path(row['path']).name: (row['path'], row) for row in lock['packages']}}


def verify_bundle(bundle, lock):
    inventory = bundle_inventory(lock)
    require(bundle.is_dir() and not bundle.is_symlink() and set(p.name for p in bundle.iterdir()) == set(inventory),
            'bundle-inventory')
    for ordinal, name in enumerate(sorted(inventory), 1):
        _, record = inventory[name]
        item = bundle / name
        info = item.lstat()
        if not (stat.S_ISREG(info.st_mode) and info.st_size == record['size'] and file_sha(item) == record['sha256']):
            raise QualificationError('bundle-byte-identity', artifact_ordinal=ordinal)


def projection_digest(root):
    require(root.is_dir() and not root.is_symlink(), 'nonregular-projection-root')
    files = set()
    allowed_dirs = {part for name in PROJECTION for part in Path(name).parents if part != Path('.')}
    for here, directories, filenames in os.walk(root, followlinks=False):
        for directory in directories:
            path = Path(here) / directory
            require(not path.is_symlink() and path.relative_to(root) in allowed_dirs, 'unexpected-projection-directory')
        for filename in filenames:
            path = Path(here) / filename
            require(stat.S_ISREG(path.lstat().st_mode) and stat.S_IMODE(path.lstat().st_mode) == 0o644,
                    'nonregular-projection-file')
            files.add(path.relative_to(root).as_posix())
    require(files == set(PROJECTION), 'projection-inventory')
    ordered = [[name, file_sha(root / name)] for name in sorted(PROJECTION)]
    return hashlib.sha256(json.dumps(ordered, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()


def verify_projection(root, expected):
    require(projection_digest(root) == expected, 'projection-drift')


def source_view(commit):
    if commit is not None:
        require(re.fullmatch(r'[0-9a-f]{40}', commit) is not None, 'invalid-source-commit')
    return check_secrets.observe(ROOT, 'commit' if commit else 'candidate', commit)


def freeze(root, selected):
    root.mkdir(exist_ok=False)
    for name in PROJECTION:
        entry = selected.get(name)
        require(entry is not None and entry.mode == '100644', 'missing-projection-input')
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(entry.data)
        target.chmod(0o644)
    return projection_digest(root)


def observed_identity(snapshot):
    # Bind both the complete index and complete selected source across separate phases.
    indexes = []
    for entries in snapshot:
        indexes.append([[path, entry.mode, hashlib.sha256(entry.data).hexdigest()]
                        for path, entry in sorted(entries.items())])
    return hashlib.sha256(json.dumps(indexes, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()


def anonymous_registry_request():
    source = IMAGE['repository'] + '@' + IMAGE['manifest']
    query = urlencode({'fromImage': source, 'platform': 'linux/amd64'})
    return '/v1.48/images/create?' + query, {'X-Registry-Auth': 'e30=', 'Content-Length': '0'}


REGISTRY_PULL_SECONDS = 180
REGISTRY_MAX_MESSAGES = 4096
REGISTRY_MAX_MESSAGE = 16384
REGISTRY_MAX_BODY = REGISTRY_MAX_MESSAGES * REGISTRY_MAX_MESSAGE
_REGISTRY_HEADER_BYTES = 64 * 1024
_REGISTRY_READ_SIZE = 64 * 1024
_REGISTRY_MAX_CHUNKS = 65536
_REGISTRY_TRAILER_BYTES = 16 * 1024
_REGISTRY_FIELD = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"


def _registry_framing_error(reason):
    return QualificationError(reason, category='http-response-error')


def _registry_line(stream, limit, incomplete):
    line = stream.readline(limit + 1)
    if len(line) > limit:
        raise _registry_framing_error('registry-response-oversize')
    if not line.endswith(b'\r\n'):
        raise _registry_framing_error('registry-invalid-http-framing' if line.endswith(b'\n') else incomplete)
    if b'\r' in line[:-2]:
        raise _registry_framing_error('registry-invalid-http-framing')
    return line


class _RegistryHeaderReader:
    """Bound the status and header frames before the standard HTTP parser accepts them."""

    def __init__(self, stream):
        self.stream = stream
        self.remaining = _REGISTRY_HEADER_BYTES
        self.last_line = b''

    def readline(self, limit):
        self.last_line = _registry_line(self.stream, min(limit, self.remaining), 'registry-premature-eof')
        self.remaining -= len(self.last_line)
        return self.last_line

    def close(self):
        self.stream.close()


class _RegistryResponse(http.client.HTTPResponse):
    def _read_status(self):
        reader = self.fp
        parsed = super()._read_status()
        if not re.fullmatch(rb'HTTP/1\.[01] [0-9]{3} [\t\x20-\x7e\x80-\xff]*\r\n', reader.last_line):
            raise _registry_framing_error('registry-invalid-http-framing')
        return parsed

    def begin(self):
        if self.headers is not None:
            return
        stream = self.fp
        self.fp = _RegistryHeaderReader(stream)
        try:
            super().begin()
        except http.client.LineTooLong as error:
            raise _registry_framing_error('registry-response-oversize') from error
        except http.client.HTTPException as error:
            raise _registry_framing_error('registry-invalid-http-framing') from error
        finally:
            if self.fp is not None:
                self.fp = stream


def _registry_body_parts(stream, remaining, incomplete):
    while remaining:
        count = min(remaining, _REGISTRY_READ_SIZE)
        data = stream.read(count)
        if len(data) != count:
            raise _registry_framing_error(incomplete)
        remaining -= count
        yield data


def _registry_chunked_body(stream):
    incomplete = 'registry-incomplete-chunked-response'
    remaining = REGISTRY_MAX_BODY
    chunks = 0
    while True:
        line = _registry_line(stream, 128, incomplete)
        # The local Docker API uses hexadecimal chunk sizes without extensions.
        if not re.fullmatch(rb'[0-9A-Fa-f]{1,16}\r\n', line):
            raise _registry_framing_error('registry-invalid-http-framing')
        size = int(line[:-2], 16)
        if size == 0:
            break
        if chunks == _REGISTRY_MAX_CHUNKS or size > remaining:
            raise _registry_framing_error('registry-response-oversize')
        yield from _registry_body_parts(stream, size, incomplete)
        suffix = stream.read(2)
        if len(suffix) != 2:
            raise _registry_framing_error(incomplete)
        if suffix != b'\r\n':
            raise _registry_framing_error('registry-invalid-http-framing')
        remaining -= size
        chunks += 1
    remaining = _REGISTRY_TRAILER_BYTES
    field = _REGISTRY_FIELD.encode('ascii')
    forbidden = (b'content-length', b'transfer-encoding', b'trailer', b'connection')
    for _ in range(65):
        line = _registry_line(stream, remaining, incomplete)
        if line == b'\r\n':
            return
        name, separator, value = line[:-2].partition(b':')
        if (not separator or not re.fullmatch(field, name) or name.lower() in forbidden
                or not re.fullmatch(rb'[\t\x20-\x7e\x80-\xff]*', value)):
            raise _registry_framing_error('registry-invalid-http-framing')
        remaining -= len(line)
    raise _registry_framing_error('registry-response-oversize')


def registry_response_chunks(response):
    """Yield body pieces only from the two supported kinds of HTTP framing."""
    headers = response.headers
    if headers.defects or any(not re.fullmatch(_REGISTRY_FIELD, name) or '\r' in value or '\n' in value
                              for name, value in headers.raw_items()):
        raise _registry_framing_error('registry-invalid-http-framing')
    transfer = headers.get_all('Transfer-Encoding', [])
    lengths = headers.get_all('Content-Length', [])
    if transfer:
        if len(transfer) != 1 or transfer[0].strip(' \t').lower() != 'chunked' or lengths or response.version != 11:
            raise _registry_framing_error('registry-invalid-http-framing')
        yield from _registry_chunked_body(response.fp)
        return
    if len(lengths) != 1 or not re.fullmatch(r'[0-9]+', lengths[0].strip(' \t')):
        raise _registry_framing_error('registry-invalid-http-framing')
    digits = lengths[0].strip(' \t').lstrip('0') or '0'
    if len(digits) > len(str(REGISTRY_MAX_BODY)) or int(digits) > REGISTRY_MAX_BODY:
        raise _registry_framing_error('registry-response-oversize')
    yield from _registry_body_parts(response.fp, int(digits), 'registry-premature-eof')


class _LocalEngine(http.client.HTTPConnection):
    response_class = _RegistryResponse

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def verify_pull_progress(response):
    digest = IMAGE['manifest']
    # Moby formats a Docker Hub library image with FamiliarString in its pull status.
    familiar_ref = IMAGE['repository'].removeprefix('docker.io/library/') + '@' + digest
    success = (f'Status: Downloaded newer image for {familiar_ref}',
               f'Status: Image is up to date for {familiar_ref}')
    digest_seen = False
    success_seen = False
    messages = 0
    pending = bytearray()
    for block in registry_response_chunks(response):
        records = block.split(b'\n')
        for part in records[:-1]:
            pending.extend(part)
            messages += 1
            require(len(pending) < REGISTRY_MAX_MESSAGE and messages <= REGISTRY_MAX_MESSAGES,
                    'registry-response-oversize')
            try:
                row = rd1_tools.load_json(pending)
            except (ValueError, rd1_tools.ToolError) as error:
                raise QualificationError('registry-invalid-docker-message', category='invalid-data') from error
            pending.clear()
            if not isinstance(row, dict):
                raise QualificationError('registry-invalid-docker-message', category='invalid-data')
            require('error' not in row and 'errorDetail' not in row, 'registry-docker-error')
            status = row.get('status')
            if isinstance(status, str) and status.startswith('Digest:'):
                require(row.keys() == {'status'} and not digest_seen and status == 'Digest: ' + digest,
                        'registry-completion-identity')
                digest_seen = True
            elif isinstance(status, str) and status.startswith('Status:'):
                require(row.keys() == {'status'} and digest_seen and not success_seen and status in success,
                        'registry-completion-identity')
                success_seen = True
        pending.extend(records[-1])
        require(len(pending) < REGISTRY_MAX_MESSAGE, 'registry-response-oversize')
    if pending:
        raise QualificationError('registry-invalid-docker-message', category='invalid-data')
    require(success_seen, 'registry-missing-operation-completion')


def pull_public_image():
    # The trusted local engine validates the public registry connection and
    # manifest digest. The CLI and its credential helpers are absent from this path.
    path, headers = anonymous_registry_request()
    deadline = time.monotonic() + REGISTRY_PULL_SECONDS
    expired = threading.Event()
    decision = threading.Lock()
    finished = False

    def deadline_error():
        return QualificationError('registry-deadline-expired', category='http-timeout')

    with contextlib.closing(_LocalEngine('localhost', timeout=REGISTRY_PULL_SECONDS)) as engine:
        try:
            engine.connect()
            connection = engine.sock
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise deadline_error()

            def expire():
                with decision:
                    if finished:
                        return
                    expired.set()
                with contextlib.suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)

            timer = threading.Timer(remaining, expire)
            timer.daemon = True
            timer.start()
            try:
                engine.request('POST', path, headers=headers)
                with engine.getresponse() as response:
                    if response.status != 200:
                        raise QualificationError('public-image-acquisition', category='http-status-error',
                                                 http_status=response.status)
                    verify_pull_progress(response)
                with decision:
                    if expired.is_set() or time.monotonic() >= deadline:
                        raise deadline_error()
                    finished = True
            finally:
                with decision:
                    finished = True
                timer.cancel()
                timer.join()
        except Exception as error:
            if expired.is_set() or time.monotonic() >= deadline or isinstance(error, TimeoutError):
                raise deadline_error() from error
            raise


def verify_registry_config(info):
    registry = info.get('RegistryConfig') or {}
    indexes = registry.get('IndexConfigs') or {}
    # Docker allows HTTP for loopback by default. Keep all remote registries on TLS.
    require(not info.get('HttpProxy') and not info.get('HttpsProxy') and not registry.get('Mirrors')
            and indexes.get('docker.io', {}).get('Secure') is True
            and all(item.get('Secure') is True for item in indexes.values())
            and all(ipaddress.ip_network(item).is_loopback for item in registry.get('InsecureRegistryCIDRs') or []),
            'daemon-registry-trust')


def acquisition_plan(lock):
    entries = bundle_inventory(lock)
    return ''.join(f"{name} {SNAPSHOT_URL}{source} {row['sha256']} {row['size']}\n"
                   for name, (source, row) in sorted(entries.items()))


def ca_inventory_sha256(paths):
    names = [path.encode('utf-8') for path in paths]
    require(names == sorted(set(names)) and names, 'public-ca-inventory')
    return hashlib.sha256(CA_INVENTORY_DOMAIN + b'\0'.join(names) + b'\0').hexdigest()


def ca_manifest_sha256(rows):
    encoded = json.dumps(rows, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(CA_MANIFEST_DOMAIN + encoded).hexdigest()


_CERTIFICATE = re.compile(rb'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n\Z')
_BUNDLE_CERTIFICATE = re.compile(rb'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+?-----END CERTIFICATE-----\n')


def valid_public_certificate(raw):
    if not 0 < len(raw) < MAX_CA_CERTIFICATE_BYTES or _CERTIFICATE.fullmatch(raw) is None:
        return False
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=raw.decode('ascii'))
    except (UnicodeError, ValueError, ssl.SSLError):
        return False
    return True


def split_public_ca_bundle(raw):
    certificates = [match.group() for match in _BUNDLE_CERTIFICATE.finditer(raw)]
    require(certificates and len(certificates) <= MAX_CA_CERTIFICATES
            and b''.join(certificates) == raw and all(valid_public_certificate(cert) for cert in certificates),
            'public-ca-pem')
    return certificates


def canonical_ca_member_name(name, directory):
    try:
        encoded = name.encode('utf-8', 'strict')
    except UnicodeError:
        raise QualificationError('public-ca-inventory-encoding', category='invalid-data') from None
    require(0 < len(encoded) <= 512 and b'\0' not in encoded and not any(byte < 32 or byte == 127 for byte in encoded),
            'public-ca-inventory')
    if name in ('.', './'):
        require(directory, 'public-ca-inventory')
        return '/'
    require(name.startswith('./') and not name.startswith('.//'), 'public-ca-inventory')
    stripped = name[2:]
    if directory and stripped.endswith('/'):
        stripped = stripped[:-1]
    if not stripped:
        require(directory and name == './', 'public-ca-inventory')
        return '/'
    require(not stripped.endswith('/') and '\\' not in stripped and all(part not in ('', '.', '..')
            for part in stripped.split('/')), 'public-ca-inventory')
    return '/' + stripped


def derive_public_ca_from_tar(raw_tar):
    """Derive public PEM bytes from a previously authenticated package data tar.

    This function does not authenticate a .deb or decompress it. The reviewed
    lock-construction procedure establishes both before invoking this parser.
    """
    require(type(raw_tar) is bytes and 2048 <= len(raw_tar) <= MAX_CA_ARCHIVE_BYTES
            and len(raw_tar) % 512 == 0, 'public-ca-package-identity')
    selected = {}
    seen = set()
    last_end = 0
    try:
        with tarfile.open(fileobj=BytesIO(raw_tar), mode='r:') as archive:
            for ordinal, member in enumerate(archive, 1):
                require(ordinal <= MAX_CA_ARCHIVE_MEMBERS and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE,
                        tarfile.DIRTYPE) and set(member.pax_headers) <= {'path'}, 'public-ca-file')
                canonical = canonical_ca_member_name(member.name, member.isdir())
                require(canonical not in seen, 'public-ca-inventory')
                seen.add(canonical)
                last_end = max(last_end, ((member.offset_data + member.size + 511) // 512) * 512)
                prefix = str(PUBLIC_CA_DIRECTORY) + '/'
                if canonical == str(PUBLIC_CA_DIRECTORY):
                    require(member.isdir(), 'public-ca-file')
                    continue
                if not canonical.startswith(prefix):
                    continue
                leaf = canonical[len(prefix):]
                require(len(leaf) > 4 and '/' not in leaf and leaf.endswith('.crt'), 'public-ca-file')
                require(member.isfile() and member.uid == 0 and member.gid == 0
                        and not member.mode & (stat.S_IWGRP | stat.S_IWOTH)
                        and 0 < member.size < MAX_CA_CERTIFICATE_BYTES, 'public-ca-file')
                source = archive.extractfile(member)
                require(source is not None, 'public-ca-file')
                with source:
                    certificate = source.read(MAX_CA_CERTIFICATE_BYTES)
                require(len(certificate) == member.size and valid_public_certificate(certificate), 'public-ca-pem')
                selected[canonical] = certificate
                require(len(selected) <= MAX_CA_CERTIFICATES, 'public-ca-inventory')
            require(not archive.pax_headers, 'public-ca-file')
    except (tarfile.TarError, EOFError, OSError):
        raise QualificationError('public-ca-file', category='invalid-data') from None
    require(last_end > 0 and len(raw_tar) - last_end >= 1024 and not any(raw_tar[last_end:]),
            'public-ca-file')
    ordered = sorted(selected, key=lambda path: path.encode('utf-8'))
    require(ordered, 'public-ca-inventory')
    rows = [{'path': path, 'size': len(selected[path]), 'sha256': hashlib.sha256(selected[path]).hexdigest()}
            for path in ordered]
    return b''.join(selected[path] for path in ordered), rows


def verify_public_ca_package(package_bytes, lock):
    record = lock['public_ca']['package']
    require(type(package_bytes) is bytes and len(package_bytes) == record['size']
            and hashlib.sha256(package_bytes).hexdigest() == record['sha256'], 'public-ca-package-identity')


def admit_public_ca(project, lock, diagnostics):
    """Admit only the frozen, source-pinned public bundle; never inspect host CA files."""
    record = lock['public_ca']
    path = project / PUBLIC_CA
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644
                    and info.st_size == record['bundle_size'], 'public-ca-source')
            raw = os.read(descriptor, record['bundle_size'] + 1)
            require(len(raw) == record['bundle_size'] and not os.read(descriptor, 1), 'public-ca-source')
        finally:
            os.close(descriptor)
    except OSError:
        raise QualificationError('public-ca-source', category='os-error') from None
    require(hashlib.sha256(raw).hexdigest() == record['bundle_sha256'], 'public-ca-source')
    certificates = split_public_ca_bundle(raw)
    require(len(certificates) == record['certificate_count'], 'public-ca-source')
    diagnostics.record('public-ca-bundle', 'passed', certificate_count=len(certificates),
                       ca_bundle_sha256=hashlib.sha256(raw).hexdigest())
    return raw


def acquisition_options(input_dir, output_dir, uid, gid):
    require(uid > 0 and gid > 0, 'acquisition-worker-user')
    return ['--pull=never', '--platform=linux/amd64', '--network=bridge', '--ipc=private', '--read-only',
            '--pids-limit=32', '--memory=128m', '--user', f'{uid}:{gid}', '--no-healthcheck',
            '--security-opt=no-new-privileges', '--security-opt=apparmor=docker-default',
            '--cap-drop=ALL', '--hostname', 'rd9a-acquire',
            '--tmpfs', '/tmp:' + ACQUISITION_TMPFS, '--ulimit', f'fsize={MAX_FILE_SIZE}:{MAX_FILE_SIZE}',
            '--mount', bind(input_dir, '/acquire-input'), '--mount', f'type=bind,source={output_dir},target=/output',
            '--log-driver=none', '--entrypoint', '/usr/bin/env']


def verify_acquisition_container(container, input_dir, output_dir, uid, gid):
    host = container['HostConfig']
    config = container['Config']
    require(config.get('Env') == BASE_ENV and config.get('User') == f'{uid}:{gid}'
            and config.get('Entrypoint') == ['/usr/bin/env'] and not config.get('Volumes')
            and config.get('Healthcheck', {}).get('Test') == ['NONE']
            and host.get('NetworkMode') == 'bridge' and host.get('IpcMode') == 'private'
            and host.get('ReadonlyRootfs') is True and host.get('Privileged') is False
            and host.get('PidsLimit') == 32 and host.get('Memory') == 128 * 1024 * 1024
            and host.get('PidMode') == '' and host.get('UTSMode') == '' and host.get('CgroupnsMode') in ('', 'private')
            and all(not host.get(name) for name in ('Devices', 'DeviceRequests', 'PortBindings', 'PublishAllPorts',
                                                   'CapAdd', 'Links', 'ExtraHosts', 'GroupAdd', 'VolumesFrom'))
            and host.get('CapDrop') in (['ALL'], ['CAP_ALL'])
            and host.get('SecurityOpt') == ['no-new-privileges', 'apparmor=docker-default']
            and host.get('LogConfig', {}).get('Type') == 'none'
            and {'Name': 'fsize', 'Soft': MAX_FILE_SIZE, 'Hard': MAX_FILE_SIZE} in (host.get('Ulimits') or [])
            and container.get('AppArmorProfile') == 'docker-default', 'acquisition-worker-isolation')
    mounts = container['Mounts']
    expected = {(str(input_dir), '/acquire-input', False), (str(output_dir), '/output', True)}
    binds = [mount for mount in mounts if mount['Type'] == 'bind']
    require(len(binds) == len(expected) and {(mount['Source'], mount['Destination'], mount['RW'])
            for mount in binds} == expected and all(mount.get('Propagation') == 'rprivate' for mount in binds)
            and all(mount['Type'] in ('bind', 'tmpfs') for mount in mounts)
            and host.get('Tmpfs') == {'/tmp': ACQUISITION_TMPFS}, 'acquisition-worker-mounts')


APT_ACQUISITION_CONFIG = r'''
Dir::Etc::parts "/acquire-input/empty";
Dir::Etc::main "/dev/null";
Dir::Etc::netrc "/dev/null";
Dir::Etc::netrcparts "/acquire-input/empty";
Acquire::Retries "0";
Acquire::http::Proxy "DIRECT";
Acquire::https::Proxy "DIRECT";
Acquire::https::AllowRedirect "false";
Acquire::https::Timeout "15";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::https::CAInfo "/acquire-input/public-ca.pem";
'''
ACQUISITION_COMMAND = r'''
phase=initialization
ordinal=0
report_failure() {
    code=$?
    if [ "$code" -ne 0 ]; then
        printf 'acquisition-worker-failed %s %d %d\n' "$phase" "$ordinal" "$code"
    fi
}
trap report_failure EXIT
exec 2>/dev/null
umask 077
cd /tmp
test "$(/usr/bin/id -u)" -eq "$2"
test "$(/usr/bin/id -g)" -eq "$3"
printf '%s\n' 'acquisition-worker-initialized'
phase=isolation
while read -r field value rest; do
    case "$field" in
        CapEff:) test "$value" = 0000000000000000; caps=pass ;;
        NoNewPrivs:) test "$value" = 1; nnp=pass ;;
        Seccomp:) test "$value" = 2; seccomp=pass ;;
    esac
done < /proc/self/status
test "${caps:-}:${nnp:-}:${seccomp:-}" = pass:pass:pass
test "$(/bin/cat /proc/self/attr/current)" = 'docker-default (enforce)'
for path in "$1" /run/docker.sock /var/run/docker.sock /source /tmp/.ssh /tmp/.docker /tmp/.codex; do
    test ! -e "$path"
    test ! -L "$path"
done
test -z "${SSH_AUTH_SOCK:-}${GITHUB_TOKEN:-}${AWS_SESSION_TOKEN:-}${OPENAI_API_KEY:-}"
printf '%s\n' 'acquisition-worker-isolation-checked'
while read -r name uri sha size; do
    ordinal=$((ordinal + 1))
    phase=artifact-download
    case "$uri" in "$4"*) ;; *) exit 1 ;; esac
    /usr/lib/apt/apt-helper download-file "$uri" "/output/$name" "SHA256:$sha" </dev/null >/dev/null 2>&1
    phase=artifact-size
    test "$(/usr/bin/stat -c %s "/output/$name")" -eq "$size"
    phase=artifact-output
    /bin/chmod 0644 "/output/$name"
    printf 'acquisition-worker-artifact-verified %d\n' "$ordinal"
done < /acquire-input/plan
printf '%s\n' 'acquisition-worker-artifacts-downloaded'
'''


_WORKER_FAILURE = re.compile(
    rb'acquisition-worker-failed (initialization|isolation|artifact-download|artifact-size|artifact-output) '
    rb'(0|[1-9][0-9]{0,3}) ([1-9][0-9]{0,2})')


def check_acquisition_worker(receipt, status, capped, artifact_count, diagnostics):
    if capped:
        raise QualificationError('snapshot-acquisition-worker', category='subprocess-output-truncated',
                                 exit_status=status, truncated=True)
    expected = [b'acquisition-worker-initialized', b'acquisition-worker-isolation-checked']
    expected += [f'acquisition-worker-artifact-verified {number}'.encode('ascii')
                 for number in range(1, artifact_count + 1)]
    lines = receipt.split(b'\n')
    if status == 0:
        require(lines == [*expected, b'acquisition-worker-artifacts-downloaded', b''], 'acquisition-worker-receipt')
        progress = len(expected)
        failed = None
    else:
        prefix = lines[:-2]
        failure = _WORKER_FAILURE.fullmatch(lines[-2]) if len(lines) >= 2 and lines[-1] == b'' else None
        if not failure or prefix != expected[:len(prefix)] or int(failure[3]) != status:
            raise QualificationError('snapshot-acquisition-worker', category='subprocess-exit',
                                     exit_status=status, truncated=False)
        phase = failure[1].decode('ascii')
        ordinal = int(failure[2])
        progress = len(prefix)
        if phase in ('initialization', 'isolation'):
            consistent = ordinal == 0 and progress == (0 if phase == 'initialization' else 1)
        else:
            consistent = 1 <= ordinal <= artifact_count and progress == ordinal + 1
        if not consistent:
            raise QualificationError('acquisition-worker-receipt', category='subprocess-exit',
                                     exit_status=status, truncated=False)
        failed = 'acquisition-worker-' + phase
    if progress >= 1:
        diagnostics.record('acquisition-worker-initialization', 'passed')
    if progress >= 2:
        diagnostics.record('acquisition-worker-isolation', 'passed')
    if progress > 2:
        for stage in ('acquisition-worker-artifact-download', 'acquisition-worker-artifact-size',
                      'acquisition-worker-artifact-output'):
            diagnostics.record(stage, 'passed', artifact_ordinal=progress - 2)
    if failed is not None:
        diagnostics.record(failed, 'failed', classification=failed, category='subprocess-exit',
                           exit_status=status, truncated=False, artifact_ordinal=ordinal or None)
        raise QualificationError('snapshot-acquisition-worker', category='subprocess-exit',
                                 exit_status=status, truncated=False)


def download_bundle(controller, base, lock, ca):
    diagnostics = controller.diagnostics
    root = controller.root
    old = root / 'bundle'
    with contextlib.ExitStack() as cleanup:
        with diagnostics.stage('acquisition-worker-preparation'):
            require(not old.exists() and not old.is_symlink(), 'bundle-already-present')
            scratch = cleanup.enter_context(diagnostics.temporary_directory(prefix='acquire-', dir=root))
            inputs = scratch / 'inputs'
            staging = scratch / 'output'
            inputs.mkdir(mode=0o755)
            (inputs / 'empty').mkdir(mode=0o755)
            staging.mkdir(mode=0o700)
            plan = acquisition_plan(lock).encode('ascii')
            uid, gid = os.getuid(), os.getgid()
            options = acquisition_options(inputs, staging, uid, gid)
            # This synthetic file and the frozen Git projection share no acquisition mount.
            canary = scratch / 'host-only-canary'
            canary.write_bytes(random_names.token_bytes(32))
            canary.chmod(0o600)
            canary_hash = file_sha(canary)
            argv = ['-i', 'PATH=/usr/bin:/bin', 'LC_ALL=C', 'HOME=/tmp', 'TMPDIR=/tmp',
                    'APT_CONFIG=/acquire-input/apt.conf', '/bin/sh', '-eu', '-c', ACQUISITION_COMMAND,
                    'rd9a-acquire', str(canary), str(uid), str(gid), SNAPSHOT_URL]
            for name, contents in {'plan': plan, 'apt.conf': APT_ACQUISITION_CONFIG.encode('ascii')}.items():
                (inputs / name).write_bytes(contents)
                (inputs / name).chmod(0o644)
        (inputs / 'public-ca.pem').write_bytes(ca)
        (inputs / 'public-ca.pem').chmod(0o644)
        with controller.container(options, base, argv, create_stage='acquisition-container-creation') as identifier:
            with diagnostics.stage('acquisition-container-isolation'):
                verify_acquisition_container(controller.object('container', identifier), inputs, staging, uid, gid)
            with diagnostics.stage('acquisition-worker-execution'):
                status, receipt, capped = controller.capture('start', '--attach', identifier, timeout=300)
                check_acquisition_worker(receipt, status, capped, len(bundle_inventory(lock)), diagnostics)
        with diagnostics.stage('artifact-identity'):
            require(file_sha(canary) == canary_hash, 'acquisition-worker-receipt')
            verify_bundle(staging, lock)
            staging.chmod(0o755)
            staging.rename(old)
    print(f'acquisition worker: private public-only inputs, local canary excluded, public CA sha256={hashlib.sha256(ca).hexdigest()}',
          flush=True)


def paragraphs(text):
    for paragraph in text.split('\n\n'):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line.startswith((' ', '\t')):
                key, value = line.split(':', 1)
                require(key not in fields, 'duplicate-package-index-field')
                fields[key] = value.strip()
        if fields:
            yield fields


def verify_metadata(bundle, lock):
    wanted = {row['path']: row for row in lock['packages']}
    ca_package = lock['public_ca']['package']
    authenticated = set()
    ca_authenticated = 0
    snapshot_time = datetime.strptime(SNAPSHOT, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
    for pocket in POCKETS:
        index_path = bundle / f'{pocket}.Packages.xz'
        signed = (bundle / f'{pocket}.InRelease').read_text(encoding='ascii')
        header, separator, checksums = signed.partition('\nSHA256:\n')
        components = re.findall(r'^Components: ([^\n]+)$', header, re.MULTILINE)
        architectures = re.findall(r'^Architectures: ([^\n]+)$', header, re.MULTILINE)
        require(separator and f'\nSuite: {pocket}\n' in header and '\nOrigin: Ubuntu\n' in header
                and '\nLabel: Ubuntu\n' in header and '\nCodename: noble\n' in header
                and len(components) == len(architectures) == 1
                and 'main' in components[0].split() and 'amd64' in architectures[0].split(),
                'release-metadata-identity')
        header_fields = {}
        for line in header.splitlines():
            if line.startswith(('Date: ', 'Valid-Until: ')):
                key, value = line.split(': ', 1)
                require(key not in header_fields, 'release-metadata-identity')
                header_fields[key] = value
        require('Date' in header_fields, 'release-metadata-identity')
        try:
            published = parsedate_to_datetime(header_fields['Date'])
            expiry = (parsedate_to_datetime(header_fields['Valid-Until'])
                      if 'Valid-Until' in header_fields else None)
        except (TypeError, ValueError):
            raise QualificationError('release-metadata-identity', category='invalid-data') from None
        require(published.tzinfo is not None and published <= snapshot_time
                and (expiry is None or expiry.tzinfo is not None and expiry >= snapshot_time),
                'release-metadata-identity')
        table = []
        for line in checksums.splitlines():
            if not line.startswith(' '):
                break
            row = line.split()
            if len(row) == 3 and row[2] == INDEX:
                table.append(row[:2])
        require(table == [[file_sha(index_path), str(index_path.stat().st_size)]], 'signed-package-index-identity')
        with lzma.open(index_path, 'rt', encoding='utf-8') as stream:
            index = stream.read(MAX_FILE_SIZE + 1)
        require(len(index) <= MAX_FILE_SIZE, 'package-index-oversize')
        for fields in paragraphs(index):
            path = fields.get('Filename')
            if pocket == ca_package['pocket'] and path == ca_package['path']:
                ca_authenticated += 1
                expected_ca = [ca_package['name'], ca_package['architecture'], ca_package['version'],
                               str(ca_package['size']), ca_package['sha256']]
                observed_ca = [fields.get(name) for name in ('Package', 'Architecture', 'Version', 'Size', 'SHA256')]
                require(expected_ca == observed_ca and ca_authenticated == 1, 'public-ca-package-identity')
            if path in wanted:
                row = wanted[path]
                expected = [row['name'], row['architecture'], row['version'], str(row['size']), row['sha256']]
                observed = [fields.get(name) for name in ('Package', 'Architecture', 'Version', 'Size', 'SHA256')]
                require(expected == observed, 'signed-package-identity')
                authenticated.add(path)
    require(set(wanted) == authenticated, 'unsigned-package-path')
    require(ca_authenticated == 1, 'public-ca-package-identity')


def native_preflight():
    if sys.platform != 'linux' or platform.machine() != 'x86_64':
        raise NativeUnavailable('native-noble-x86-64-required')
    release = platform.freedesktop_os_release()
    if release.get('ID') != 'ubuntu' or release.get('VERSION_ID') != '24.04':
        raise NativeUnavailable('native-noble-required')
    cpu = Path('/proc/cpuinfo').read_text(encoding='ascii').lower()
    if not any(vendor in cpu for vendor in ('genuineintel', 'authenticamd')) or re.search(r'qemu|tcg|emulat', cpu):
        raise NativeUnavailable('native-cpu-unestablished')
    if os.getuid() == 0 or os.getgid() == 0:
        raise NativeUnavailable('unprivileged-controller-user-required')
    socket_path = Path(SOCKET)
    if not socket_path.exists() or not stat.S_ISSOCK(socket_path.stat().st_mode) or not Path(DOCKER).is_file():
        raise NativeUnavailable('local-docker-unavailable')


class Controller:
    def __init__(self, root, diagnostics=None):
        self.root = root
        self.diagnostics = diagnostics if diagnostics is not None else StageDiagnostics('qualify')
        config = root / 'docker-config'
        config.mkdir(mode=0o700, exist_ok=True)
        require(not config.is_symlink() and stat.S_IMODE(config.stat().st_mode) == 0o700
                and config.stat().st_uid == os.getuid(), 'ambient-docker-config')
        config_file = config / 'config.json'
        if not tuple(config.iterdir()):
            with config_file.open('xb') as handle:
                handle.write(DOCKER_CONFIG)
            config_file.chmod(0o600)
        # Docker CLI otherwise detects a system credential helper even with a blank config.
        require(set(config.iterdir()) == {config_file} and stat.S_ISREG(config_file.lstat().st_mode)
                and stat.S_IMODE(config_file.stat().st_mode) == 0o600 and config_file.stat().st_uid == os.getuid()
                and config_file.read_bytes() == DOCKER_CONFIG, 'ambient-docker-config')
        self.command = [DOCKER, '--host', 'unix://' + SOCKET, '--config', str(config)]
        self.environment = {'HOME': str(root), 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}

    def capture(self, *args, timeout=30):
        return validate.capture_command([*self.command, *args], self.environment, self.root, timeout)

    def checked(self, reason, *args, timeout=30):
        status, output, capped = self.capture(*args, timeout=timeout)
        command_result(reason, status, capped)
        return output

    def object(self, kind, value):
        row = rd1_tools.load_json(self.checked('docker-inspect', kind, 'inspect', '--format', '{{json .}}', value))
        require(isinstance(row, dict), 'docker-inspect-shape')
        return row

    def server(self):
        raw = self.checked('local-docker-info', 'info', '--format', '{{json .}}')
        info = rd1_tools.load_json(raw)
        security = info.get('SecurityOptions') or []
        require(info.get('OSType') == 'linux' and info.get('Architecture') == 'x86_64'
                and info.get('OperatingSystem', '').startswith('Ubuntu 24.04')
                and any(option.startswith('name=seccomp,profile=builtin') for option in security)
                and 'name=apparmor' in security and 'name=rootless' not in security
                and info.get('DefaultRuntime') in ('runc', 'io.containerd.runc.v2'), 'docker-native-security-profile')
        verify_registry_config(info)
        registry_certificates = DAEMON_REGISTRY_CERTIFICATES
        require(not registry_certificates.is_symlink() and (not registry_certificates.exists()
                or (registry_certificates.is_dir() and not tuple(registry_certificates.iterdir()))),
                'daemon-registry-certificate-overrides')
        version = info.get('ServerVersion')
        require(isinstance(version, str) and re.fullmatch(r'[0-9a-zA-Z.+~-]{1,60}', version), 'docker-version')
        print(f'controller: Ubuntu 24.04 x86_64, Docker {version}', flush=True)

    def base_image(self):
        source = IMAGE['repository'] + '@' + IMAGE['manifest']
        inspected = self.object('image', source)
        digests = {value.removeprefix('docker.io/').removeprefix('library/')
                   for value in inspected.get('RepoDigests', [])}
        require(inspected.get('Id') == IMAGE['configuration'] and inspected.get('Os') == 'linux'
                and inspected.get('Architecture') == 'amd64' and ('ubuntu@' + IMAGE['manifest']) in digests
                and inspected.get('RootFS', {}).get('Layers') == [IMAGE['diff_id']]
                and inspected.get('Config', {}).get('Env') == BASE_ENV
                and not inspected['Config'].get('Volumes'), 'base-image-identity')
        return IMAGE['configuration']

    @contextmanager
    def container(self, options, image, argv, *, create_stage='container-creation'):
        name = f'rd9a-{random_names.token_hex(12)}'
        primary = False
        try:
            with self.diagnostics.stage(create_stage):
                identifier = self.checked('container-create', 'create', '--name', name, *options, image, *argv).decode().strip()
                require(valid_digest(identifier), 'container-id')
            yield identifier
        except BaseException:
            primary = True
            raise
        finally:
            with self.diagnostics.cleanup(primary):
                status, _, capped = self.capture('container', 'rm', '--force', name)
                # Independently check absence even if docker rm reports a nonzero exit.
                visible = self.checked('container-cleanup-inspection', 'ps', '-a', '--filter', f'name=^/{name}$',
                                       '--format', '{{.Names}}').strip()
                if visible or capped:
                    category = 'subprocess-output-truncated' if capped else 'verification-error'
                    raise QualificationError('container-cleanup', category=category, exit_status=status,
                                             truncated=capped)


def bind(path, target):
    return f'type=bind,source={path},target={target},readonly'


def verify_archive_signatures(controller, base):
    bundle = controller.root / 'bundle'
    options = ['--pull=never', '--network=none', '--platform=linux/amd64', '--read-only', '--cap-drop=ALL',
               '--security-opt=no-new-privileges', '--mount', bind(bundle, '/deps'), '--entrypoint', '/bin/sh']
    command = 'set -eu\n/usr/bin/sha256sum ' + KEYRING + '\n' + '\n'.join(
        f'/usr/bin/gpgv --status-fd 1 --keyring {KEYRING} /deps/{pocket}.InRelease' for pocket in POCKETS)
    with controller.container(options, base, ['-ec', command]) as identifier:
        output = controller.checked('archive-signature', 'start', '--attach', identifier)
        match = re.findall(rb'^\[GNUPG:\] VALIDSIG ([0-9A-F]{40}) [^\r\n]+$', output, flags=re.MULTILINE)
        require(output and output.splitlines()[0] == f'{KEYRING_SHA256}  {KEYRING}'.encode() and match == [ARCHIVE_SIGNER.encode()] * len(POCKETS)
                and not re.search(rb'^\[GNUPG:\] (?:BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|NO_PUBKEY)\b', output, re.MULTILINE),
                'archive-signer')


FIXTURE_PHASES = (
    'offline-dependency-inventory', 'service-start-suppression',
    'apt-transaction-preparation', 'apt-dependency-resolution', 'apt-dpkg-installation',
    'generated-host-key-removal', 'synthetic-account-creation', 'synthetic-pam-configuration',
)
FIXTURE_MARKER = re.compile(rb'RD9a fixture phase=([a-z-]+) status=(started|passed)\Z')

# This script runs only in the disposable, network-denied installation container.
# The explicit phase lines are parsed by the controller; APT output remains private.
INSTALL = r'''
export DEBIAN_FRONTEND=noninteractive
umask 022
phase_start() { printf 'RD9a fixture phase=%s status=started\n' "$1"; }
phase_pass() { printf 'RD9a fixture phase=%s status=passed\n' "$1"; }
phase_start offline-dependency-inventory
set -- /deps/*.deb
[ "$#" -eq 32 ] || exit 1
for archive do
    [ -f "$archive" ] || exit 1
    [ -r "$archive" ] || exit 1
done
phase_pass offline-dependency-inventory
phase_start service-start-suppression
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
/bin/chmod 0755 /usr/sbin/policy-rc.d
[ -x /usr/sbin/policy-rc.d ] || exit 1
phase_pass service-start-suppression
phase_start apt-transaction-preparation
[ -x /usr/bin/apt-get ] || exit 1
[ -x /usr/bin/dpkg ] || exit 1
[ -w /var/lib/dpkg ] || exit 1
[ -w /var/cache/apt/archives ] || exit 1
phase_pass apt-transaction-preparation
phase_start apt-dependency-resolution
/usr/bin/apt-get --simulate --no-install-recommends --yes \
    -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- install /deps/*.deb
phase_pass apt-dependency-resolution
phase_start apt-dpkg-installation
/usr/bin/apt-get --no-install-recommends --yes \
    -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- install /deps/*.deb
phase_pass apt-dpkg-installation
phase_start generated-host-key-removal
[ -x /usr/sbin/policy-rc.d ] || exit 1
/bin/rm -f /etc/ssh/ssh_host_* /usr/sbin/policy-rc.d
set -- /etc/ssh/ssh_host_*
[ "$#" -eq 1 ] || exit 1
[ "$1" = '/etc/ssh/ssh_host_*' ] || exit 1
[ ! -e /usr/sbin/policy-rc.d ] || exit 1
phase_pass generated-host-key-removal
phase_start synthetic-account-creation
/usr/sbin/groupadd -g 1500 rd9a
/usr/sbin/groupadd -g 1501 rd9a-client
/usr/sbin/useradd -M -u 1500 -g rd9a -d /run/rd9a-home -s /bin/sh -p 'RD9A-fixture-no-local-auth-hash' rd9a
/usr/sbin/useradd -M -u 1501 -g rd9a-client -d /run/rd9a-client -s /bin/sh -p 'RD9A-fixture-no-local-auth-hash' rd9a-client
/usr/sbin/usermod -aG rd9a rd9a-client
/usr/sbin/usermod -aG rd9a -p 'RD9A-fixture-no-local-auth-hash' root
[ "$(/usr/bin/id -u rd9a)" = 1500 ] || exit 1
[ "$(/usr/bin/id -u rd9a-client)" = 1501 ] || exit 1
phase_pass synthetic-account-creation
phase_start synthetic-pam-configuration
printf '%s\n' 'auth required pam_deny.so' 'account required pam_unix.so' \
    'session required pam_permit.so' > /etc/pam.d/sshd
[ -s /etc/pam.d/sshd ] || exit 1
phase_pass synthetic-pam-configuration
'''

# Runtime context is checked before invoking APT, in addition to pre-start inspect.
# Kept separate from INSTALL so emulated package-order diagnostics remain possible.
INSTALL_APPARMOR_GUARD = r'''
profile=$(/bin/cat /proc/self/attr/current) || exit 1
[ "$profile" = 'docker-default (enforce)' ] || exit 1
'''


def fixture_install_failure(output, phase, lock):
    """Classify only recognized, lock-bound package-manager diagnostics."""
    ordinals = {name: number for number, name in enumerate(sorted(bundle_inventory(lock)), 1)}
    names = {Path(row['path']).name: ordinals[Path(row['path']).name] for row in lock['packages']}
    packages = {}
    for row in lock['packages']:
        packages.setdefault(row['name'], []).append(ordinals[Path(row['path']).name])
    for line in output.splitlines():
        if phase == 'apt-dpkg-installation':
            match = re.fullmatch(rb"E: Internal Error, Pathname to install is not absolute '([A-Za-z0-9_.+~-]+\.deb)'", line)
            if match and match.group(1).decode('ascii') in names:
                return 'apt-local-path-not-absolute', names[match.group(1).decode('ascii')]
            match = re.fullmatch(rb'dpkg: error processing package ([a-z0-9][a-z0-9.+-]+) \(\-\-configure\):', line)
            if match and len(packages.get(match.group(1).decode('ascii'), [])) == 1:
                return 'package-configuration-failed', packages[match.group(1).decode('ascii')][0]
            match = re.fullmatch(rb'dpkg: error processing archive /deps/([A-Za-z0-9_.+~-]+\.deb) \(\-\-install\):', line)
            if match and match.group(1).decode('ascii') in names:
                return 'apt-dpkg-install-failed', names[match.group(1).decode('ascii')]
            if line == b'E: Sub-process /usr/bin/dpkg returned an error code (1)':
                return 'apt-dpkg-install-failed', None
        if phase in ('apt-dependency-resolution', 'apt-dpkg-installation') and line == b'E: Unable to correct problems, you have held broken packages.':
            return 'apt-dependency-resolution', None
    return 'fixture-unclassified-failure', None


def parse_fixture_install(output, status, truncated, diagnostics, lock):
    """Require every ordered phase and a successful outer Docker process before sealing."""
    if truncated:
        raise QualificationError('offline-package-install', category='subprocess-output-truncated',
                                 exit_status=status, truncated=True)
    observed = []
    for line in output.splitlines():
        if line.startswith(b'RD9a fixture'):
            match = FIXTURE_MARKER.fullmatch(line)
            require(match is not None, 'fixture-install-receipt')
            observed.append((match.group(1).decode('ascii'), match.group(2).decode('ascii')))
            require(len(observed) <= 2 * len(FIXTURE_PHASES), 'fixture-install-receipt')
    index = 0
    active = None
    for phase, state in observed:
        require(index < len(FIXTURE_PHASES) and phase == FIXTURE_PHASES[index], 'fixture-install-receipt')
        if active is None:
            require(state == 'started', 'fixture-install-receipt')
            active = phase
        else:
            require(state == 'passed' and phase == active, 'fixture-install-receipt')
            diagnostics.record(phase, 'passed')
            active = None
            index += 1
    if status != 0:
        if active is not None:
            classification, ordinal = fixture_install_failure(output, active, lock)
            diagnostics.record(active, 'failed', classification=classification, category='subprocess-exit',
                               exit_status=status, truncated=False, artifact_ordinal=ordinal)
        raise QualificationError('offline-package-install', category='subprocess-exit',
                                 exit_status=status, truncated=False)
    require(active is None and index == len(FIXTURE_PHASES), 'fixture-install-receipt')


PACKAGE_QUERY = r"${db:Status-Abbrev}\t${Package}\t${Architecture}\t${Version}\n"


def installed_inventory(controller, image, lock):
    options = ['--pull=never', '--network=none', '--platform=linux/amd64', '--read-only', '--cap-drop=ALL',
               '--security-opt=no-new-privileges', '--entrypoint', '/bin/sh']
    command = f"/usr/bin/dpkg-query -W -f='{PACKAGE_QUERY}'\n/usr/bin/sha256sum " + ' '.join(EXECUTABLES)
    with controller.container(options, image, ['-ec', command]) as identifier:
        with controller.diagnostics.stage('installed-package-identity'):
            raw = controller.checked('installed-identity-inventory', 'start', '--attach', identifier)
            packages = []
            executable_lines = []
            for line in raw.decode('ascii').splitlines():
                if line.startswith('ii \t'):
                    row = line.split('\t')[1:]
                    require(len(row) == 3 and valid_identity(*row), 'installed-package-identity')
                    packages.append(row)
                else:
                    executable_lines.append(line)
            packages.sort()
            require(packages == lock['installed'], 'installed-closure-drift')
        with controller.diagnostics.stage('executable-identity'):
            executables = {}
            for line in executable_lines:
                digest, _, executable = line.partition('  ')
                require(valid_digest(digest) and executable in EXECUTABLES and executable not in executables,
                        'installed-executable-identity')
                executables[executable] = digest
            require(set(executables) == set(EXECUTABLES), 'missing-executable-identity')
            require(executables == lock['executables'], 'installed-executable-drift')
            for name, digest in sorted(executables.items()):
                print(f'executable {name} sha256={digest}', flush=True)
    return packages, executables


def verify_install_container(controller, identifier, base):
    """Admit only the expected offline fixture construction container."""
    container = controller.object('container', identifier)
    host = container['HostConfig']
    mounts = container['Mounts']
    require(container['Image'] == base and container['Config']['Image'] == base
            and host['NetworkMode'] == 'none' and host['Privileged'] is False
            and host['SecurityOpt'] == ['no-new-privileges', 'apparmor=docker-default']
            and not host['PortBindings'] and not host['PublishAllPorts']
            and host['PidMode'] == '' and host['UTSMode'] == ''
            and container.get('AppArmorProfile') == 'docker-default'
            and len(mounts) == 1 and mounts[0]['Type'] == 'bind'
            and mounts[0]['Destination'] == '/deps' and mounts[0]['RW'] is False
            and mounts[0]['Source'] == str(controller.root / 'bundle'),
            'fixture-effective-isolation')


@contextmanager
def fixture_image(controller, base, lock):
    options = ['--pull=never', '--network=none', '--platform=linux/amd64', '--security-opt=no-new-privileges',
               '--security-opt=apparmor=docker-default',
               '--mount', bind(controller.root / 'bundle', '/deps'), '--entrypoint', '/bin/sh']
    tag = f'rd9a-fixture:{random_names.token_hex(12)}'
    primary = False
    try:
        with controller.container(options, base, ['-ec', INSTALL_APPARMOR_GUARD + INSTALL]) as identifier:
            with controller.diagnostics.stage('fixture-container-isolation'):
                verify_install_container(controller, identifier, base)
            with controller.diagnostics.stage('offline-package-installation'):
                status, output, truncated = controller.capture('start', '--attach', identifier, timeout=180)
                parse_fixture_install(output, status, truncated, controller.diagnostics, lock)
            with controller.diagnostics.stage('fixture-image-sealing'):
                image = controller.checked('fixture-seal', 'commit', identifier, tag, timeout=90).decode().strip()
                require(image.startswith('sha256:') and valid_digest(image[7:]), 'fixture-image-identity')
        yield image
    except BaseException:
        primary = True
        raise
    finally:
        with controller.diagnostics.cleanup(primary):
            controller.capture('image', 'rm', tag, timeout=60)
            require(not controller.checked('fixture-image-cleanup', 'image', 'ls', '-q', tag).strip(),
                    'fixture-image-cleanup')


def runtime_options(project):
    options = ['--pull=never', '--platform=linux/amd64', '--network=none', '--ipc=private', '--read-only', '--init',
               '--pids-limit=64', '--security-opt=no-new-privileges', '--cap-drop=ALL',
               '--tmpfs', '/run:rw,nosuid,nodev,size=16m,mode=0755',
               '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777',
               '--mount', bind(project, '/source'), '--hostname', 'rd9a-fixture', '--log-driver=none',
               '--entrypoint', '/usr/bin/python3']
    for capability in CAPABILITIES:
        options += ['--cap-add', capability]
    return options


def verify_container(controller, identifier, project):
    container = controller.object('container', identifier)
    host = container['HostConfig']
    require(host['NetworkMode'] == 'none' and host['IpcMode'] == 'private' and host['ReadonlyRootfs'] is True
            and host['Privileged'] is False and host['PidsLimit'] == 64 and host['Init'] is True
            and host['PidMode'] == '' and host['UTSMode'] == '' and host['CgroupnsMode'] in ('', 'private')
            and not host['Devices'] and not host['PortBindings'] and not host['PublishAllPorts']
            and {value.removeprefix('CAP_') for value in host['CapAdd']} == set(CAPABILITIES)
            and {value.removeprefix('CAP_') for value in host['CapDrop']} == {'ALL'}
            and host['SecurityOpt'] == ['no-new-privileges']
            and container['AppArmorProfile'] in ('', 'docker-default'),
            'fixture-effective-isolation')
    mounts = container['Mounts']
    binds = [mount for mount in mounts if mount['Type'] == 'bind']
    tmpfs = host['Tmpfs'] or {}
    require(len(binds) == 1 and binds[0]['Source'] == str(project) and binds[0]['Destination'] == '/source'
            and binds[0]['RW'] is False and set(tmpfs) == {'/run', '/tmp'}
            and all(mount['Type'] in ('bind', 'tmpfs') for mount in mounts), 'fixture-effective-mounts')


def verified_observation(item, policy):
    """Allow only known protocol fields, algorithms and synthetic identities across the boundary."""
    if not isinstance(item, dict):
        return False
    kind = item.get('kind')
    if kind == 'transport':
        if not (closed(item, ('kind', 'strict_kex', 'exchanges')) and item['strict_kex'] is True and
                isinstance(item['exchanges'], list) and 1 <= len(item['exchanges']) <= 8):
            return False
        for exchange in item['exchanges']:
            if not (closed(exchange, ('kex', 'host_key', 'directions', 'newkeys_sent', 'newkeys_received',
                                      'after_authentication')) and
                    exchange['kex'] in (*policy.kex, _CLASSICAL) and
                    exchange['host_key'] in (*policy.host_key_algorithms, _ECDSA) and
                    exchange['newkeys_sent'] is True and exchange['newkeys_received'] is True and
                    type(exchange['after_authentication']) is bool):
                return False
            directions = exchange['directions']
            if not (isinstance(directions, list) and len(directions) == 2 and
                    all(isinstance(row, list) and len(row) == 4 and row[2:] == ['<implicit>', 'none'] and
                        row[1] in policy.ciphers for row in directions) and directions[0][1] == directions[1][1] and
                    sorted(row[0] for row in directions if isinstance(row[0], str)) ==
                    ['client->server', 'server->client']):
                return False
        return item['exchanges'][0]['after_authentication'] is False
    if kind == 'authenticated':
        return (closed(item, ('kind', 'method', 'user_signature', 'observed_uid', 'expected_uid')) and
                item['method'] == 'publickey' and item['user_signature'] in (*policy.user_key_algorithms, _ECDSA) and
                all(type(item[key]) is int and item[key] in (0, _LOGIN_UID, _CLIENT_UID)
                    for key in ('observed_uid', 'expected_uid')) and item['observed_uid'] == item['expected_uid'])
    if kind == 'refusal':
        if not closed(item, ('kind', 'classification', 'peer_offer')):
            return False
        outcome = item['classification']
        offer = item['peer_offer']
        if outcome == 'no-common-kex':
            return offer in (list(policy.kex), [_CLASSICAL])
        if outcome == 'no-common-host-key':
            return offer == [_ECDSA]
        return outcome in ('unknown-host', 'changed-host', 'publickey-refused') and offer == []
    fallback_fields = {
        'fallback-comparator': ('output_empty', 'askpass_marker_created',
                                'method_advertisement_present', 'advertised_methods_expected',
                                'password_selected', 'server_password_refused', 'expected_refusal'),
        'fallback-policy-client': ('output_empty', 'askpass_marker_created',
                                   'explicit_key_offered', 'expected_refusal', 'fallback_selected'),
    }
    if kind in fallback_fields:
        fields = fallback_fields[kind]
        if not (closed(item, ('kind', 'exit_status', 'failure_classification', *fields)) and
                type(item['exit_status']) is int and -128 <= item['exit_status'] <= 255 and
                all(type(item[field]) is bool for field in fields)):
            return False
        expected = (p10_comparator_classification(item) if kind == 'fallback-comparator'
                    else p10_policy_client_classification(item))
        return item['failure_classification'] == expected
    return False


def render_protocol_report(transcript, status, project=ROOT, *, diagnostics=None):
    import ssh_policy

    report = rd1_tools.load_json(transcript)
    if isinstance(report, dict) and 'worker_cleanup_failed' in report:
        require(closed(report, ('worker_cleanup_failed', 'receipt')) and report['worker_cleanup_failed'] is True
                and status != 0, 'fixture-receipt-shape')
        if diagnostics is not None:
            diagnostics.failure('cleanup', QualificationError('fixture-runtime-cleanup'))
        report = report['receipt']
    if closed(report, ('preflight',)):
        permitted = {
            'native-noble-runtime-required', 'runtime-lsm-or-seccomp', 'runtime-capability-drift',
            'runtime-source-or-root-is-writable', 'runtime-scratch-isolation', 'runtime-network-isolation',
            'runtime-egress-denial', 'runtime-host-state-exposure', 'runtime-executable-receipt-incomplete',
            'runtime-executable-drift', 'runtime-package-inventory', 'runtime-package-drift', 'runtime-openssh-version',
            'runtime-preexisting-ssh-daemon', 'runtime-login-identities', 'runtime-prerequisite',
            'runtime-library-identity', 'protocol-suite-deadline',
        }
        reason = report['preflight']
        require(status == 2 and isinstance(reason, str) and reason in permitted, 'fixture-preflight-receipt')
        error = QualificationError(reason, exit_status=status)
        if diagnostics is not None and reason == 'runtime-library-identity':
            with diagnostics.stage('linked-library-identity'):
                raise error
        raise error
    require(closed(report, ('cases', 'events', 'observations', 'linked_libraries')), 'fixture-receipt-shape')
    stage = diagnostics.stage('linked-library-identity') if diagnostics else contextlib.nullcontext()
    with stage:
        libraries = report['linked_libraries']
        require(isinstance(libraries, dict) and 0 < len(libraries) <= 64 and
                all(isinstance(path, str) and LIBRARY_PATH.fullmatch(path) and valid_digest(digest)
                    for path, digest in libraries.items()),
                'fixture-linked-library-evidence')
        for path, digest in sorted(libraries.items()):
            print(f'linked runtime {path} sha256={digest}', flush=True)
    counts, observed, accepted = validate.evaluate_test_report(json.dumps(report['cases']), PROTOCOL_IDS)
    events = report['events']
    require(isinstance(events, list) and len(events) <= 256 and all(isinstance(row, list) and len(row) == 2
            and isinstance(row[0], str) and row[0] in observed
            and isinstance(row[1], str) and row[1] in PROTOCOL_EVENTS for row in events), 'fixture-evidence-shape')
    policy = ssh_policy.load_policy(project)
    observations = report['observations']
    require(isinstance(observations, list) and len(observations) <= 256 and
            all(isinstance(row, list) and len(row) == 2 and isinstance(row[0], str) and row[0] in observed and
                verified_observation(row[1], policy) and
                (row[1]['kind'] not in ('fallback-comparator', 'fallback-policy-client') or
                 row[0].startswith('rd9a.protocol.test_P10_')) for row in observations),
            'fixture-observation-shape')
    for case in sorted(PROTOCOL_IDS):
        print(f'{case}: {observed.get(case, "not-run")}', flush=True)
    for case, reason in events:
        print(f'{case}: {reason}', flush=True)
    for case, row in observations:
        print(f'{case}: {json.dumps(row, sort_keys=True, separators=(",", ":"))}', flush=True)
    print('SSH protocol ' + ', '.join(f'{name}={value}' for name, value in counts.items()), flush=True)
    if status != 0 or not accepted:
        category = 'subprocess-exit' if status else 'verification-error'
        raise QualificationError('fixture-mandatory-tests', category=category, exit_status=status)
    evidence_by_case = {name: set() for name in PROTOCOL_IDS}
    for case, reason in events:
        evidence_by_case[case].add(reason)
    expected_events = {
        'P02': {'effective-classical-kex-control', 'effective-environment-control',
                'account-specific-authorization', 'publickey-refused'},
        'P03': {'healthy-hybrid'}, 'P04': {'completed-rekey'}, 'P05': {'no-common-kex'},
        'P06': {'no-common-kex'}, 'P07': {'unknown-host'}, 'P08': {'changed-host'},
        'P09': {'publickey-refused'}, 'P10': {'askpass-control', 'askpass-scratch-cleanup',
                                                   'publickey-refused'},
        'P11': {'no-common-host-key', 'publickey-refused'}, 'P12': {'changed-host', 'publickey-refused'},
        'P13': {'no-listener'}, 'P14': {'unknown-host', 'publickey-refused'},
        'P15': {'fresh-session', 'ambient-proxy-control', 'ambient-agent-authentication-control',
                'ambient-agent-authentication-refused', 'multiplexed-control',
                'agent-forwarding-control', 'tcp-forwarding-refused', 'publickey-refused'},
    }
    observations_by_case = {name: [] for name in PROTOCOL_IDS}
    for case, row in observations:
        observations_by_case[case].append(row)
    for case, rows in observations_by_case.items():
        number = case.split('_')[1]
        require({'cleanup-ok', 'case-scratch-cleanup', *expected_events.get(number, ())} <= evidence_by_case[case],
                'fixture-missing-security-evidence')
        exchanges = [epoch for row in rows if row['kind'] == 'transport' for epoch in row['exchanges']]
        require(any(epoch['kex'] in policy.kex and epoch['host_key'] in policy.host_key_algorithms
                    for epoch in exchanges) and any(row['kind'] == 'authenticated' and
                    row['user_signature'] in policy.user_key_algorithms and row['observed_uid'] == _LOGIN_UID
                    for row in rows), 'fixture-missing-positive-protocol-evidence')
        refusals = {row['classification'] for row in rows if row['kind'] == 'refusal'}
        require(evidence_by_case[case] & PROTOCOL_REFUSALS == refusals, 'fixture-missing-refusal-evidence')
        if number in ('P05', 'P06'):
            offer = list(policy.kex) if number == 'P05' else [_CLASSICAL]
            require(any(row['kind'] == 'refusal' and row['peer_offer'] == offer for row in rows),
                    'fixture-missing-complementary-offer')
        if number == 'P04':
            require(any(len(row['exchanges']) > 1 and row['exchanges'][1]['after_authentication']
                        for row in rows if row['kind'] == 'transport'), 'fixture-missing-rekey-observation')
        if number == 'P10':
            comparator = [row for row in rows if row['kind'] == 'fallback-comparator']
            policy_client = [row for row in rows if row['kind'] == 'fallback-policy-client']
            require(len(comparator) == len(policy_client) == 1 and
                    comparator[0]['exit_status'] == policy_client[0]['exit_status'] == 255 and
                    all(comparator[0][field] is True for field in (
                        'output_empty', 'askpass_marker_created', 'method_advertisement_present',
                        'advertised_methods_expected', 'password_selected', 'server_password_refused',
                        'expected_refusal')) and comparator[0]['failure_classification'] == 'passed' and
                    all(policy_client[0][field] is True for field in (
                        'output_empty', 'explicit_key_offered', 'expected_refusal')) and
                    policy_client[0]['askpass_marker_created'] is False and
                    policy_client[0]['fallback_selected'] is False and
                    policy_client[0]['failure_classification'] == 'passed',
                    'fixture-missing-fallback-evidence')


def run_fixture(controller, project, projection_id, image, packages, executables, libraries):
    expected = {'packages': packages, 'executables': executables, 'caps': CAPABILITY_MASK,
                'source_sha256': projection_id, 'linked_libraries': libraries}
    args = ['-I', '-B', '/source/scripts/qualify_ssh.py', '_worker', json.dumps(expected, separators=(',', ':'))]
    diagnostics = controller.diagnostics
    with controller.container(runtime_options(project), image, args) as identifier:
        with diagnostics.stage('fixture-isolation'):
            verify_container(controller, identifier, project)
        diagnostics.record('protocol-execution', 'started')
        try:
            status, transcript, capped = controller.capture('start', '--attach', identifier, timeout=315)
            if capped:
                command_result('fixture-evidence-too-large', status, capped)
        except (Exception, KeyboardInterrupt) as error:
            diagnostics.failure('protocol-execution', error)
            raise
        if status == 0:
            diagnostics.record('protocol-execution', 'passed')
        else:
            diagnostics.record('protocol-execution', 'failed', classification='fixture-process-exit',
                               category='subprocess-exit', exit_status=status, truncated=False)
        # Preserve a receipt failure even if container cleanup also fails.
        with diagnostics.stage('mandatory-receipt'):
            render_protocol_report(transcript, status, project, diagnostics=diagnostics)


def operation(action, root, commit, diagnostics):
    with diagnostics.stage('native-controller'):
        native_preflight()
    with diagnostics.stage('source-observation'):
        origin = source_view(commit)
        origin_id = observed_identity(origin)
    with diagnostics.stage('private-workspace'):
        require(SAFE_ROOT.fullmatch(str(root)) is not None and not root.is_symlink() and root.is_dir()
                and root.stat().st_uid == os.getuid() and stat.S_IMODE(root.stat().st_mode) == 0o700, 'private-workspace')
    with diagnostics.stage('docker-preflight'):
        controller = Controller(root, diagnostics)
        controller.server()
    with contextlib.ExitStack() as stack:
        with diagnostics.stage('frozen-projection'):
            scratch = stack.enter_context(diagnostics.temporary_directory(prefix='source-', dir=root))
            project = scratch / 'projection'
            project_id = freeze(project, origin[1])
        with diagnostics.stage('dependency-lock'):
            lock = parse_lock((project / LOCK).read_bytes())
        with diagnostics.stage('public-ca'):
            ca = admit_public_ca(project, lock, diagnostics)
        receipt = root / 'acquisition.json'
        evidence = {'commit': commit, 'source': origin_id, 'projection': project_id}
        if action == 'acquire':
            with diagnostics.stage('acquisition-receipt'):
                require(not receipt.exists(), 'acquisition-receipt-exists')
            with diagnostics.stage('registry-image-pull'):
                pull_public_image()
        else:
            with diagnostics.stage('acquisition-receipt'):
                require(not receipt.is_symlink() and rd1_tools.load_json(receipt.read_bytes()) == evidence,
                        'source-acquisition-drift')
        with diagnostics.stage('base-image-identity'):
            base = controller.base_image()
        if action == 'acquire':
            download_bundle(controller, base, lock, ca)
        else:
            with diagnostics.stage('artifact-identity'):
                verify_bundle(root / 'bundle', lock)
        with diagnostics.stage('archive-signature'):
            verify_archive_signatures(controller, base)
        with diagnostics.stage('signed-package-metadata'):
            verify_metadata(root / 'bundle', lock)
        if action == 'qualify':
            with fixture_image(controller, base, lock) as image:
                packages, executables = installed_inventory(controller, image, lock)
                run_fixture(controller, project, project_id, image, packages, executables, lock['linked_libraries'])
        with diagnostics.stage('source-reconciliation'):
            verify_projection(project, project_id)
            require(source_view(commit) == origin, 'source-changed-during-qualification')
        if action == 'acquire':
            with diagnostics.stage('acquisition-receipt'):
                with receipt.open('x', encoding='ascii') as handle:
                    json.dump(evidence, handle, sort_keys=True)
    print(f'RD9a {action} source={origin_id} projection={project_id} image={IMAGE["manifest"]}', flush=True)


class DiagnosticArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise QualificationError('invalid-command-line')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '_worker':
        try:
            require(ROOT == Path('/source'), 'runtime-root')
            expected = rd1_tools.load_json(sys.argv[2])
            verify_projection(ROOT, expected['source_sha256'])
            return run_protocol(ROOT, expected)
        except Exception:
            print('RD9a disposable worker identity or boundary failure', flush=True)
            return 1
    operation_name = sys.argv[1] if len(sys.argv) > 1 else 'unknown'
    diagnostics = StageDiagnostics(operation_name)
    try:
        parser = DiagnosticArgumentParser(description=__doc__)
        parser.add_argument('action', choices=('acquire', 'qualify'))
        parser.add_argument('--root', required=True, type=Path)
        source = parser.add_mutually_exclusive_group(required=True)
        source.add_argument('--commit')
        source.add_argument('--candidate', action='store_true')
        arguments = parser.parse_args()
    except QualificationError as error:
        diagnostics.failure('command-line', error)
        return 1
    try:
        operation(arguments.action, arguments.root, arguments.commit, diagnostics)
    except NativeUnavailable as error:
        diagnostics.failure('native-controller', error)
        return 2
    except (Exception, KeyboardInterrupt) as error:
        diagnostics.failure('operation', error)
        return 1
    return 0


# Runtime qualification. Every address, account and credential below belongs to the
# disposable worker, and comparator settings are never returned by the renderer.
_PROTOCOL_LIMIT = 65536
_LOGIN = 'rd9a'
_CLIENT = 'rd9a-client'
_LOGIN_UID = 1500
_CLIENT_UID = 1501
_HOST = '127.0.0.1'
_ALIAS = 'holy-server'
_PORT = 22223
_CLASSICAL = 'curve25519-sha256'
_ECDSA = 'ecdsa-sha2-nistp256'
_SENTINEL = '/usr/bin/id -u'
_HOST_CLIENT = '/usr/bin/ssh'
_HOST_DAEMON = '/usr/sbin/sshd'
_SOCKET = ('127.0.0.1', _PORT)
_REKEY_BYTES = 40960
_AUTHENTICATED = rb'^Authenticated to 127\.0\.0\.1 \(\[127\.0\.0\.1\]:22223\) using "(publickey)"\.$'
_PROXY_AUTHENTICATED = rb'^Authenticated to 127\.0\.0\.1 \(via proxy\) using "(publickey)"\.$'
_CONNECTED = rb'^debug1: Connection established\.$'
_REMOTE_VERSION = rb'^debug1: Remote protocol version 2\.0, remote software version OpenSSH_9\.6p1(?:\s[^\r\n]*)?$'
_ALGORITHM = rb'([A-Za-z0-9@._+-]+)'
_KEX = rb'^debug1: kex: algorithm: ' + _ALGORITHM + rb'$'
_HOST_ALGORITHM = rb'^debug1: kex: host key algorithm: ' + _ALGORITHM + rb'$'
_CIPHERS = (rb'^debug1: kex: (server->client|client->server) cipher: ' + _ALGORITHM +
            rb' MAC: (<implicit>) compression: (none)$')
_STRICT_KEX = rb'^debug3: kex_choose_conf: will use strict KEX ordering$'
_NEWKEYS_SENT = rb'^debug1: SSH2_MSG_NEWKEYS sent$'
_NEWKEYS = rb'^debug1: SSH2_MSG_NEWKEYS received$'
_METHODS = rb'^debug1: Authentications that can continue: ([a-z0-9,-]+)$'
_OFFER = rb'([A-Za-z0-9@._+,-]+)'
_INITIAL_MARKERS = frozenset({b'ext-info-c', b'ext-info-s', b'kex-strict-c-v00@openssh.com',
                              b'kex-strict-s-v00@openssh.com'})


def _matched(pattern, raw):
    return re.search(pattern, raw, re.MULTILINE) is not None


_FALLBACK_METHODS = frozenset({b'publickey', b'password', b'keyboard-interactive'})


def _p10_authentication_denied(raw):
    lines = raw.splitlines()
    if not lines:
        return False
    match = re.fullmatch(rb'rd9a@127\.0\.0\.1: Permission denied \(([a-z,-]+)\)\.', lines[-1])
    if match is None:
        return False
    methods = match[1].split(b',')
    return len(methods) == len(set(methods)) and set(methods) <= _FALLBACK_METHODS


def p10_comparator_classification(evidence):
    for passed, reason in (
        (evidence['exit_status'] == 255, 'fallback-comparator-exit-status'),
        (evidence['output_empty'], 'fallback-comparator-output'),
        (evidence['askpass_marker_created'], 'fallback-comparator-askpass-marker'),
        (evidence['method_advertisement_present'], 'fallback-comparator-advertisement-missing'),
        (evidence['advertised_methods_expected'], 'fallback-comparator-advertised-methods'),
        (evidence['password_selected'], 'fallback-comparator-password-not-selected'),
        (evidence['server_password_refused'], 'fallback-comparator-server-password-not-refused'),
        (evidence['expected_refusal'], 'fallback-comparator-refusal'),
    ):
        if not passed:
            return reason
    return 'passed'


def p10_comparator_evidence(receipt, marker_exists, server_password_refused):
    """Return only bounded observed predicates from the disposable password comparator."""
    methods = re.findall(_METHODS, receipt.diagnostic, re.MULTILINE)
    evidence = {
        'exit_status': receipt.status,
        'output_empty': not receipt.output,
        'askpass_marker_created': marker_exists,
        'method_advertisement_present': bool(methods),
        'advertised_methods_expected': {frozenset(row.split(b',')) for row in methods} == {_FALLBACK_METHODS},
        'password_selected': _matched(rb'^debug1: Next authentication method: password$', receipt.diagnostic),
        'server_password_refused': server_password_refused,
        'expected_refusal': _p10_authentication_denied(receipt.diagnostic),
    }
    return {**evidence, 'failure_classification': p10_comparator_classification(evidence)}


def require_p10_comparator(evidence):
    reason = p10_comparator_classification(evidence)
    _protocol_require(evidence['failure_classification'] == reason, 'fallback-comparator-classification-inconsistent')
    _protocol_require(reason == 'passed', reason)


def p10_policy_client_classification(evidence):
    for passed, reason in (
        (evidence['exit_status'] == 255, 'policy-client-exit-status'),
        (evidence['output_empty'], 'policy-client-output'),
        (not evidence['askpass_marker_created'], 'policy-client-askpass-marker'),
        (evidence['explicit_key_offered'], 'policy-client-explicit-key-not-offered'),
        (evidence['expected_refusal'], 'policy-client-refusal'),
        (not evidence['fallback_selected'], 'policy-client-fallback-selected'),
    ):
        if not passed:
            return reason
    return 'passed'


def p10_policy_client_evidence(receipt, marker_exists, fingerprint):
    """Separate the policy client's observed refusal from comparator observations."""
    raw = receipt.diagnostic
    evidence = {
        'exit_status': receipt.status,
        'output_empty': not receipt.output,
        'askpass_marker_created': marker_exists,
        'explicit_key_offered': _matched(rb'^debug1: Offering public key: .* ED25519 ' +
                                         re.escape(fingerprint) + rb' explicit$', raw),
        'expected_refusal': _p10_authentication_denied(raw),
        'fallback_selected': _matched(rb'^debug1: Next authentication method: '
                                      rb'(?:password|keyboard-interactive|hostbased|gssapi-with-mic)$', raw),
    }
    return {**evidence, 'failure_classification': p10_policy_client_classification(evidence)}


def require_p10_policy_client(evidence):
    reason = p10_policy_client_classification(evidence)
    _protocol_require(evidence['failure_classification'] == reason, 'policy-client-classification-inconsistent')
    _protocol_require(reason == 'passed', reason)


def classify_ssh_failure(status, output, truncated, *, alias=_ALIAS):
    """Classify a completed SSH refusal only when the protocol stage is proven."""
    if status != 255 or truncated or not isinstance(output, bytes) or len(output) > _PROTOCOL_LIMIT:
        return None
    output = output.replace(b'\r\n', b'\n')
    if not (_matched(_CONNECTED, output) and _matched(_REMOTE_VERSION, output)):
        return None
    if _matched(_AUTHENTICATED, output):
        return None
    terminal = output.splitlines()[-1]
    if not _matched(_NEWKEYS, output) and not _matched(_METHODS, output):
        for wire, outcome in ((b'key exchange method', 'no-common-kex'), (b'host key type', 'no-common-host-key'),
                              (b'cipher', 'no-common-cipher')):
            if _matched(rb'^Unable to negotiate with 127\.0\.0\.1 port [0-9]+: no matching '
                        + wire + rb' found\. Their offer: ' + _OFFER + rb'$', terminal):
                return outcome
        host = re.escape(alias.encode('ascii'))
        if terminal == b'Host key verification failed.':
            if _matched(rb'^No [A-Z0-9]+ host key is known for ' + host +
                        rb' and you have requested strict checking\.$', output):
                return 'unknown-host'
            if _matched(rb'^Host key for ' + host + rb' has changed and you have requested strict checking\.$', output):
                return 'changed-host'
    if _matched(_NEWKEYS, output) and _matched(_METHODS, output) and _matched(
            rb'^[-a-z0-9]+@127\.0\.0\.1: Permission denied \(publickey\)\.$', terminal):
        return 'publickey-refused'
    return None


class ProtocolFailure(AssertionError):
    """An independent, fixed failure classification without process output."""


class _ProtocolDeadline(KeyboardInterrupt):
    """Escape unittest's per-case exception handler at the overall deadline."""


def _protocol_require(condition, reason):
    if not condition:
        raise ProtocolFailure(reason)


def _terminate(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=3)


@dataclass(frozen=True)
class _ProtocolCapture:
    status: int
    output: bytes
    diagnostic: bytes
    capped: bool


def _protocol_command(argv, env, cwd, *, client=False, rekey=False, timeout=20):
    process_options = {'user': _CLIENT_UID, 'group': _CLIENT_UID, 'extra_groups': ()} if client else {}
    deadline = time.monotonic() + timeout
    data = {'stdout': bytearray(), 'stderr': bytearray()}
    capped = False
    resumed = False
    with subprocess.Popen(argv, env=env, cwd=cwd, start_new_session=True,
                          stdin=subprocess.PIPE if rekey else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **process_options) as process, \
            selectors.DefaultSelector() as streams:
        try:
            streams.register(process.stdout, selectors.EVENT_READ, 'stdout')
            streams.register(process.stderr, selectors.EVENT_READ, 'stderr')
            while streams.get_map():
                remaining = deadline - time.monotonic()
                events = streams.select(max(0, remaining))
                _protocol_require(remaining > 0 and bool(events), 'bounded-command-timeout')
                for key, _ in events:
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        streams.unregister(key.fileobj)
                        continue
                    target = data[key.data]
                    room = _PROTOCOL_LIMIT - len(target)
                    target.extend(chunk[:room])
                    capped |= len(chunk) > room
                if rekey and not resumed and len(data['stdout']) >= _REKEY_BYTES and len(
                        re.findall(_NEWKEYS, data['stderr'].replace(b'\r\n', b'\n'), re.MULTILINE)) >= 2:
                    process.stdin.write(b'RD9A rekey complete\n')
                    process.stdin.close()
                    resumed = True
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            if process.poll() is None:
                _terminate(process)
    diagnostic = bytes(data['stderr']).replace(b'\r\n', b'\n')
    return _ProtocolCapture(status, bytes(data['stdout']), diagnostic, capped)


def _protocol_env(home):
    return {'PATH': '/usr/bin:/usr/sbin:/bin', 'LC_ALL': 'C', 'HOME': str(home), 'TMPDIR': '/tmp'}


def _runtime_options(line):
    fields = line.split()
    separator = fields.index('-')
    return fields[4], (set(fields[5].split(',')), fields[separator + 1])


def p10_private_executable_mount(mountinfo):
    """Admit only Docker's private executable /dev tmpfs for the synthetic helper."""
    mounted = [options for target, options in map(_runtime_options, mountinfo.splitlines())
               if target == '/dev']
    return (len(mounted) == 1 and mounted[0][1] == 'tmpfs' and
            {'rw', 'nosuid'} <= mounted[0][0] and 'noexec' not in mounted[0][0])


def _check_worker(source, expected):
    release = platform.freedesktop_os_release()
    _protocol_require(platform.machine() == 'x86_64' and release.get('ID') == 'ubuntu' and
                      release.get('VERSION_ID') == '24.04' and os.geteuid() == 0 and source == Path('/source'),
                      'native-noble-runtime-required')
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    _protocol_require(status['NoNewPrivs'].strip() == '1' and status['Seccomp'].strip() == '2' and
                      Path('/proc/self/attr/current').read_text().strip() == 'docker-default (enforce)',
                      'runtime-lsm-or-seccomp')
    allowed_caps = 0x400E3
    _protocol_require(expected['caps'] in (allowed_caps, allowed_caps | (1 << 29)) and
                      all(int(status[field].strip(), 16) == expected['caps'] for field in ('CapEff', 'CapPrm', 'CapBnd')) and
                      all(int(status[field].strip(), 16) == 0 for field in ('CapInh', 'CapAmb')),
                      'runtime-capability-drift')
    mounts = dict(_runtime_options(line) for line in Path('/proc/self/mountinfo').read_text().splitlines())
    _protocol_require(all('ro' in mounts[str(path)][0] for path in ('/', source)) and not (source / '.git').exists(),
                      'runtime-source-or-root-is-writable')
    for path in ('/run', '/tmp'):
        flags, filesystem = mounts[path]
        fs = os.statvfs(path)
        wanted_flags = {'rw', 'nosuid', 'nodev'} | ({'noexec'} if path == '/tmp' else set())
        _protocol_require(filesystem == 'tmpfs' and wanted_flags <= flags and
                          fs.f_blocks * fs.f_frsize == 16 * 1024 * 1024, 'runtime-scratch-isolation')
    _protocol_require(set(os.listdir('/sys/class/net')) == {'lo'} and
                      len(Path('/proc/net/route').read_text().splitlines()) == 1 and
                      all(row.split()[-1] == 'lo' for row in Path('/proc/net/ipv6_route').read_text().splitlines()),
                      'runtime-network-isolation')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        _protocol_require(probe.connect_ex(('192.0.2.1', 22)) in (errno.ENETUNREACH, errno.EHOSTUNREACH),
                          'runtime-egress-denial')
    _protocol_require(Path('/proc/1/comm').read_text().strip() in ('docker-init', 'tini') and
                      not any((Path(path).exists() or Path(path).is_symlink()) for path in
                              ('/run/docker.sock', '/var/run/docker.sock', '/root/.ssh', '/root/.aws',
                               '/root/.docker', '/root/.codex')) and
                      not any(key in os.environ for key in ('SSH_AUTH_SOCK', 'AWS_PROFILE', 'AWS_SESSION_TOKEN',
                                                           'GITHUB_TOKEN', 'DOCKER_HOST', 'HTTPS_PROXY', 'ALL_PROXY')),
                      'runtime-host-state-exposure')
    env = _protocol_env('/tmp')
    expected_paths = {_HOST_CLIENT, _HOST_DAEMON, '/usr/bin/ssh-keygen'}
    _protocol_require(expected_paths <= set(expected['executables']), 'runtime-executable-receipt-incomplete')
    for binary, digest in expected['executables'].items():
        _protocol_require(hashlib.sha256(Path(binary).read_bytes()).hexdigest() == digest, 'runtime-executable-drift')
    # The dpkg database may exceed the diagnostic limit. The bounded command is
    # still appropriate for an explicit closure, so reject an oversized receipt.
    packages = _protocol_command(['/usr/bin/dpkg-query', '-W',
                                  '-f=${Package}\t${Architecture}\t${Version}\t${db:Status-Status}\n'], env, source)
    _protocol_require(packages.status == 0 and not packages.capped, 'runtime-package-inventory')
    actual = [line.split('\t') for line in packages.output.decode('ascii').splitlines()]
    _protocol_require(all(len(row) == 4 for row in actual) and
                      sorted(row[:3] for row in actual if row[3] == 'installed') == sorted(expected['packages']),
                      'runtime-package-drift')
    for binary in (_HOST_CLIENT, _HOST_DAEMON):
        receipt = _protocol_command([binary, '-V'], env, source)
        _protocol_require(receipt.status == 0 and not receipt.capped and
                          any(re.fullmatch(rb'OpenSSH_9\.6p1 Ubuntu-3ubuntu13\.20(?:, .+)?', line) for line in
                              (receipt.output + receipt.diagnostic).splitlines()), 'runtime-openssh-version')


LIBRARY_PATH = re.compile(r'/usr/lib(?:64)?/[a-zA-Z0-9._+/-]+\Z')


def linked_runtime_libraries(source, executables):
    # The worker has already matched these executables to the signed package bytes.
    # Run ldd with a clean environment and retain only resolved, regular distribution libraries.
    libraries = {}
    regular_line = re.compile(rb'(?:[a-zA-Z0-9._+-]+ => )?(/[^ ]+) \(0x[0-9a-f]+\)')
    for executable in sorted(executables):
        result = _protocol_command(['/usr/bin/ldd', executable], _protocol_env('/tmp'), source, timeout=10)
        _protocol_require(result.status == 0 and not result.capped and not result.diagnostic,
                          'runtime-library-identity')
        found = False
        for line in result.output.splitlines():
            line = line.strip()
            if re.fullmatch(rb'linux-vdso\.so\.1 \(0x[0-9a-f]+\)', line):
                continue
            match = regular_line.fullmatch(line)
            _protocol_require(match is not None, 'runtime-library-identity')
            path = Path(match[1].decode('ascii')).resolve(strict=True)
            _protocol_require(LIBRARY_PATH.fullmatch(str(path)) and path.is_file(), 'runtime-library-identity')
            libraries[str(path)] = file_sha(path)
            found = True
        _protocol_require(found, 'runtime-library-identity')
    _protocol_require(0 < len(libraries) <= 64, 'runtime-library-identity')
    return libraries


def _listener_present(port):
    target = f'0100007F:{port:04X}'
    ipv4 = [row.split() for row in Path('/proc/net/tcp').read_text().splitlines()[1:]]
    ipv6 = [row.split() for row in Path('/proc/net/tcp6').read_text().splitlines()[1:]]
    listeners = [row[1] for row in ipv4 + ipv6 if row[3] == '0A']
    _protocol_require(not (set(listeners) - {target}), 'fixture-unexpected-listener')
    return listeners == [target]


def _runtime_pids():
    return {int(entry.name) for entry in Path('/proc').iterdir() if entry.name.isascii() and entry.name.isdigit()}


def _wait_for(check, reason, seconds=3):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.02)
    raise ProtocolFailure(reason)


def p10_server_password_refused(audit):
    """Observe the pinned daemon's failed-password event without exporting its log."""
    pattern = rb'^Failed password for rd9a from 127\.0\.0\.1 port [0-9]+ ssh2$'
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if audit.matches(pattern):
            return True
        time.sleep(0.02)
    return False


def _sshd_processes():
    processes = {}
    for path in Path('/proc').glob('[0-9]*/status'):
        try:
            fields = dict(line.split(':', 1) for line in path.read_text().splitlines())
        except FileNotFoundError:
            continue
        if fields['Name'].strip() == 'sshd':
            processes[int(path.parent.name)] = (int(fields['PPid']), int(fields['Uid'].split()[1]), fields['State'])
    return processes


class _DaemonLog:
    def __init__(self, process):
        self.process = process
        self.data = bytearray()
        self.capped = False
        self.thread = threading.Thread(target=self._drain, daemon=True)
        self.thread.start()

    def _drain(self):
        while chunk := os.read(self.process.stdout.fileno(), 8192):
            room = _PROTOCOL_LIMIT - len(self.data)
            self.data.extend(chunk[:room])
            self.capped |= len(chunk) > room

    def matches(self, pattern):
        _protocol_require(not self.capped, 'daemon-diagnostic-cap')
        return _matched(pattern, bytes(self.data).replace(b'\r\n', b'\n'))


class ProtocolCases(unittest.TestCase):
    """Exactly one accounted outcome per required protocol identity."""

    source = None
    expected = None
    events = None
    observations = None

    def mark(self, event):
        self.events.append([self.id(), event])

    def observe(self, kind, **properties):
        self.observations.append([self.id(), {'kind': kind, **properties}])

    def id(self):
        return 'rd9a.protocol.' + self._testMethodName

    def setUp(self):
        import ssh_policy

        self.policy_module = ssh_policy
        self.policy = ssh_policy.load_policy(self.source)
        self.temp = tempfile.TemporaryDirectory(prefix='rd9a-', dir='/run')
        self.root = Path(self.temp.name)
        self.addCleanup(self.clean_case)
        self.root.chmod(0o755)
        self.server = self.root / 'server'
        self.server.mkdir(mode=0o700)
        self.client = self.root / 'client'
        self.client.mkdir(mode=0o700)
        os.chown(self.client, _CLIENT_UID, _CLIENT_UID)
        self.authorized = self.root / 'authorized'
        self.authorized.mkdir(mode=0o755)
        self.config = self.client / 'profile'
        self.known = self.client / 'known-hosts'
        self.host_key = self.key(self.server / 'host')
        self.user_key = self.key(self.client / 'device', client=True)
        self.negative_key = self.key(self.client / 'other', client=True)
        self.pin(self.host_key)
        self.authorize(self.user_key)

    def clean_case(self):
        self.temp.cleanup()
        _protocol_require(not self.root.exists() and not _listener_present(_PORT) and not _sshd_processes(),
                          'fixture-case-cleanup')
        self.mark('case-scratch-cleanup')

    def checked(self, argv, *, client=False, env=None):
        value = _protocol_command(argv, env or _protocol_env(self.client if client else '/tmp'),
                                  self.client if client else self.root, client=client, timeout=10)
        _protocol_require(value.status == 0 and not value.capped, 'fixture-command-failed')
        return value

    def key(self, path, *, client=False, algorithm='ed25519'):
        self.checked(['/usr/bin/ssh-keygen', '-q', '-t', algorithm, '-N', '', '-C', 'RD9A fixture', '-f', path],
                     client=client)
        return path

    def fingerprint(self, key):
        pubfile = key.with_suffix('.pub')
        return self.checked(['/usr/bin/ssh-keygen', '-E', 'sha256', '-lf', pubfile]).output.split()[1]

    def client_write(self, filename, data, mode=0o600):
        temporary = filename.with_name(filename.name + '.new')
        temporary.write_bytes(data)
        temporary.chmod(mode)
        os.chown(temporary, _CLIENT_UID, _CLIENT_UID)
        temporary.replace(filename)

    def pin(self, key, *, path=None):
        pub = key.with_suffix('.pub').read_bytes().split()[:2]
        self.client_write(path or self.known, b' '.join((_ALIAS.encode(), *pub)) + b'\n')

    def authorize(self, key, *, user=_LOGIN, destination=None):
        path = destination or self.authorized / user
        temporary = path.with_name(path.name + '.new')
        temporary.write_bytes(key.with_suffix('.pub').read_bytes())
        temporary.chmod(0o644)
        temporary.replace(path)

    def client_profile(self, *, user=_LOGIN, identity=None, changes=None):
        profile = self.policy_module.client_options(self.policy, platform='noble', alias=_ALIAS, address=_HOST,
                                                    port=_PORT, user=user, known_hosts=self.known,
                                                    identity=identity or self.user_key)
        if changes is None:
            return profile
        return self.policy_module.ClientProfile(profile.alias, {**profile.options, **changes})

    def server_profile(self, *, host=None, changes=None):
        options = self.policy_module.server_options(self.policy, address=_HOST, port=_PORT, group=_LOGIN,
                                                   host_key=host or self.host_key,
                                                   authorized_keys_file=self.authorized / '%u')
        return options if changes is None else {**options, **changes}

    def write_client(self, profile=None):
        profile = profile or self.client_profile()
        self.client_write(self.config, self.policy_module.render_client(profile).encode('ascii'))
        return profile

    def write_server(self, options=None, *, extra=''):
        options = options or self.server_profile()
        path = self.server / 'sshd_config'
        path.write_text(self.policy_module.render_server(options) + extra, encoding='ascii')
        path.chmod(0o600)
        return path

    @contextlib.contextmanager
    def listener(self, options=None, *, extra=''):
        conf = self.write_server(options, extra=extra)
        self.checked([_HOST_DAEMON, '-t', '-f', conf])
        pid_file = self.server / 'sshd.pid'
        _protocol_require(not pid_file.exists() and not _sshd_processes() and not _listener_present(_PORT),
                          'fixture-listener-already-present')
        before = _runtime_pids()
        with subprocess.Popen([_HOST_DAEMON, '-D', '-e', '-f', conf, '-o', 'LogLevel=VERBOSE',
                               '-o', f'PidFile={pid_file}'],
                              env=_protocol_env('/tmp'), cwd=self.root, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True) as process:
            audit = _DaemonLog(process)
            try:
                _wait_for(lambda: process.poll() is None and pid_file.exists() and _listener_present(_PORT),
                          'fixture-listener-startup')
                _protocol_require(pid_file.read_bytes() == f'{process.pid}\n'.encode(), 'fixture-daemon-pid-file')
                yield audit
            finally:
                _terminate(process)
                for pid in _runtime_pids() - before:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                audit.thread.join(timeout=3)
                _wait_for(lambda: not (_runtime_pids() - before) and not _listener_present(_PORT),
                          'fixture-listener-cleanup')
                _protocol_require(not audit.thread.is_alive() and not audit.capped, 'fixture-daemon-capture-cleanup')
                # Foreground sshd's PID file is still present after bounded SIGKILL.
                # Use the known process handle above, never the contents of the PID file to signal a process.
                pid_file.unlink(missing_ok=True)
                _protocol_require(not pid_file.exists(), 'fixture-daemon-pid-file-cleanup')
                self.mark('cleanup-ok')

    def exchange(self, profile=None, *, command=_SENTINEL, extra=(), env=None, rekey=False):
        self.write_client(profile)
        return _protocol_command([_HOST_CLIENT, '-vvv', '-T', '-F', self.config, *extra, _ALIAS, command],
                                 env or _protocol_env(self.client), self.client, client=True, rekey=rekey)

    def transport(self, receipt, *, kex=None, cipher=None, host=None, host_alg=None, proxied=False):
        raw = receipt.diagnostic
        kex = kex or self.policy.kex[0]
        cipher = cipher or self.policy.ciphers[0]
        host_alg = host_alg or self.policy.host_key_algorithms[0]
        strict = _matched(_STRICT_KEX, raw)
        starts = list(re.finditer(_KEX, raw, re.MULTILINE))
        auth = re.search(_PROXY_AUTHENTICATED if proxied else _AUTHENTICATED, raw, re.MULTILINE)
        _protocol_require(not receipt.capped and _matched(_REMOTE_VERSION, raw) and strict and
                          (proxied or _matched(_CONNECTED, raw)) and starts, 'initial-kex-proof-missing')
        _protocol_require(_matched(rb'^debug1: Server host key: ' + re.escape(host_alg.encode()) + b' ' +
                          re.escape(self.fingerprint(host or self.host_key)) + rb'$', raw), 'host-signature-proof')
        exchanges = []
        for index, start in enumerate(starts):
            epoch = raw[start.end():starts[index + 1].start() if index + 1 < len(starts) else len(raw)]
            actual_kex = start[1].decode('ascii')
            actual_hosts = re.findall(_HOST_ALGORITHM, epoch, re.MULTILINE)
            directions = re.findall(_CIPHERS, epoch, re.MULTILINE)
            sent = re.search(_NEWKEYS_SENT, epoch, re.MULTILINE)
            received = re.search(_NEWKEYS, epoch, re.MULTILINE)
            _protocol_require(actual_kex == kex and actual_hosts == [host_alg.encode()], 'negotiated-algorithm-proof')
            _protocol_require(len(directions) == 2 and
                              {(row[0], row[1]) for row in directions} ==
                              {(direction, cipher.encode()) for direction in (b'server->client', b'client->server')},
                              'negotiated-aead-proof')
            _protocol_require(sent is not None and received is not None and sent.end() < received.start(),
                              'exchange-newkeys-proof')
            exchanges.append({
                'kex': actual_kex, 'host_key': actual_hosts[0].decode('ascii'),
                'directions': [list(map(bytes.decode, row)) for row in directions],
                'newkeys_sent': sent is not None, 'newkeys_received': received is not None,
                'after_authentication': auth is not None and auth.end() < start.start(),
            })
        self.observe('transport', strict_kex=strict, exchanges=exchanges)

    def authentication(self, receipt, *, uid, output_prefix=b'', key=None, key_alg=None, proxied=False):
        key_alg = key_alg or self.policy.user_key_algorithms[0]
        auth = re.search(_PROXY_AUTHENTICATED if proxied else _AUTHENTICATED, receipt.diagnostic, re.MULTILINE)
        signed = re.search(rb'^debug3: sign_and_send_pubkey: signing using ' + _ALGORITHM + b' ' +
                           re.escape(self.fingerprint(key or self.user_key)) + rb'$', receipt.diagnostic, re.MULTILINE)
        _protocol_require(receipt.status == 0 and receipt.output == output_prefix + f'{uid}\n'.encode() and
                          auth is not None and signed is not None and signed[1] == key_alg.encode(),
                          'authenticated-sentinel-proof')
        self.observe('authenticated', method=auth[1].decode('ascii'), user_signature=signed[1].decode('ascii'),
                     observed_uid=int(receipt.output[len(output_prefix):]), expected_uid=uid)

    def success(self, receipt, *, uid=_LOGIN_UID, key=None, key_alg=None, proxied=False, **transport):
        self.transport(receipt, proxied=proxied, **transport)
        self.authentication(receipt, uid=uid, key=key, key_alg=key_alg, proxied=proxied)

    def refusal(self, receipt, classification, *, offer=None):
        observed = classify_ssh_failure(receipt.status, receipt.diagnostic, receipt.capped)
        _protocol_require(not receipt.output and observed == classification,
                          'unexpected-refusal-stage-' + classification)
        peer_offer = []
        if offer is not None:
            actual = re.findall(rb'^Unable to negotiate with 127\.0\.0\.1 port 22223: no matching '
                                rb'(?:key exchange method|host key type|cipher) found\. Their offer: ' + _OFFER +
                                rb'$', receipt.diagnostic, re.MULTILINE)
            _protocol_require(len(actual) == 1, 'unexpected-peer-offer')
            peer_offer = [algorithm.decode('ascii') for algorithm in actual[0].split(b',')
                          if algorithm not in _INITIAL_MARKERS]
            _protocol_require(len(peer_offer) == len(offer) and set(peer_offer) == set(offer), 'unexpected-peer-offer')
        self.observe('refusal', classification=observed, peer_offer=peer_offer)
        self.mark(observed)

    def test_P01_runtime_identity_and_privilege(self):
        import pwd

        _check_worker(self.source, self.expected)
        for query, approved in (('kex', self.policy.kex), ('key-sig', self.policy.host_key_algorithms +
                                self.policy.user_key_algorithms), ('cipher-auth', self.policy.ciphers)):
            supported = self.checked([_HOST_CLIENT, '-Q', query], client=True).output.splitlines()
            _protocol_require({algorithm.encode() for algorithm in approved} <= set(supported),
                              'packaged-algorithm-unavailable')
        privsep_uid = pwd.getpwnam('sshd').pw_uid
        _protocol_require(privsep_uid not in (0, _LOGIN_UID, _CLIENT_UID), 'privsep-account-invalid')
        with self.listener() as audit:
            self.success(self.exchange())
            with socket.create_connection(_SOCKET, timeout=2) as raw:
                with raw.makefile('rb') as banner:
                    _protocol_require(banner.readline(256).startswith(b'SSH-2.0-OpenSSH_9.6p1'),
                                      'preauth-server-banner')
                raw.sendall(b'SSH-2.0-RD9A-fixture\r\n')

                def isolated_child():
                    processes = _sshd_processes()
                    return any(uid == privsep_uid and parent in processes and processes[parent][1] == 0
                               for parent, uid, _ in processes.values())

                _wait_for(isolated_child, 'packaged-privsep-uid-not-observed')
            _protocol_require(audit.process.poll() is None, 'fixture-daemon-exited')

    def test_P02_effective_configuration_and_precedence(self):
        from rd1_tools import ToolError

        client = self.write_client()
        options = self.server_profile()
        server = self.write_server(options)
        contexts = ('user=rd9a,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22223',
                    'user=rd9a-client,host=other,addr=127.0.0.2,laddr=127.0.0.1,lport=22223')

        def effective(path, context):
            return self.checked([_HOST_DAEMON, '-T', '-f', path, '-C', context]).output

        def client_effective():
            return self.checked([_HOST_CLIENT, '-G', '-F', self.config, _ALIAS], client=True).output

        self.checked([_HOST_DAEMON, '-t', '-f', server])
        self.policy_module.verify_client_effective(client_effective(), client)
        self.policy_module.verify_server_effective(self.checked([_HOST_DAEMON, '-T', '-f', server]).output, options)
        for context in contexts:
            self.policy_module.verify_server_effective(effective(server, context), options)
        fragment = self.server / 'match'
        fragment.write_text('Match User rd9a\n    AuthorizedKeysFile /run/rd9a-other-keys\n', encoding='ascii')
        server = self.write_server(options, extra=f'Include {fragment}\n')
        self.policy_module.verify_server_effective(effective(server, contexts[1]), options)
        effective_bad = effective(server, contexts[0])
        _protocol_require(b'authorizedkeysfile /run/rd9a-other-keys' in effective_bad.splitlines(),
                          'server-match-authorized-keys-oracle')
        with self.assertRaises(ToolError):
            self.policy_module.verify_server_effective(effective_bad, options)
        fragment.write_text('Match User rd9a\n    KexAlgorithms curve25519-sha256\n', encoding='ascii')
        invalid = _protocol_command([_HOST_DAEMON, '-t', '-f', server], _protocol_env('/tmp'), self.root)
        _protocol_require(invalid.status == 255 and not invalid.capped and _matched(
                          rb"^.+ line 2: Directive 'KexAlgorithms' is not allowed within a Match block$",
                          invalid.diagnostic), 'unexpected-match-kex-syntax-result')
        client_fragment = self.client / 'options'
        self.client_write(client_fragment, b'PasswordAuthentication yes\nIdentityFile /run/rd9a-extra-id\n')
        base = self.policy_module.render_client(client).encode('ascii')
        self.client_write(self.config, f'Include {client_fragment}\n'.encode() + base)
        effective_bad = client_effective()
        _protocol_require(_matched(rb'^passwordauthentication yes$', effective_bad) and
                          _matched(rb'^identityfile /run/rd9a-extra-id$', effective_bad), 'client-include-oracle')
        with self.assertRaises(ToolError):
            self.policy_module.verify_client_effective(effective_bad, client)
        server_base = self.policy_module.render_server(options)
        for modifier in ('+', '^'):
            line = f'KexAlgorithms {modifier}{_CLASSICAL}\n'
            fragment.write_text(line, encoding='ascii')
            self.client_write(client_fragment, line.encode())
            server.write_text(f'Include {fragment}\n' + server_base, encoding='ascii')
            self.client_write(self.config, f'Include {client_fragment}\n'.encode() + base)
            for output, verify, canonical in (
                (effective(server, contexts[0]), self.policy_module.verify_server_effective, options),
                (client_effective(), self.policy_module.verify_client_effective, client),
            ):
                matches = re.findall(rb'^kexalgorithms ([^\r\n]+)$', output, re.MULTILINE)
                _protocol_require(len(matches) == 1 and _CLASSICAL.encode() in matches[0].split(b',') and
                                  matches[0] != self.policy.kex[0].encode() and
                                  (modifier != '^' or matches[0].split(b',', 1)[0] == _CLASSICAL.encode()),
                                  'include-expanded-classical-kex-oracle')
                with self.assertRaises(ToolError):
                    verify(output, canonical)
        # A later Include cannot widen a first-obtained explicit algorithm list.
        server.write_text(server_base + f'Include {fragment}\n', encoding='ascii')
        self.client_write(self.config, base + f'Include {client_fragment}\n'.encode())
        self.policy_module.verify_client_effective(client_effective(), client)
        self.policy_module.verify_server_effective(effective(server, contexts[0]), options)
        self.mark('effective-classical-kex-control')

        for directive in ('SendEnv RD9A_PROBE', 'SetEnv RD9A_PROBE=client', 'RemoteCommand /usr/bin/false'):
            name, value = directive.split(' ', 1)
            self.client_write(self.config, (directive + '\n').encode() + base)
            output = client_effective()
            _protocol_require(f'{name.lower()} {value}'.encode() in output.splitlines(), 'client-environment-oracle')
            with self.assertRaises(ToolError):
                self.policy_module.verify_client_effective(output, client)
        for directive in ('AcceptEnv RD9A_PROBE', 'SetEnv RD9A_PROBE=server', 'ForceCommand /usr/bin/false'):
            server.write_text(server_base + directive + '\n', encoding='ascii')
            output = effective(server, contexts[0])
            name, value = directive.split(' ', 1)
            _protocol_require(f'{name.lower()} {value}'.encode() in output.splitlines(), 'server-environment-oracle')
            with self.assertRaises(ToolError):
                self.policy_module.verify_server_effective(output, options)
        self.mark('effective-environment-control')

        self.authorize(self.negative_key, user=_CLIENT)
        with self.listener():
            self.success(self.exchange())
            second = self.client_profile(user=_CLIENT, identity=self.negative_key)
            self.success(self.exchange(second), uid=_CLIENT_UID, key=self.negative_key)
            self.refusal(self.exchange(self.client_profile(user=_CLIENT)), 'publickey-refused')
            self.refusal(self.exchange(self.client_profile(identity=self.negative_key)), 'publickey-refused')
            self.mark('account-specific-authorization')

    def test_P03_primary_hybrid_and_authentication(self):
        with self.listener():
            self.success(self.exchange())
        self.mark('healthy-hybrid')

    def test_P04_secondary_aead_and_completed_rekey(self):
        cipher = self.policy.ciphers[1]
        profile = self.client_profile(changes={'Ciphers': cipher, 'RekeyLimit': '32K'})
        payload = (f'/usr/bin/head -c {_REKEY_BYTES} /dev/zero && IFS= read -r reply && '
                   'test "$reply" = "RD9A rekey complete" && /usr/bin/id -u')
        with self.listener():
            self.success(self.exchange(self.client_profile(changes={'Ciphers': cipher})), cipher=cipher)
            receipt = self.exchange(profile, command=payload, rekey=True)
            self.transport(receipt, cipher=cipher)
        raw = receipt.diagnostic
        auth = re.search(_AUTHENTICATED, raw, re.MULTILINE)
        exchanges = list(re.finditer(_NEWKEYS, raw, re.MULTILINE))
        later = b'' if auth is None else raw[auth.end():]
        ciphers = re.findall(rb'^debug1: kex: (?:server->client|client->server) cipher: ([^ ]+) '
                             rb'MAC: <implicit> compression: none$', later, re.MULTILINE)
        _protocol_require(receipt.status == 0 and receipt.output == b'\0' * _REKEY_BYTES + b'1500\n' and
                          auth is not None and len(exchanges) >= 2 and exchanges[0].end() < auth.start() and
                          exchanges[1].start() > auth.end() and
                          set(re.findall(_KEX, later, re.MULTILINE)) == {self.policy.kex[0].encode()} and
                          len(ciphers) >= 2 and set(ciphers) == {cipher.encode()}, 'completed-rekey-payload-proof')
        self.authentication(receipt, uid=_LOGIN_UID, output_prefix=b'\0' * _REKEY_BYTES)
        self.mark('completed-rekey')

    def test_P05_classical_client_refused(self):
        with self.listener():
            self.success(self.exchange())
            case = self.client_profile(changes={'KexAlgorithms': _CLASSICAL})
            self.refusal(self.exchange(case), 'no-common-kex', offer=self.policy.kex)
            self.success(self.exchange())

    def test_P06_classical_server_refused(self):
        case = self.client_profile(changes={'KexAlgorithms': _CLASSICAL})
        with self.listener():
            self.success(self.exchange())
        with self.listener(self.server_profile(changes={'KexAlgorithms': _CLASSICAL})):
            self.success(self.exchange(case), kex=_CLASSICAL)
            self.refusal(self.exchange(), 'no-common-kex', offer=(_CLASSICAL,))
            self.success(self.exchange(case), kex=_CLASSICAL)

    def test_P07_unknown_host_refused(self):
        with self.listener():
            self.success(self.exchange())
            self.client_write(self.known, b'')
            self.refusal(self.exchange(), 'unknown-host')
            _protocol_require(self.known.read_bytes() == b'', 'unknown-host-pin-changed')

    def test_P08_changed_host_refused(self):
        other = self.key(self.server / 'other-host')
        with self.listener():
            self.success(self.exchange())
            self.pin(other)
            retained = self.known.read_bytes()
            self.refusal(self.exchange(), 'changed-host')
            _protocol_require(self.known.read_bytes() == retained, 'changed-host-pin-changed')

    def test_P09_unauthorized_key_and_root_refused(self):
        self.authorize(self.user_key, user='root')
        root_profile = self.client_profile(changes={'User': 'root'})
        with self.listener(self.server_profile(changes={'PermitRootLogin': 'yes'})):
            self.success(self.exchange(root_profile), uid=0)
        with self.listener() as audit:
            self.success(self.exchange())
            receipt = self.exchange(self.client_profile(identity=self.negative_key))
            self.transport(receipt)
            _protocol_require(_matched(rb'^debug1: Offering public key: .* ED25519 ' +
                                       re.escape(self.fingerprint(self.negative_key)) + rb' explicit$',
                                       receipt.diagnostic), 'unauthorized-key-offer-not-observed')
            self.refusal(receipt, 'publickey-refused')
            receipt = self.exchange(root_profile)
            self.transport(receipt)
            self.refusal(receipt, 'publickey-refused')
            _wait_for(lambda: audit.matches(rb'^ROOT LOGIN REFUSED FROM 127\.0\.0\.1 port [0-9]+(?: \[preauth\])?$'),
                      'root-policy-refusal-not-observed')

    def test_P10_no_authentication_fallback(self):
        marker = self.client / 'askpass-called'
        # /run and /tmp are noexec in the disposable fixture. Docker's /dev is a
        # separate private tmpfs; admit its exact mount and ownership before use.
        _protocol_require(p10_private_executable_mount(Path('/proc/self/mountinfo').read_text()),
                          'p10-private-executable-scratch')
        device = os.stat('/dev')
        _protocol_require(not Path('/dev').is_symlink() and stat.S_ISDIR(device.st_mode) and
                          device.st_uid == 0 and device.st_mode & 0o022 == 0 and
                          device.st_mode & 0o005 == 0o005, 'p10-private-executable-scratch')
        helper_temp = tempfile.TemporaryDirectory(prefix='rd9a-askpass-', dir='/dev')
        helper_dir = Path(helper_temp.name)

        def clean_helper():
            helper_temp.cleanup()
            _protocol_require(not helper_dir.exists(), 'p10-askpass-scratch-cleanup')
            self.mark('askpass-scratch-cleanup')

        self.addCleanup(clean_helper)
        os.chown(helper_dir, _CLIENT_UID, _CLIENT_UID)
        askpass = helper_dir / 'askpass'
        self.client_write(askpass, b'#!/bin/sh\nset -eu\n/usr/bin/touch "$HOME/askpass-called"\n'
                          b'printf "RD9A synthetic wrong password\\n"\n', 0o700)
        environment = {**_protocol_env(self.client), 'SSH_ASKPASS': str(askpass), 'SSH_ASKPASS_REQUIRE': 'force',
                       'DISPLAY': 'rd9a-fixture'}
        with self.listener():
            self.success(self.exchange())
            for method in ('password', 'keyboard-interactive', 'hostbased', 'gssapi-with-mic'):
                profile = self.client_profile(changes={'PreferredAuthentications': method, 'BatchMode': 'no',
                                                        'PasswordAuthentication': 'yes',
                                                        'KbdInteractiveAuthentication': 'yes'})
                receipt = self.exchange(profile, env=environment)
                self.transport(receipt)
                self.refusal(receipt, 'publickey-refused')
                _protocol_require(set(re.findall(_METHODS, receipt.diagnostic, re.MULTILINE)) == {b'publickey'} and
                                  not marker.exists(), 'policy-server-fallback-method-advertised')
        alternatives = {'AuthenticationMethods': 'any', 'PasswordAuthentication': 'yes',
                        'KbdInteractiveAuthentication': 'yes'}
        _protocol_require(not marker.exists(), 'fallback-comparator-marker-not-fresh')
        with self.listener(self.server_profile(changes=alternatives)) as audit:
            self.success(self.exchange())
            profile = self.client_profile(changes={'PreferredAuthentications': 'password', 'BatchMode': 'no',
                                                    'PasswordAuthentication': 'yes', 'NumberOfPasswordPrompts': '1'})
            comparator = self.exchange(profile, env=environment)
            self.transport(comparator)
            comparator_evidence = p10_comparator_evidence(comparator, marker.is_file(),
                                                          p10_server_password_refused(audit))
            self.observe('fallback-comparator', **comparator_evidence)
            require_p10_comparator(comparator_evidence)
            marker.unlink()
            _protocol_require(not marker.exists(), 'policy-client-marker-not-fresh')
            policy = self.exchange(self.client_profile(identity=self.negative_key), env=environment)
            self.transport(policy)
            policy_evidence = p10_policy_client_evidence(policy, marker.exists(),
                                                         self.fingerprint(self.negative_key))
            self.observe('fallback-policy-client', **policy_evidence)
            require_p10_policy_client(policy_evidence)
        self.mark('askpass-control')

    def test_P11_disallowed_host_and_user_signatures(self):
        other_host = self.key(self.server / 'ecdsa-host', algorithm='ecdsa')
        self.pin(other_host)
        with self.listener(self.server_profile(host=other_host, changes={'HostKeyAlgorithms': _ECDSA})):
            reference = self.client_profile(changes={'HostKeyAlgorithms': _ECDSA})
            self.success(self.exchange(reference), host=other_host, host_alg=_ECDSA)
            self.refusal(self.exchange(), 'no-common-host-key', offer=(_ECDSA,))
        self.pin(self.host_key)
        other_user = self.key(self.client / 'ecdsa-device', algorithm='ecdsa', client=True)
        self.authorize(other_user)
        reference = self.client_profile(identity=other_user, changes={'PubkeyAcceptedAlgorithms': _ECDSA})
        with self.listener(self.server_profile(changes={'PubkeyAcceptedAlgorithms': _ECDSA})):
            self.success(self.exchange(reference), key=other_user, key_alg=_ECDSA)
        with self.listener() as audit:
            self.authorize(self.user_key)
            self.success(self.exchange())
            self.authorize(other_user)
            receipt = self.exchange(reference)
            self.transport(receipt)
            self.refusal(receipt, 'publickey-refused')
            _wait_for(lambda: audit.matches(rb'^userauth_pubkey: signature algorithm ecdsa-sha2-nistp256 '
                                          rb'not in PubkeyAcceptedAlgorithms \[preauth\]$'), 'signature-refusal-proof')

    def test_P12_recovery_and_revocation(self):
        with self.listener():
            self.success(self.exchange())
        prior = self.known.read_bytes()
        replacement_host = self.key(self.server / 'replacement-host')
        replacement_user = self.key(self.client / 'replacement-client', client=True)
        new_profile = self.client_profile(identity=replacement_user)
        with self.listener(self.server_profile(host=replacement_host)):
            self.refusal(self.exchange(), 'changed-host')
            _protocol_require(self.known.read_bytes() == prior, 'recovery-old-pin-was-modified')
            # The fixture control plane reads the separately generated public file,
            # and checks its fingerprint without learning trust from the connection.
            self.pin(replacement_host)
            self.success(self.exchange(), host=replacement_host)
            self.authorize(replacement_user)
            self.success(self.exchange(new_profile), host=replacement_host, key=replacement_user)
            stale = self.exchange()
            self.transport(stale, host=replacement_host)
            self.refusal(stale, 'publickey-refused')
            self.success(self.exchange(new_profile), host=replacement_host, key=replacement_user)

    def test_P13_setup_failure_is_not_security_evidence(self):
        with self.listener():
            self.success(self.exchange())
        receipt = self.exchange()
        _protocol_require(receipt.status == 255 and not receipt.capped and _matched(
                          rb'^ssh: connect to host 127\.0\.0\.1 port 22223: Connection refused$',
                          receipt.diagnostic) and classify_ssh_failure(receipt.status, receipt.diagnostic,
                          receipt.capped) is None and not _listener_present(_PORT) and not _sshd_processes(),
                          'setup-failure-was-misclassified')
        self.mark('no-listener')
        self.mark('cleanup-ok')

    def test_P14_alternate_trust_and_authorization_ignored(self):
        global_pins = self.client / 'alternate-known-hosts'
        self.pin(self.host_key, path=global_pins)
        self.client_write(self.known, b'')
        with self.listener():
            self.success(self.exchange(self.client_profile(changes={'GlobalKnownHostsFile': str(global_pins)})))
            file_command = self.client_profile(changes={'KnownHostsCommand': f'/usr/bin/cat {global_pins}'})
            self.success(self.exchange(file_command))
            self.refusal(self.exchange(), 'unknown-host')
        self.pin(self.host_key)
        alternate = self.authorized / 'alternate'
        self.authorize(self.negative_key, destination=alternate)
        profile = self.client_profile(identity=self.negative_key)
        with self.listener(self.server_profile(changes={'AuthorizedKeysFile': str(alternate)})):
            self.success(self.exchange(profile), key=self.negative_key)
        lookup = {'AuthorizedKeysCommand': f'/usr/bin/cat {alternate}', 'AuthorizedKeysCommandUser': _LOGIN}
        with self.listener(self.server_profile(changes=lookup)):
            self.success(self.exchange(profile), key=self.negative_key)
        with self.listener():
            self.success(self.exchange())
            self.refusal(self.exchange(profile), 'publickey-refused')
        second_host = self.key(self.server / 'additional-host')
        original = self.known.read_bytes()
        extra = f'HostKey {second_host}\n'
        with self.listener(extra=extra):
            comparator = self.exchange(self.client_profile(changes={'UpdateHostKeys': 'yes'}))
            self.success(comparator)
            _protocol_require(self.known.read_bytes() != original and
                              second_host.with_suffix('.pub').read_bytes().split()[1] in self.known.read_bytes(),
                              'host-update-comparator-did-not-expand-pins')
            self.client_write(self.known, original)
            primary = self.exchange()
            self.success(primary)
            _protocol_require(self.known.read_bytes() == original and _matched(
                              rb'^debug1: client_input_global_request: rtype hostkeys-00@openssh\.com want_reply 0$',
                              primary.diagnostic), 'automatic-host-key-expansion')

    @contextlib.contextmanager
    def private_process(self, argv, env, ready, failure):
        with subprocess.Popen(argv, env=env, cwd=self.client, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, start_new_session=True, user=_CLIENT_UID, group=_CLIENT_UID,
                              extra_groups=()) as process:
            try:
                _wait_for(lambda: process.poll() is None and ready(), failure)
                yield
            finally:
                _terminate(process)

    def test_P15_fresh_direct_exchange_and_forwarding(self):
        master = self.client / 'master.sock'
        agent = self.client / 'agent.sock'
        ambient_home = Path('/run/rd9a-client')
        env = {**_protocol_env(ambient_home), 'SSH_AUTH_SOCK': str(agent)}
        ambient_ssh = ambient_home / '.ssh'
        ambient_ssh.mkdir(mode=0o700)
        os.chown(ambient_ssh, _CLIENT_UID, _CLIENT_UID)
        self.addCleanup(shutil.rmtree, ambient_ssh)
        canary = self.client / 'proxy-called'
        proxy = self.client / 'proxy.py'
        self.client_write(proxy, (
            'import os, select, socket, sys\n'
            f'with socket.create_connection({_SOCKET!r}, timeout=2) as server:\n'
            '    server.settimeout(None)\n'
            f'    with open({str(canary)!r}, "x"):\n'
            '        pass\n'
            '    readers = [0, server]\n'
            '    while True:\n'
            '        ready, _, _ = select.select(readers, [], [])\n'
            '        if 0 in ready:\n'
            '            data = os.read(0, 65536)\n'
            '            if data:\n'
            '                server.sendall(data)\n'
            '            else:\n'
            '                readers.remove(0)\n'
            '                server.shutdown(socket.SHUT_WR)\n'
            '        if server in ready:\n'
            '            data = server.recv(65536)\n'
            '            if not data:\n'
            '                break\n'
            '            sys.stdout.buffer.write(data)\n'
            '            sys.stdout.buffer.flush()\n'
        ).encode())
        proxy_command = f'/usr/bin/python3 -I -B {proxy}'
        self.client_write(ambient_ssh / 'config', (f'Host *\n    ProxyCommand {proxy_command}\n'
                                                   f'    ControlPath {master}\n').encode())
        agent_profile = self.client_profile(changes={'ForwardAgent': 'yes', 'IdentityAgent': str(agent)})
        with self.private_process(['/usr/bin/ssh-agent', '-D', '-a', agent], env, agent.exists,
                                  'synthetic-agent-not-ready'):
            with self.listener(self.server_profile(changes={'DisableForwarding': 'no',
                                                            'AllowAgentForwarding': 'yes'})):
                permitted = self.exchange(agent_profile, env=env, command='test -S "$SSH_AUTH_SOCK" && /usr/bin/id -u')
                self.success(permitted)
                self.mark('agent-forwarding-control')
        agent.unlink(missing_ok=True)
        with self.listener():
            self.success(self.exchange())
            # Match the policy profile except for the mutually exclusive proxy options.
            # This invocation deliberately reads the synthetic account's ambient config.
            argv = [_HOST_CLIENT, '-vvv', '-T']
            for name, value in self.client_profile().options.items():
                if name not in ('ProxyCommand', 'ProxyJump'):
                    argv.extend(('-o', f'{name}={value}'))
            proxied = _protocol_command([*argv, _ALIAS, _SENTINEL], env, self.client, client=True)
            _protocol_require(canary.is_file() and _matched(
                              rb'^debug1: Executing proxy command: exec ' +
                              re.escape(proxy_command.encode()) + rb'$', proxied.diagnostic),
                              'ambient-proxy-comparator-not-invoked')
            self.success(proxied, proxied=True)
            canary.unlink()
            self.mark('ambient-proxy-control')
            self.write_client(self.client_profile(changes={'ControlMaster': 'yes', 'ControlPath': str(master)}))
            argv = [_HOST_CLIENT, '-F', self.config, '-T', '-N', _ALIAS]
            with self.private_process(argv, env, master.exists, 'synthetic-master-not-ready'):
                multiplexed = self.exchange(self.client_profile(changes={'ControlPath': str(master)}), env=env)
                _protocol_require(multiplexed.status == 0 and multiplexed.output == b'1500\n' and
                                  _matched(rb'^debug[123]: mux_client_request_session: .+$', multiplexed.diagnostic) and
                                  not _matched(_KEX, multiplexed.diagnostic), 'master-reuse-comparator-missing')
                self.mark('multiplexed-control')
                self.success(self.exchange(env=env))
                _protocol_require(not canary.exists(), 'ambient-proxy-was-invoked')
            with self.private_process(['/usr/bin/ssh-agent', '-D', '-a', agent], env, agent.exists,
                                      'synthetic-agent-not-ready'):
                self.checked(['/usr/bin/ssh-add', self.user_key], client=True, env=env)
                fingerprint = self.fingerprint(self.user_key)
                loaded = self.checked(['/usr/bin/ssh-add', '-l', '-E', 'sha256'], client=True, env=env)
                _protocol_require(len(loaded.output.splitlines()) == 1 and
                                  loaded.output.split()[1] == fingerprint, 'synthetic-agent-identity-not-loaded')
                agent_only = self.client_profile(changes={'IdentityFile': 'none', 'IdentityAgent': str(agent),
                                                          'IdentitiesOnly': 'no'})
                agent_login = self.exchange(agent_only, env=env)
                self.success(agent_login)
                offered = rb'^debug1: Offering public key: .* ED25519 ' + re.escape(fingerprint)
                _protocol_require(_matched(offered + rb' agent$', agent_login.diagnostic),
                                  'ambient-agent-authentication-oracle')
                self.mark('ambient-agent-authentication-control')
                policy_login = self.exchange(self.client_profile(identity=self.negative_key), env=env)
                self.transport(policy_login)
                self.refusal(policy_login, 'publickey-refused')
                _protocol_require(_matched(rb'^debug1: Offering public key: .* ED25519 ' +
                                  re.escape(self.fingerprint(self.negative_key)) + rb' explicit$',
                                  policy_login.diagnostic) and not _matched(offered + rb'(?: .*)?$', policy_login.diagnostic)
                                  and not canary.exists(), 'ambient-agent-authentication-fallback')
                self.mark('ambient-agent-authentication-refused')
                forwarded = self.exchange(agent_profile, env=env, command='test -z "$SSH_AUTH_SOCK" && /usr/bin/id -u')
                self.success(forwarded)
                _protocol_require(_matched(rb'^debug1: Requesting authentication agent forwarding\.$',
                                          forwarded.diagnostic), 'agent-forwarding-comparator-not-requested')
                tcp_profile = self.client_profile(changes={'ClearAllForwardings': 'no'})
                self.write_client(tcp_profile)
                direct = _protocol_command([_HOST_CLIENT, '-vvv', '-F', self.config, '-W',
                                           '127.0.0.1:22223', _ALIAS], env, self.client, client=True)
                self.transport(direct)
                _protocol_require(direct.status == 255 and _matched(_AUTHENTICATED, direct.diagnostic) and
                                  _matched(rb'^channel [0-9]+: open failed: administratively prohibited: open failed$',
                                           direct.diagnostic) and _matched(rb'^stdio forwarding failed$', direct.diagnostic),
                                  'tcp-forwarding-refusal-not-observed')
                self.mark('tcp-forwarding-refused')
        agent.unlink(missing_ok=True)
        master.unlink(missing_ok=True)
        self.mark('fresh-session')


PROTOCOL_IDS = frozenset('rd9a.protocol.test_' + name for name in (
    'P01_runtime_identity_and_privilege', 'P02_effective_configuration_and_precedence',
    'P03_primary_hybrid_and_authentication', 'P04_secondary_aead_and_completed_rekey',
    'P05_classical_client_refused', 'P06_classical_server_refused', 'P07_unknown_host_refused',
    'P08_changed_host_refused', 'P09_unauthorized_key_and_root_refused', 'P10_no_authentication_fallback',
    'P11_disallowed_host_and_user_signatures', 'P12_recovery_and_revocation',
    'P13_setup_failure_is_not_security_evidence', 'P14_alternate_trust_and_authorization_ignored',
    'P15_fresh_direct_exchange_and_forwarding',
))


PROTOCOL_REFUSALS = frozenset({
    'no-common-kex', 'no-common-host-key', 'no-common-cipher', 'unknown-host', 'changed-host', 'publickey-refused',
})
PROTOCOL_EVENTS = PROTOCOL_REFUSALS | frozenset({
    'healthy-hybrid', 'completed-rekey', 'askpass-control', 'askpass-scratch-cleanup',
    'no-listener', 'cleanup-ok', 'fresh-session',
    'case-scratch-cleanup',
    'effective-classical-kex-control', 'effective-environment-control', 'account-specific-authorization',
    'ambient-proxy-control', 'ambient-agent-authentication-control', 'ambient-agent-authentication-refused',
    'multiplexed-control', 'agent-forwarding-control', 'tcp-forwarding-refused',
})


def run_protocol(source, expected):
    import pwd
    import shutil
    import validate

    cleanup_failed = False

    def remove_runtime_directory(path):
        nonlocal cleanup_failed
        try:
            shutil.rmtree(path)
        except OSError:
            cleanup_failed = True

    def finish(receipt, status):
        if cleanup_failed:
            receipt = {'worker_cleanup_failed': True, 'receipt': receipt}
            status = status or 1
        print(json.dumps(receipt, separators=(',', ':')), flush=True)
        return status

    try:
        _check_worker(source, expected)
        try:
            libraries = linked_runtime_libraries(source, expected['executables'])
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ProtocolFailure('runtime-library-identity') from error
        _protocol_require(libraries == expected['linked_libraries'], 'runtime-library-identity')
        _protocol_require(not _sshd_processes(), 'runtime-preexisting-ssh-daemon')
        _protocol_require(pwd.getpwnam(_LOGIN).pw_uid == _LOGIN_UID and pwd.getpwnam(_CLIENT).pw_uid == _CLIENT_UID,
                          'runtime-login-identities')
        with contextlib.ExitStack() as stack:
            for path, uid, mode in ((Path('/run/sshd'), 0, 0o755), (Path('/run/rd9a-home'), _LOGIN_UID, 0o700),
                                    (Path('/run/rd9a-client'), _CLIENT_UID, 0o700)):
                path.mkdir(mode=mode)
                stack.callback(remove_runtime_directory, path)
                os.chown(path, uid, uid)
            ProtocolCases.source = source
            ProtocolCases.expected = expected
            ProtocolCases.events = []
            ProtocolCases.observations = []
            tests = unittest.defaultTestLoader.loadTestsFromTestCase(ProtocolCases)
            previous = signal.getsignal(signal.SIGALRM)

            def deadline(_signal, _frame):
                raise _ProtocolDeadline()

            signal.signal(signal.SIGALRM, deadline)
            signal.alarm(300)
            try:
                report = validate.collect_test_report(tests, PROTOCOL_IDS)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
            _, _, passed = validate.evaluate_test_report(json.dumps(report), PROTOCOL_IDS)
        return finish({'cases': report, 'events': ProtocolCases.events,
                       'observations': ProtocolCases.observations, 'linked_libraries': libraries}, 0 if passed else 1)
    except ProtocolFailure as error:
        return finish({'preflight': str(error)}, 2)
    except _ProtocolDeadline:
        return finish({'preflight': 'protocol-suite-deadline'}, 2)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return finish({'preflight': 'runtime-prerequisite'}, 2)



if __name__ == '__main__':
    raise SystemExit(main())
