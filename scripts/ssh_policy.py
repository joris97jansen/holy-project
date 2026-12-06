"""Validate RD9a's approved policy and render standalone OpenSSH profiles."""

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import ipaddress
from pathlib import Path, PurePosixPath
import re
from types import MappingProxyType

from rd1_tools import ToolError, load_json, require


POLICY_PATH = 'policy/crypto-v1.json'
SCHEMA_PATH = 'schemas/crypto-v1.schema.json'
POLICY_SHA256 = 'c8adcb02f0d7742ddd8cdc1b665345bf2030c2d7224dff0e8e8e0b6523958f76'
SCHEMA_SHA256 = '219ce4193b4ab4c65a5e9931fa3d4fbbe344f0c02d6761da0347b60e8b583caa'
MAX_POLICY_BYTES = 16 * 1024
MAX_EFFECTIVE_BYTES = 64 * 1024
ACCOUNT = re.compile(r'[a-z_][a-z0-9_-]{0,31}\Z', re.ASCII)
DNS_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z', re.ASCII)
PATH_PART = re.compile(r'[A-Za-z0-9._-]+\Z', re.ASCII)


@dataclass(frozen=True)
class Policy:
    revision: int
    kex: tuple[str, ...]
    host_key_algorithms: tuple[str, ...]
    user_key_algorithms: tuple[str, ...]
    ciphers: tuple[str, ...]


@dataclass(frozen=True)
class ClientProfile:
    alias: str
    options: Mapping[str, str]


def _json(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_POLICY_BYTES, 'invalid SSH JSON size')
    try:
        return load_json(raw.decode('utf-8'))
    except (ValueError, RecursionError):
        raise ToolError('invalid SSH policy or schema JSON') from None


def _reference_free(value):
    if isinstance(value, dict):
        require(not {'$ref', '$recursiveRef', '$dynamicRef'}.intersection(value), 'SSH schema reference forbidden')
        for item in value.values():
            _reference_free(item)
    elif isinstance(value, list):
        for item in value:
            _reference_free(item)


def validate_policy(raw, schema_raw):
    """Check semantics without accepting the input as a reviewed policy revision."""
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError

    schema = _json(schema_raw)
    value = _json(raw)
    require(isinstance(schema, dict) and schema.get('$schema') == 'https://json-schema.org/draft/2020-12/schema',
            'unsupported SSH schema dialect')
    require(isinstance(value, dict) and type(value.get('schema_version')) is int and
            type(value.get('policy_revision')) is int, 'SSH policy versions must be integers')
    try:
        _reference_free(schema)
        Draft202012Validator.check_schema(schema)
        require(Draft202012Validator(schema).is_valid(value), 'SSH policy failed schema')
    except (SchemaError, RecursionError):
        raise ToolError('invalid SSH policy schema') from None
    try:
        ssh = value['ssh']
        return Policy(value['policy_revision'], tuple(ssh['kex']), tuple(ssh['host_key_algorithms']),
                      tuple(ssh['user_key_algorithms']), tuple(ssh['ciphers']))
    except (KeyError, TypeError):
        raise ToolError('incomplete SSH policy values') from None


def _reviewed_bytes(path, expected):
    require(path.is_file() and not path.is_symlink(), 'missing or nonregular SSH policy input')
    with path.open('rb') as stream:
        raw = stream.read(MAX_POLICY_BYTES + 1)
    require(len(raw) <= MAX_POLICY_BYTES and hashlib.sha256(raw).hexdigest() == expected,
            'unreviewed SSH policy or schema identity')
    return raw


def load_policy(root):
    """Load only the reviewed policy and schema bytes from the selected source."""
    root = Path(root)
    return validate_policy(_reviewed_bytes(root / POLICY_PATH, POLICY_SHA256),
                           _reviewed_bytes(root / SCHEMA_PATH, SCHEMA_SHA256))


def _dns(name):
    return (isinstance(name, str) and 0 < len(name) <= 253 and
            all(DNS_LABEL.fullmatch(label) for label in name.split('.')))


def _address(value, *, allow_dns=False):
    require(isinstance(value, str) and '%' not in value, 'invalid SSH address')
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        require(allow_dns and _dns(value), 'invalid SSH address')
        return value
    require(not (address.is_unspecified or address.is_multicast), 'SSH address must be unicast')
    return str(address)


def _port(value):
    require(type(value) is int and 1 <= value <= 65535, 'invalid SSH port')
    return str(value)


def _account(value):
    require(isinstance(value, str) and ACCOUNT.fullmatch(value) and value != 'root', 'invalid named SSH identity')
    return value


def _path(value, *, account_specific=False):
    require(isinstance(value, (str, Path)), 'invalid SSH path')
    path = str(value)
    require(path.startswith('/') and str(PurePosixPath(path)) == path, 'invalid SSH path')
    parts = path.split('/')[1:]
    if account_specific:
        require(len(parts) >= 2 and parts[-1] == '%u', 'authorized-key path must end in /%u')
        parts = parts[:-1]
    require(all(PATH_PART.fullmatch(part) and part not in {'.', '..'} for part in parts), 'invalid SSH path')
    return path


def _crypto_options(policy):
    return {
        'KexAlgorithms': ','.join(policy.kex),
        'HostKeyAlgorithms': ','.join(policy.host_key_algorithms),
        'PubkeyAcceptedAlgorithms': ','.join(policy.user_key_algorithms),
        'Ciphers': ','.join(policy.ciphers),
        'Compression': 'no',
        'RekeyLimit': 'default none',
    }


def _disabled_authentication():
    return dict.fromkeys(('PasswordAuthentication', 'KbdInteractiveAuthentication',
                          'HostbasedAuthentication', 'GSSAPIAuthentication'), 'no')


def client_options(policy, *, platform, alias, address, port, user, known_hosts, identity):
    require(platform in {'apple', 'noble'}, 'unsupported SSH client implementation')
    require(_dns(alias), 'invalid SSH host alias')
    known_hosts = _path(known_hosts)
    identity = _path(identity)
    require(known_hosts != identity, 'SSH trust and identity paths must be distinct')
    options = {
        'HostName': _address(address, allow_dns=True),
        'HostKeyAlias': alias,
        'User': _account(user),
        'Port': _port(port),
        **_crypto_options(policy),
        'StrictHostKeyChecking': 'yes',
        'UpdateHostKeys': 'no',
        'VerifyHostKeyDNS': 'no',
        'CheckHostIP': 'no',
        'NoHostAuthenticationForLocalhost': 'no',
        'UserKnownHostsFile': known_hosts,
        'GlobalKnownHostsFile': 'none',
        'KnownHostsCommand': 'none',
        'IdentityFile': identity,
        'CertificateFile': 'none',
        'IdentitiesOnly': 'yes',
        'IdentityAgent': 'none',
        'PKCS11Provider': 'none',
        'SecurityKeyProvider': 'none',
        'AddKeysToAgent': 'no',
        'PubkeyAuthentication': 'yes',
        'PreferredAuthentications': 'publickey',
        **_disabled_authentication(),
        'GSSAPIDelegateCredentials': 'no',
        'ForwardAgent': 'no',
        'ForwardX11': 'no',
        'ForwardX11Trusted': 'no',
        'ClearAllForwardings': 'yes',
        'Tunnel': 'no',
        'ProxyCommand': 'none',
        'ProxyJump': 'none',
        'CanonicalizeHostname': 'no',
        'PermitLocalCommand': 'no',
        'LocalCommand': 'none',
        'RemoteCommand': 'none',
        'ControlMaster': 'no',
        'ControlPath': 'none',
        'ControlPersist': 'no',
        'EnableEscapeCommandline': 'no',
    }
    if platform == 'noble':
        options['GSSAPIKeyExchange'] = 'no'
    else:
        options['UseKeychain'] = 'no'
    return ClientProfile(alias, MappingProxyType(options))


def server_options(policy, *, address, port, group, host_key, authorized_keys_file):
    host_key = _path(host_key)
    authorized_keys_file = _path(authorized_keys_file, account_specific=True)
    return {
        'Port': _port(port),
        'ListenAddress': _address(address),
        'AllowGroups': _account(group),
        'HostKey': host_key,
        'HostKeyAgent': 'none',
        **_crypto_options(policy),
        'AuthenticationMethods': 'publickey',
        'PubkeyAuthentication': 'yes',
        'PermitRootLogin': 'no',
        'StrictModes': 'yes',
        'AuthorizedKeysFile': authorized_keys_file,
        'AuthorizedKeysCommand': 'none',
        'AuthorizedPrincipalsFile': 'none',
        'AuthorizedPrincipalsCommand': 'none',
        'TrustedUserCAKeys': 'none',
        **_disabled_authentication(),
        'PermitEmptyPasswords': 'no',
        'KerberosAuthentication': 'no',
        'GSSAPIKeyExchange': 'no',
        'UsePAM': 'yes',
        'DisableForwarding': 'yes',
        'AllowAgentForwarding': 'no',
        'AllowTcpForwarding': 'no',
        'AllowStreamLocalForwarding': 'no',
        'X11Forwarding': 'no',
        'PermitTunnel': 'no',
        'PermitUserEnvironment': 'no',
        'PermitUserRC': 'no',
        'ExposeAuthInfo': 'no',
    }


def render_client(profile):
    return 'Host ' + profile.alias + '\n' + ''.join(f'    {key} {value}\n' for key, value in profile.options.items())


def render_server(options):
    return ''.join(f'{key} {value}\n' for key, value in options.items())


def _effective(output):
    if isinstance(output, str):
        output = output.encode('utf-8')
    require(isinstance(output, bytes) and 0 < len(output) <= MAX_EFFECTIVE_BYTES,
            'invalid effective SSH output size')
    try:
        lines = output.decode('utf-8').splitlines()
    except UnicodeError:
        raise ToolError('invalid effective SSH output encoding') from None
    result = {}
    for line in lines:
        key, separator, value = line.partition(' ')
        require(separator and re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', key) and value and
                all(character.isprintable() for character in value), 'invalid effective SSH option')
        result.setdefault(key.lower(), []).append(value)
    return result


def _expect_effective(actual, options, *, optional=()):
    for key, expected in options.items():
        values = actual.get(key.lower(), [])
        if key in optional and not values:
            continue
        # OpenSSH's dumps use both yes/no and true/false for boolean fields.
        valid = (expected,)
        if key not in {'Host', 'HostName', 'HostKeyAlias', 'User', 'AllowGroups'}:
            valid = {'yes': ('yes', 'true'), 'no': ('no', 'false')}.get(expected, valid)
        require(len(values) == 1 and values[0] in valid, f'effective SSH option does not match policy: {key}')


def verify_client_effective(output, profile):
    actual = _effective(output)
    expected = {'Host': profile.alias, **profile.options, 'RekeyLimit': '0 0',
                'SessionType': 'default', 'ForkAfterAuthentication': 'no', 'UseKeychain': 'no'}
    # These options are omitted by supported versions when explicitly disabled.
    optional = ('ControlPath', 'ProxyCommand', 'ProxyJump', 'KnownHostsCommand',
                'PKCS11Provider', 'SecurityKeyProvider', 'LocalCommand', 'RemoteCommand')
    # Apple does not dump UseKeychain. Verify this directive in the standalone input.
    optional += ('UseKeychain',)
    _expect_effective(actual, expected, optional=optional)
    if 'GSSAPIKeyExchange' not in expected:
        _expect_effective(actual, {'GSSAPIKeyExchange': 'no'}, optional=('GSSAPIKeyExchange',))
    require(not {'localforward', 'remoteforward', 'dynamicforward'}.intersection(actual),
            'unexpected effective SSH forwarding')
    # SendEnv is an array of variable names or patterns. Even "none" is a name.
    require(not {'sendenv', 'setenv', 'ignoreunknown'}.intersection(actual),
            'unexpected effective SSH client environment or parser directive')


def verify_server_effective(output, options):
    actual = _effective(output)
    address, port = options['ListenAddress'], options['Port']
    listener = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
    expected = {**options, 'ListenAddress': listener, 'RekeyLimit': '0 0'}
    _expect_effective(actual, expected)
    # sshd normalizes the ForceCommand "none" sentinel during Match processing
    # and reports the resulting unset default as "none".
    unused = ('HostCertificate', 'AuthorizedKeysCommandUser', 'AuthorizedPrincipalsCommandUser', 'ForceCommand')
    _expect_effective(actual, dict.fromkeys(unused, 'none'), optional=unused)
    require(not {'acceptenv', 'setenv'}.intersection(actual), 'unexpected effective SSH server environment')
    # Noble's packaged SFTP subsystem is safe to retain. Arbitrary subsystems
    # could invoke commands that the reviewed profile did not select.
    _expect_effective(actual, {'Subsystem': 'sftp /usr/lib/openssh/sftp-server'}, optional=('Subsystem',))
