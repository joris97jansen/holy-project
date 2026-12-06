"""Acquire public RD1 artifacts and install the locked native tools offline."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import posixpath
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'toolchain/artifacts.json'
PIP = ROOT / 'toolchain/requirements-controller.in'
ARTIFACT_HOSTS = {
    'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com', 'galaxy.ansible.com',
    'ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com',  # Galaxy's public artifact delivery redirect.
}
HEX = re.compile(r'[0-9a-f]{64}\Z')
PIN = re.compile(r'([A-Za-z0-9_.-]+)==([A-Za-z0-9_.!+-]+) --hash=sha256:([0-9a-f]{64})\Z')
MAX_ARCHIVE_DOWNLOAD = 256 * 1024 * 1024


class ToolError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ToolError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def load_json(data):
    def reject_constant(_):
        raise ToolError('nonfinite JSON value')

    return json.loads(data, object_pairs_hook=unique_pairs, parse_constant=reject_constant)


def native_platform():
    key = {('Darwin', 'arm64'): 'macos-arm64', ('Linux', 'x86_64'): 'linux-x86_64'}.get(
        (platform.system(), platform.machine())
    )
    require(key, 'unsupported controller platform')
    if key == 'linux-x86_64':
        info = platform.freedesktop_os_release()
        require(info.get('ID') == 'ubuntu' and info.get('VERSION_ID') == '24.04', 'requires Ubuntu 24.04')
    return key


def closed_record(record, fields):
    require(isinstance(record, dict) and record.keys() == set(fields.split()), 'invalid artifact manifest fields')


def https_url(url, hosts):
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == 'https' and parsed.hostname in hosts and parsed.netloc == parsed.hostname and
            not parsed.query and not parsed.fragment, 'unexpected artifact URL')
    return parsed


def manifest():
    data = load_json(MANIFEST.read_bytes())
    closed_record(data, 'schema_version python_version pip_version shellcheck_version platforms collections')
    require(type(data['schema_version']) is int and data['schema_version'] == 1, 'unsupported artifact manifest')
    for key in ('python_version', 'pip_version', 'shellcheck_version'):
        require(re.fullmatch(r'\d+\.\d+\.\d+', data[key]), 'invalid tool version')
    closed_record(data['platforms'], 'macos-arm64 linux-x86_64')
    for record in data['platforms'].values():
        closed_record(record, 'python shellcheck')
        for artifact in record.values():
            closed_record(artifact, 'filename url sha256')
            artifact_record(artifact)
    require(isinstance(data['collections'], list), 'expected a collection list')
    collection_names = {record['name'] for record in data['collections']}
    require(collection_names == {'ansible.posix', 'hetzner.hcloud'} and len(data['collections']) == 2,
            'unexpected collection closure')
    for record in data['collections']:
        fields = 'name version filename url sha256 dependencies'
        if record['name'] == 'hetzner.hcloud':
            fields += ' vendored_hcloud_sdk'
            require(re.fullmatch(r'\d+\.\d+\.\d+', record['vendored_hcloud_sdk']), 'invalid SDK version')
        closed_record(record, fields)
        artifact_record(record)
        require(re.fullmatch(r'\d+\.\d+\.\d+', record['version']) and record['dependencies'] == {},
                'unqualified collection dependency closure')
    return data


def artifact_record(record):
    require(re.fullmatch(r'[A-Za-z0-9_.+-]+\.tar\.gz', record['filename']) and HEX.fullmatch(record['sha256']),
            'invalid archive identity')
    parsed = https_url(record['url'], {'github.com', 'galaxy.ansible.com'})
    require(urllib.parse.unquote(parsed.path.rsplit('/', 1)[-1]) == record['filename'], 'archive URL mismatch')


def digest(path):
    require(path.is_file() and not path.is_symlink(), 'missing or nonregular artifact')
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_archive(directory, record):
    path = directory / record['filename']
    require(digest(path) == record['sha256'], f"artifact digest mismatch: {record['filename']}")
    return path


class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        # Release asset URLs may contain a short-lived signed query string.
        require(target.scheme == 'https' and target.hostname in ARTIFACT_HOSTS and target.netloc == target.hostname,
                'unexpected artifact redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(directory, record):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), ArtifactRedirect())
    try:
        with opener.open(record['url'], timeout=45) as response, (directory / record['filename']).open('xb') as stream:
            size = 0
            while block := response.read(1024 * 1024):
                size += len(block)
                require(size <= MAX_ARCHIVE_DOWNLOAD, 'artifact exceeds download size limit')
                stream.write(block)
    except OSError:
        raise ToolError(f"could not acquire public artifact: {record['filename']}") from None
    return verify_archive(directory, record)


def safe_members(archive, prefix=None, allow_symlinks=False):
    members = {}
    total = 0
    for member in archive:
        name = member.name
        parts = PurePosixPath(name).parts
        require(parts and name == '/'.join(parts) and '..' not in parts and name not in members and
                '\\' not in name and not name.startswith('/') and
                all(character.isprintable() for character in name) and (prefix is None or parts[0] == prefix),
                'unsafe or duplicate archive path')
        require(member.isreg() or member.isdir() or (allow_symlinks and member.issym()),
                'unsupported archive entry type')
        require(not member.mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX), 'unsafe archive mode')
        total += member.size
        require(total <= 512 * 1024 * 1024 and len(members) < 20_000, 'archive exceeds extraction limits')
        members[name] = member
    for name, member in members.items():
        for parent in PurePosixPath(name).parents:
            if str(parent) in members:
                require(members[str(parent)].isdir(), 'non-directory archive parent')
        seen = set()
        while member.issym():
            link = member.linkname
            target = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), link))
            require(link and not link.startswith('/') and '\\' not in link and target not in seen and
                    (prefix is None or target.startswith(prefix + '/')) and target in members,
                    'unsafe archive symlink')
            seen.add(member.name)
            member = members[target]
        if seen:
            require(member.isreg(), 'archive link must resolve to a regular file')
    return members


def unpack_python(path, target):
    with tarfile.open(path) as archive:
        members = safe_members(archive, 'python', allow_symlinks=True)
        require('python/bin/python3.13' in members and members['python/bin/python3.13'].isreg(),
                'missing native Python executable')
        archive.extractall(target, members=members.values(), filter='data')


def unpack_shellcheck(path, target, version):
    with tarfile.open(path) as archive:
        prefix = f'shellcheck-v{version}'
        members = safe_members(archive, prefix)
        member = members.get(prefix + '/shellcheck')
        require(member is not None and member.isreg(), 'missing ShellCheck executable')
        with archive.extractfile(member) as source, target.open('xb') as output:
            shutil.copyfileobj(source, output)
        target.chmod(0o700)


def collection_manifest(path, record):
    with tarfile.open(path) as archive:
        members = safe_members(archive, allow_symlinks=True)
        for name in ('MANIFEST.json', 'FILES.json'):
            require(name in members and members[name].isreg(), 'missing collection manifest')
        info = load_json(archive.extractfile(members['MANIFEST.json']).read())['collection_info']
        require(f"{info['namespace']}.{info['name']}" == record['name'] and info['version'] == record['version'] and
                info['dependencies'] == record['dependencies'], 'collection identity or dependencies differ from lock')
        if 'vendored_hcloud_sdk' in record:
            path = 'plugins/module_utils/_vendor/hcloud/_version.py'
            require(path in members and members[path].isreg(), 'missing vendored SDK identity')
            version = re.search(rb"^__version__ = ['\"]([0-9.]+)['\"]", archive.extractfile(members[path]).read(), re.M)
            require(version and version[1].decode() == record['vendored_hcloud_sdk'], 'vendored SDK mismatch')


def environment(scratch, tools=None):
    scratch = Path(scratch)
    home, tmp = scratch / 'home', scratch / 'tmp'
    home.mkdir(exist_ok=True, mode=0o700)
    tmp.mkdir(exist_ok=True, mode=0o700)
    locale = 'en_US.UTF-8' if platform.system() == 'Darwin' else 'C.UTF-8'
    result = {
        'HOME': str(home), 'TMPDIR': str(tmp), 'LANG': locale, 'LC_ALL': locale, 'PATH': '/usr/bin:/bin',
        'PIP_CONFIG_FILE': '/dev/null', 'PIP_DISABLE_PIP_VERSION_CHECK': '1', 'PIP_NO_INPUT': '1',
        'PYTHONDONTWRITEBYTECODE': '1',
        'ANSIBLE_HOME': str(home / '.ansible'), 'ANSIBLE_NOCOLOR': '1',
        'ANSIBLE_COLLECTIONS_SCAN_SYS_PATH': 'false',
    }
    if tools is not None:
        result['PATH'] = str(tools / 'venv/bin') + ':/usr/bin:/bin'
        result['ANSIBLE_COLLECTIONS_PATH'] = str(tools / 'collections')
    return result


def run(command, env, cwd):
    result = subprocess.run(command, env=env, cwd=cwd, check=False)
    if result.returncode:
        raise subprocess.CalledProcessError(result.returncode, command)


def platform_lock(key):
    return ROOT / 'toolchain' / f'requirements-controller-{key}.lock'


def normalize(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def read_lock(path):
    return parse_lock(path.read_text(encoding='ascii'))


def parse_lock(contents):
    pins = {}
    for line in contents.splitlines():
        if not line or line.startswith('#'):
            continue
        match = PIN.fullmatch(line)
        require(match, 'invalid wheel lock line')
        name, version, checksum = match.groups()
        require(name == normalize(name) and name not in pins, 'duplicate or noncanonical wheel pin')
        pins[name] = (version, checksum)
    for line in PIP.read_text(encoding='ascii').splitlines():
        name, version = line.split('==', 1)
        require(normalize(name) in pins and pins[normalize(name)][0] == version, 'direct dependency mismatch')
    return pins


def lock_report(report, output):
    data = load_json(report.read_bytes())
    identity = manifest()
    require(data['version'] == '1' and data['pip_version'] == identity['pip_version'], 'unexpected pip report format')
    key = native_platform()
    system, machine = ('darwin', 'arm64') if key == 'macos-arm64' else ('linux', 'x86_64')
    observed = data['environment']
    require(observed['sys_platform'] == system and observed['platform_machine'] == machine and
            observed['python_full_version'] == identity['python_version'] and
            observed['implementation_name'] == 'cpython', 'expected a native pip report for this platform')
    require(output.name == platform_lock(key).name or not output.name.startswith('requirements-controller-'),
            'report does not match the output platform lock')
    pins = {}
    for item in data['install']:
        name = normalize(item['metadata']['name'])
        version = item['metadata']['version']
        download = item['download_info']
        url = https_url(download['url'], {'files.pythonhosted.org'})
        checksum = download['archive_info']['hashes']['sha256']
        line = f'{name}=={version} --hash=sha256:{checksum}'
        require(item['is_yanked'] is False and item['is_direct'] is False and url.path.endswith('.whl') and
                name not in pins and PIN.fullmatch(line), 'unexpected resolved wheel')
        pins[name] = line
    contents = '# Generated from a reviewed wheel-only pip report.\n' + '\n'.join(pins[k] for k in sorted(pins)) + '\n'
    parse_lock(contents)
    with tempfile.TemporaryDirectory(prefix='lock-', dir=output.parent) as directory:
        temporary = Path(directory) / output.name
        temporary.write_text(contents, encoding='ascii')
        temporary.replace(output)


def private_root(path):
    root = path.resolve()
    user_home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    require(root not in {user_home, *user_home.parents, ROOT, *ROOT.parents} and ROOT not in root.parents,
            'tool root must be private and outside the checkout')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.stat()
    require(info.st_uid == os.getuid() and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077,
            'tool root must be owned by the operator and mode 0700')
    return root


def acquire(root, key, data):
    require(not os.path.lexists(root / 'bundle'), 'bundle already exists')
    lock = platform_lock(key)
    read_lock(lock)
    with tempfile.TemporaryDirectory(prefix='acquire-', dir=root) as temporary:
        stage = Path(temporary)
        bundle = stage / 'bundle'
        artifacts = bundle / 'artifacts'
        artifacts.mkdir(parents=True)
        wheels = bundle / 'wheels'
        wheels.mkdir()
        local = data['platforms'][key]
        python_archive = fetch(artifacts, local['python'])
        fetch(artifacts, local['shellcheck'])
        for record in data['collections']:
            collection_manifest(fetch(artifacts, record), record)
        unpack_python(python_archive, stage)
        command = [str(stage / 'python/bin/python3.13'), '-I', '-m', 'pip', 'download', '--no-cache-dir',
                   '--require-hashes', '--only-binary=:all:', '--index-url', 'https://pypi.org/simple',
                   '--dest', str(wheels), '-r', str(lock)]
        run(command, environment(stage), stage)
        (bundle / 'platform').write_text(key + '\n', encoding='ascii')
        bundle.rename(root / 'bundle')


def stamp(key):
    return {'platform': key, 'lock_sha256': digest(platform_lock(key)), 'artifacts_sha256': digest(MANIFEST)}


def install(root, key, data):
    targets = [root / name for name in ('python', 'venv', 'bin', 'collections', 'installed.json')]
    require(not any(os.path.lexists(path) for path in targets), 'installation targets already exist')
    bundle = root / 'bundle'
    require((bundle / 'platform').read_text(encoding='ascii').strip() == key, 'bundle platform mismatch')
    lock = platform_lock(key)
    read_lock(lock)
    artifacts = bundle / 'artifacts'
    local = data['platforms'][key]
    python = verify_archive(artifacts, local['python'])
    shellcheck = verify_archive(artifacts, local['shellcheck'])
    collections = []
    for record in data['collections']:
        path = verify_archive(artifacts, record)
        collection_manifest(path, record)
        collections.append(str(path))
    try:
        with tempfile.TemporaryDirectory(prefix='install-', dir=root) as temporary:
            scratch = Path(temporary)
            unpack_python(python, scratch)
            (scratch / 'python').rename(root / 'python')
            (root / 'bin').mkdir()
            unpack_shellcheck(shellcheck, root / 'bin/shellcheck', data['shellcheck_version'])
            env = environment(scratch, root)
            run([str(root / 'python/bin/python3.13'), '-I', '-m', 'venv', str(root / 'venv')], env, scratch)
            pip = [str(root / 'venv/bin/python'), '-I', '-m', 'pip']
            run(pip + ['install', '--no-cache-dir', '--no-index', '--find-links', str(bundle / 'wheels'),
                       '--require-hashes', '--only-binary=:all:', '-r', str(lock)], env, scratch)
            run(pip + ['check'], env, scratch)
            galaxy = str(root / 'venv/bin/ansible-galaxy')
            run([galaxy, 'collection', 'install', '--offline', '--no-deps', '-p', str(root / 'collections'),
                 *collections], env, scratch)
            run([galaxy, 'collection', 'verify', '--offline', 'hetzner.hcloud', 'ansible.posix'], env, scratch)
            (root / 'installed.json').write_text(json.dumps(stamp(key)) + '\n', encoding='ascii')
    except (Exception, KeyboardInterrupt):
        for path in targets:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            elif os.path.lexists(path):
                path.unlink()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    for operation in ('acquire', 'install'):
        sub.add_parser(operation).add_argument('--root', required=True, type=Path)
    update = sub.add_parser('lock-report')
    update.add_argument('--report', required=True, type=Path)
    update.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.operation == 'lock-report':
            lock_report(args.report, args.output)
        else:
            key = native_platform()
            root = private_root(args.root)
            action = acquire if args.operation == 'acquire' else install
            action(root, key, manifest())
    except subprocess.CalledProcessError as error:
        print(f'RD1 tooling command failed (status {error.returncode}).', file=sys.stderr)
        return error.returncode
    except (ToolError, ValueError, OSError, KeyError, TypeError, tarfile.TarError) as error:
        print('RD1 tooling failed: ' + (str(error) if isinstance(error, ToolError) else type(error).__name__),
              file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
