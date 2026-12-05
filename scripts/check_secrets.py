"""Check approved repository byte sources without exposing the inspected bytes."""

import argparse
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unicodedata


ROOT = Path(__file__).resolve().parents[1]
GIT = '/usr/bin/git'
HISTORICAL = {
    '.ssh/id_rsa_local': '0ae229c5fc3ce954bbf8415ee6015030c1a2d2abca6c3ecf111ed09dc8ed5d69',
    '.ssh/id_rsa_local.pub': '8f85732bdc5b1cb3d10c325df46e1737f224fb3a4a13413eaae3725560b3025c',
    'vars/cloud.yml': 'c4d82925a7e5caf56ad710657fc3e16d3a38f9f0b1f85df951d5927cbf7e42d7',
    'vars/local.yml': 'e4ff0ac04a895ebd7cb9f46efef0fc9693a7dfd1e15ace1fd166a27e0f82e24e',
}
MODES = {'100644', '100755'}
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
OID = re.compile(r'[0-9a-f]{40}\Z')
VAULT_MARKER = b'$ANSIBLE_' + b'VAULT'
VAULT_HEADER = VAULT_MARKER + b';1.1;AES256\n'
VAULT_TAG = b'!' + b'vault'
VAULT_TAG_SYNTAX = re.compile(rb'(?:^|[\s\[\{,])(?:' + VAULT_TAG + rb'|!<' + VAULT_TAG +
                              rb'>)(?=$|[\s\[\]{},])')
TOKEN_FORMATS = (
    rb'(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{30,}|'
    rb'github_pat_[A-Za-z0-9_]{22,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|'
    rb'xox[baprs]-[A-Za-z0-9-]{15,}|tskey-[a-z]+-[A-Za-z0-9-]{12,}'
)
PATH_TOKEN = re.compile(TOKEN_FORMATS)
SECRET = re.compile(
    rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|^PuTTY-User-Key-File-\d+:|^AGE-SECRET-KEY-1[0-9A-Z]+|'
    + rb'\b(?:' + TOKEN_FORMATS + rb')\b|'
    rb'(?im:(?:^[ \t]*(?:export[ \t]+)?|[,{][ \t]*)[\x22\x27]?'
    rb'(?:hcloud_token|hetzner_api_token|aws_secret_access_key|aws_session_token|openai_api_key|'
    rb'github_token|vault_password)[\x22\x27]?[ \t]*[:=][ \t]*[\x22\x27]?[\w/+.-]{16,})',
    re.M,
)


class CheckError(Exception):
    def __init__(self, code, path=None, status=1):
        marker = '' if path is None else ' path-sha256=' + sha(os.fsencode(path))
        super().__init__(code + marker)
        self.status = status


def sha(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Entry:
    mode: str
    data: bytes


def identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def names(paths):
    """Reject nonportable paths and spellings that can alias on the Mac."""
    seen = {}
    for path in paths:
        parts = path.split('/')
        if any(part in ('', '.', '..') or part.casefold() == '.git' or
               '\\' in part or any(not character.isprintable() for character in part)
               for part in parts):
            raise CheckError('invalid-path', path)
        for count in range(1, len(parts) + 1):
            prefix = '/'.join(parts[:count])
            folded = unicodedata.normalize('NFD', prefix).casefold()
            if seen.setdefault(folded, prefix) != prefix:
                raise CheckError('ambiguous-path', path)


def read_at(root, path):
    """Open each component without following links and verify the observed entry."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        parts = path.split('/')
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
        with os.fdopen(file_fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
                raise CheckError('unsupported-file', path)
            data = stream.read(MAX_FILE + 1)
            current = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            if len(data) != info.st_size or identity(info) != identity(current):
                raise CheckError('unstable-worktree-file', path)
        return Entry('100755' if info.st_mode & stat.S_IXUSR else '100644', data)
    finally:
        os.close(fd)


def text_path(value):
    try:
        return value.decode('utf-8')
    except UnicodeError:
        raise CheckError('invalid-path-encoding') from None


class GitView:
    """Use Git plumbing with a private Git directory and no source Git config."""

    def __init__(self, source, scratch, honor_index=False):
        self.source = Path(source).resolve(strict=True)
        self.git = self.source / '.git'
        self.scratch = Path(scratch)
        if self.git.is_symlink() or not self.git.is_dir():
            raise CheckError('unsupported-git-directory')
        objects = self.git / 'objects'
        if objects.is_symlink() or not objects.is_dir():
            raise CheckError('unsupported-object-directory')
        if any(os.path.lexists(objects / path) for path in ('info/alternates', 'info/http-alternates')):
            raise CheckError('unsupported-object-alternates')
        if any(p.is_symlink() for p in (objects / 'info', objects / 'pack')) or \
                any((objects / 'pack').glob('*.promisor')):
            raise CheckError('unsupported-object-storage')
        raw_index = os.environ.get('GIT_INDEX_FILE') if honor_index else None
        self.index = self.git / 'index'
        if raw_index is not None:
            selected = Path(raw_index)
            if not selected.is_absolute():
                selected = self.source / selected
            if selected.parent.resolve() != self.git or selected.is_symlink() or not selected.is_file():
                raise CheckError('unsupported-effective-index')
            self.index = self.git / selected.name
        if self.index.is_symlink():
            raise CheckError('unsupported-effective-index')

        private_git = self.scratch / 'git'
        for directory in ('refs', 'objects', 'info'):
            (private_git / directory).mkdir(parents=True, exist_ok=True)
        (private_git / 'HEAD').write_text('ref: refs/heads/rd1-validation\n', encoding='ascii')
        # Preserve the repository-local ignore file without importing its Git configuration.
        try:
            exclude = read_at(self.git, 'info/exclude').data
        except FileNotFoundError:
            exclude = b''
        (private_git / 'info/exclude').write_bytes(exclude)
        self.env = {
            'HOME': str(self.scratch), 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
            'GIT_DIR': str(private_git), 'GIT_WORK_TREE': str(self.source),
            'GIT_OBJECT_DIRECTORY': str(objects), 'GIT_INDEX_FILE': str(self.index),
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1',
            'GIT_ALLOW_PROTOCOL': '', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_TERMINAL_PROMPT': '0',
        }

    def run(self, *args):
        result = subprocess.run(
            [GIT, '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', *args],
            cwd=self.source, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=30, check=False,
        )
        if result.returncode:
            raise CheckError('git-observation-failed', status=result.returncode)
        return result.stdout

    def records(self, *args):
        raw = self.run(*args)
        if raw and not raw.endswith(b'\0'):
            raise CheckError('incomplete-git-observation')
        return raw.split(b'\0')[:-1]

    def indexed_paths(self):
        if not self.index.is_file():
            raise CheckError('missing-index')
        flags = self.records('ls-files', '-v', '-z')
        if any(record[:2] != b'H ' for record in flags):
            raise CheckError('unsupported-index-flags')
        comparison = ('diff', '--cached', '--raw', '-z', '--no-ext-diff', '--no-textconv', '--no-renames')
        if self.run(*comparison, '--ita-visible-in-index') != self.run(*comparison, '--ita-invisible-in-index'):
            raise CheckError('intent-to-add')
        return self.records('ls-files', '--stage', '-z')

    def blob(self, oid, path):
        if not OID.fullmatch(oid):
            raise CheckError('invalid-object-id', path)
        if self.run('cat-file', '-t', oid) != b'blob\n':
            raise CheckError('invalid-blob-type', path)
        size = int(self.run('cat-file', '-s', oid))
        if size > MAX_FILE:
            raise CheckError('oversize-file', path)
        data = self.run('cat-file', 'blob', oid)
        if len(data) != size:
            raise CheckError('incomplete-blob', path)
        # Git uses SHA-1 object identifiers in the approved repository.
        recorded = hashlib.sha1(f'blob {size}\0'.encode() + data, usedforsecurity=False).hexdigest()
        if recorded != oid:
            raise CheckError('git-blob-identity-mismatch', path)
        return data

    def entries(self, records, *, tree=False):
        result = {}
        size = 0
        for record in records:
            meta, value = record.split(b'\t', 1)
            path = text_path(value)
            fields = meta.decode('ascii').split()
            if tree:
                mode, kind, oid = fields
            else:
                mode, oid, stage = fields
                if stage != '0':
                    raise CheckError('unmerged-index', path)
                kind = 'blob'
            if path in result or mode not in MODES or kind != 'blob':
                raise CheckError('unsupported-git-entry', path)
            data = self.blob(oid, path)
            size += len(data)
            if size > MAX_TOTAL:
                raise CheckError('oversize-tree')
            result[path] = Entry(mode, data)
        names(result)
        return result

    def working_entries(self, tracked, untracked):
        names(tracked.keys() | untracked)
        result = {}
        size = 0
        for path in sorted(tracked.keys() | untracked):
            try:
                entry = read_at(self.source, path)
            except FileNotFoundError:
                if path in untracked:
                    raise CheckError('missing-untracked-entry', path) from None
                continue  # Ordinary tracked deletion, recorded by the candidate diff.
            except OSError:
                raise CheckError('unsupported-worktree-entry', path) from None
            size += len(entry.data)
            if size > MAX_TOTAL:
                raise CheckError('oversize-tree')
            result[path] = entry
        return result

    def collect(self, mode, commit=None):
        if mode == 'commit':
            if not OID.fullmatch(commit or '') or self.run('cat-file', '-t', commit) != b'commit\n':
                raise CheckError('invalid-commit')
            files = self.entries(self.records('ls-tree', '-rz', '--full-tree', commit), tree=True)
            return files, files
        before = identity(self.index.stat()) if self.index.is_file() else None
        index = self.entries(self.indexed_paths())
        files = index
        if mode == 'candidate':
            def untracked():
                return {text_path(path) for path in self.records('ls-files', '--others', '--exclude-standard', '-z')}

            extra = untracked()
            files = self.working_entries(index, extra)
            if extra != untracked() or files != self.working_entries(index, extra):
                raise CheckError('unstable-worktree')
        if before != identity(self.index.stat()):
            raise CheckError('unstable-index')
        return index, files


def scan(entries, historical=HISTORICAL):
    for path, digest in historical.items():
        current = entries.get(path)
        if current is None or current.mode != '100644' or not current.data.startswith(VAULT_HEADER) or \
                sha(current.data) != digest:
            raise CheckError('historical-credential-changed', path)
    for path, entry in entries.items():
        if path in historical:
            continue
        if PATH_TOKEN.search(os.fsencode(path)):
            raise CheckError('recognized-secret-in-path', path)
        lower = path.casefold()
        base = lower.rsplit('/', 1)[-1]
        if lower.startswith('.ssh/') or lower.endswith('.aws/credentials') or base in {
            '.env', '.netrc', '.git-credentials', 'credentials.json', 'auth.json', 'vault-password',
        } or (base.startswith('id_') and not base.endswith('.pub')) or base.endswith(('.p12', '.pfx', '.key')) \
                or (base.startswith('.env.') and base not in {'.env.example', '.env.sample'}):
            raise CheckError('forbidden-credential-path', path)
        data = entry.data
        if b'\x00' in data:
            raise CheckError('unsupported-binary-content', path)
        try:
            data.decode('utf-8')
        except UnicodeError:
            raise CheckError('unsupported-text-encoding', path) from None
        if (VAULT_MARKER + b';') in data or re.search(rb'(?m)^\s*' + re.escape(VAULT_MARKER), data) or \
                VAULT_TAG_SYNTAX.search(data):
            raise CheckError('new-vault-content', path)
        if SECRET.search(data):
            raise CheckError('recognized-secret', path)


def observe(root, mode, commit=None):
    parent = '/private/tmp' if os.sys.platform == 'darwin' else '/tmp'
    with tempfile.TemporaryDirectory(prefix='rd1-git-', dir=parent) as scratch:
        view = GitView(root, scratch, honor_index=(mode == 'index'))
        index, files = view.collect(mode, commit)
        scan(index)
        if mode == 'candidate':
            scan(files)
    return index, files


class PolicyArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, 'Secret policy failed: invalid-arguments\n')


def arguments():
    parser = PolicyArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--index', action='store_true')
    mode.add_argument('--candidate', action='store_true')
    mode.add_argument('--commit', metavar='OID')
    return parser.parse_args()


def main():
    args = arguments()
    mode = 'index' if args.index else 'candidate' if args.candidate else 'commit'
    try:
        index, files = observe(ROOT, mode, args.commit)
    except CheckError as error:
        print(f'Secret policy failed: {error}', file=os.sys.stderr)
        return error.status
    except (OSError, ValueError, subprocess.SubprocessError):
        print('Secret policy failed: incomplete-observation', file=os.sys.stderr)
        return 2
    print(f'Secret policy passed ({mode}, {len(index)} Git entries, {len(files)} selected entries).')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
