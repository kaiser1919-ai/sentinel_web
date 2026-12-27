#!/usr/bin/env python3
"""Original release-candidate gate. Does not publish or confer copyright rights.

Every file must be explicitly inventoried, hashed and independently cleared. A
manual clearance is an input, not a legal conclusion made by this program. The
same inventory digest must be covered by test/review/owner approval records.
Errors contain rule names and relative paths only, never matching file contents.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

SCHEMA = 1
ORIGIN_LEDGER = 'adapter/source-origins.json'
TRACKED_ORIGIN_TARGETS = frozenset({'adapter/gateway-web.mjs','adapter/gateway-web-files.mjs',
                                    'adapter/gateway-web-controls.mjs','src/gateway-client.mjs'})
DENIED_PARTS = {'.git', '.agent', '.runtime', '.media', 'memory', 'data', 'logs',
                'deployments', 'outputs', 'node_modules', '__pycache__', 'staged-bot'}
DENIED_NAMES = {'memory.md', 'soul.md', 'user.md', 'goals.md', 'preferences.md',
                'auth.json', 'settings.json', 'web-auth.json', 'leads.csv', '.netrc'}
DENIED_SUFFIXES = {'.ttf', '.otf', '.woff', '.woff2', '.zip', '.tgz', '.gz', '.7z',
                   '.db', '.sqlite', '.jsonl', '.pem', '.key', '.pyc'}
PINNED_FONT_PATH = 'public/fonts/Manrope-Variable.ttf'
PINNED_FONT_SHA256 = '3ae11c49db0455a3cc33e37d380f20fdb8c7f8b41dc07625c177e3d87a9d6ae6'
PINNED_FONT_LICENSE = 'public/fonts/OFL.txt'
PINNED_FONT_LICENSE_SHA256 = '58172e0c0fac2cda8a37b348164bb55e44b0e69051e557e92b1d3f6910141f7b'
RULES = [
    ('personal-name', re.compile(r'\u041a\u0438\u0440\u0438\u043b\u043b|\u0411\u043e\u0441\u0441|\u0421\u0442\u0440\u0430\u0436|\u041c\u0430\u043a\u0441\u0438\u043c\u043a\u0430', re.I)),
    ('personal-domain', re.compile(r'\u0073brkn\.ru|\u006baiser1919-ai', re.I)),
    ('server-path', re.compile(r'/\u0068ome/[^\s\"\'<>]+|/\u0076ar/www/|/\u0072oot/')),
    ('private-key', re.compile(r'-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----')),
    ('github-token', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b')),
    ('telegram-token', re.compile(r'\b[0-9]{8,12}:[A-Za-z0-9_-]{30,}\b')),
    ('api-token', re.compile(r'\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b')),
]


# This one public repository reference was expressly selected by the owner.
# It does not authorise exposing any other personal path, URL or account usage.
APPROVED_PUBLIC_SOURCE_LINE = "const OFFICIAL_UPDATE_SOURCE='\u006baiser1919-ai/sentinel_web';"
APPROVED_README_SOURCE_LINE = 'Адрес проекта: https://github.com/\u006baiser1919-ai/sentinel_web'
# Owner confirmed this public copyright designation for the root MIT license.
APPROVED_LICENSE_COPYRIGHT_LINE = 'Copyright (c) 2026 \u006baiser1919-ai'


def approved_public_source_match(relative, content, match):
    approved = {'src/production.mjs': APPROVED_PUBLIC_SOURCE_LINE,
                'README.md': APPROVED_README_SOURCE_LINE,
                'LICENSE': APPROVED_LICENSE_COPYRIGHT_LINE}.get(relative)
    if approved is None or content.count(approved) != 1:
        return False
    start = content.rfind('\n', 0, match.start()) + 1
    end = content.find('\n', match.end())
    if end < 0:
        end = len(content)
    return content[start:end] == approved


class AuditError(Exception):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inventory_digest(files):
    return digest(json.dumps(files, sort_keys=True, separators=(',', ':'),
                             ensure_ascii=True).encode())


def safe_relative(value):
    if not isinstance(value, str) or not value or '\\' in value or '\x00' in value:
        raise AuditError('INVALID_PATH')
    p = PurePosixPath(value)
    if p.is_absolute() or any(x in ('', '.', '..') for x in value.split('/')):
        raise AuditError('INVALID_PATH')
    if any(x.lower() in DENIED_PARTS for x in p.parts):
        raise AuditError('FORBIDDEN_PATH')
    if p.name.lower() in DENIED_NAMES or p.name.lower().startswith('.env'):
        raise AuditError('FORBIDDEN_PATH')
    if p.suffix.lower() in DENIED_SUFFIXES and value != PINNED_FONT_PATH:
        raise AuditError('FORBIDDEN_ASSET')
    return p


def open_root(root):
    """Pin every ancestor without following links, starting at the filesystem root."""
    absolute = Path(os.path.abspath(root))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in absolute.parts[1:]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_regular(rootfd, relative):
    """Read from the pinned root, no-follow walk, bounded single-link files only."""
    parts = safe_relative(relative).parts
    fd = os.dup(rootfd)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            st = os.fstat(leaf)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 4 * 1024 * 1024:
                raise AuditError('UNSAFE_FILE')
            with os.fdopen(leaf, 'rb', closefd=False) as stream:
                data = stream.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise AuditError('FILE_TOO_LARGE')
            after = os.fstat(leaf)
            fields = lambda s: (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            if fields(st) != fields(after) or len(data) != st.st_size:
                raise AuditError('FILE_CHANGED')
            return data
        finally:
            os.close(leaf)
    finally:
        os.close(fd)


def audit(root, record):
    try:
        fd = open_root(root)
    except OSError:
        return {'status': 'HOLD', 'findings': [{'rule': 'UNSAFE_ROOT'}]}
    try:
        return audit_fd(fd, record)
    finally:
        os.close(fd)


def check_exact_inventory(rootfd, paths):
    """Check tree shape without following links or reporting untrusted names.

    This is not a filesystem snapshot: a malicious concurrent writer can still
    mutate files after inspection. Publication requires an immutable snapshot.
    """
    files = set(paths)
    dirs = {''}
    for path in files:
        parts = path.split('/')
        dirs.update('/'.join(parts[:n]) for n in range(1, len(parts)))
    if files & dirs:
        raise AuditError('INVENTORY_TREE_INVALID')
    count = 0
    def visit(fd, prefix, depth):
        nonlocal count
        if depth > 64:
            raise AuditError('INVENTORY_TREE_LIMIT')
        before = os.fstat(fd)
        names = os.listdir(fd)
        count += len(names)
        if count > 20000:
            raise AuditError('INVENTORY_TREE_LIMIT')
        for name in names:
            relative = prefix + '/' + name if prefix else name
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if relative in dirs and stat.S_ISDIR(st.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try:
                    opened = os.fstat(child)
                    if (st.st_dev, st.st_ino) != (opened.st_dev, opened.st_ino):
                        raise AuditError('INVENTORY_TREE_CHANGED')
                    visit(child, relative, depth + 1)
                finally:
                    os.close(child)
            elif relative in files and stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                continue
            else:
                raise AuditError('UNINVENTORIED_ENTRY')
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
            raise AuditError('INVENTORY_TREE_CHANGED')
    visit(rootfd, '', 0)


def check_origin_ledger(rootfd, inventoried):
    """Validate declarative hash bindings; this never establishes ownership."""
    tracked=TRACKED_ORIGIN_TARGETS.intersection(inventoried)
    if ORIGIN_LEDGER not in inventoried:
        if tracked: raise AuditError('ORIGIN_LEDGER_MISSING')
        return
    def unique_object(pairs):
        value={}
        for key,item in pairs:
            if key in value: raise ValueError('duplicate')
            value[key]=item
        return value
    try:
        ledger=json.loads(read_regular(rootfd,ORIGIN_LEDGER).decode('utf-8'),object_pairs_hook=unique_object)
    except (ValueError,UnicodeError):
        raise AuditError('ORIGIN_LEDGER_INVALID')
    if (not isinstance(ledger,dict) or set(ledger)!={'schema','baseline','entries'} or
        type(ledger['schema']) is not int or ledger['schema']!=1 or
        not isinstance(ledger['baseline'],str) or not ledger['baseline'].strip() or
        not isinstance(ledger['entries'],list) or not 1<=len(ledger['entries'])<=100):
        raise AuditError('ORIGIN_LEDGER_INVALID')
    required={'sourceModule','sourceSha256','target','selection','ownership','changes','targetSha256'}
    targets=set()
    for entry in ledger['entries']:
        if not isinstance(entry,dict) or set(entry)!=required:
            raise AuditError('ORIGIN_LEDGER_INVALID')
        if any(not isinstance(entry[k],str) or not entry[k].strip() for k in required):
            raise AuditError('ORIGIN_LEDGER_INVALID')
        if not re.fullmatch(r'[a-f0-9]{64}',entry['sourceSha256']) or not re.fullmatch(r'[a-f0-9]{64}',entry['targetSha256']):
            raise AuditError('ORIGIN_LEDGER_INVALID')
        target=entry['target']
        try: safe_relative(target)
        except AuditError: raise AuditError('ORIGIN_LEDGER_INVALID')
        if target==ORIGIN_LEDGER or target in targets:
            raise AuditError('ORIGIN_LEDGER_INVALID')
        targets.add(target)
        if target not in inventoried:
            raise AuditError('ORIGIN_TARGET_MISSING')
        if digest(read_regular(rootfd,target))!=entry['targetSha256']:
            raise AuditError('ORIGIN_TARGET_MISMATCH')
    if not tracked.issubset(targets):
        raise AuditError('ORIGIN_TARGET_MISSING')


def audit_fd(rootfd, record):
    findings = []
    if not isinstance(record, dict) or type(record.get('schema')) is not int or record.get('schema') != SCHEMA:
        return {'status': 'HOLD', 'findings': [{'rule': 'SCHEMA_INVALID'}]}
    rows = record.get('files')
    if not isinstance(rows, list) or not rows:
        return {'status': 'HOLD', 'findings': [{'rule': 'EMPTY_INVENTORY'}]}
    seen = set()
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            findings.append({'rule': 'ENTRY_INVALID'})
            continue
        relative = row.get('path')
        # Never print untrusted filenames: even a filename can be a secret.
        location = {'entryIndex': index}
        try:
            safe_relative(relative)
            if relative in seen:
                raise AuditError('DUPLICATE_PATH')
            seen.add(relative)
            for rule, pattern in RULES:
                if pattern.search(relative):
                    findings.append({'rule': 'path-' + rule, **location})
            data = read_regular(rootfd, relative)
            if not re.fullmatch(r'[0-9a-f]{64}', str(row.get('sha256', ''))) or digest(data) != row['sha256']:
                raise AuditError('HASH_MISMATCH')
            rights = row.get('rights', {})
            if (not isinstance(rights, dict) or rights.get('status') != 'verified' or
                not isinstance(rights.get('evidence'), str) or not rights['evidence'].strip() or
                not isinstance(rights.get('license'), str) or not rights['license'].strip()):
                findings.append({'rule': 'RIGHTS_UNVERIFIED', **location})
            if relative == PINNED_FONT_LICENSE and digest(data) != PINNED_FONT_LICENSE_SHA256:
                raise AuditError('FONT_LICENSE_MISMATCH')
            if relative == PINNED_FONT_PATH:
                if digest(data) != PINNED_FONT_SHA256:
                    raise AuditError('UNREVIEWED_BINARY')
                continue
            try:
                content = data.decode('utf-8')
            except UnicodeDecodeError:
                raise AuditError('UNREVIEWED_BINARY')
            for rule, pattern in RULES:
                matches = list(pattern.finditer(content))
                if any(rule != 'personal-domain' or not approved_public_source_match(relative, content, match) for match in matches):
                    findings.append({'rule': rule, **location})
        except (AuditError, OSError) as exc:
            findings.append({'rule': str(exc) if isinstance(exc, AuditError) else 'UNSAFE_OR_MISSING_FILE',
                             **location})
    try:
        check_origin_ledger(rootfd, seen)
    except (AuditError,OSError) as exc:
        findings.append({'rule':str(exc) if isinstance(exc,AuditError) else 'ORIGIN_LEDGER_UNSAFE'})
    try:
        check_exact_inventory(rootfd, seen)
    except (OSError, AuditError) as exc:
        findings.append({'rule': str(exc) if isinstance(exc, AuditError) else 'INVENTORY_TREE_UNSAFE'})
    # Re-read inventoried files after the tree walk, so changes during that walk
    # cannot inherit an earlier hash result. Still not a substitute for freezing
    # the export and rechecking it immediately before publication.
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or not isinstance(row.get('path'), str) or row['path'] not in seen:
            continue
        try:
            if digest(read_regular(rootfd, row['path'])) != row.get('sha256'):
                findings.append({'rule': 'HASH_MISMATCH', 'entryIndex': index})
        except (AuditError, OSError):
            findings.append({'rule': 'INVENTORY_TREE_CHANGED', 'entryIndex': index})
    if PINNED_FONT_PATH in seen and PINNED_FONT_LICENSE not in seen:
        findings.append({'rule': 'FONT_LICENSE_MISSING'})
    bound = inventory_digest(rows)
    for key in ('specReview', 'installationAcceptance', 'publicationApproval'):
        evidence = record.get(key, {})
        if (not isinstance(evidence, dict) or evidence.get('inventorySha256') != bound or
            evidence.get('status') != 'PASS' or not isinstance(evidence.get('evidence'), str) or not evidence['evidence'].strip()):
            findings.append({'rule': 'MISSING_OR_STALE_' + key.upper()})
    return {'status': 'PASS' if not findings else 'HOLD', 'inventorySha256': bound,
            'fileCount': len(rows), 'findings': findings,
            'limitations': ['Tree check is not an atomic snapshot; recheck an immutable export before publication.',
                            'Only explicitly inventoried files are candidates; do not publish the source directory wholesale.',
                            'Pattern scanning cannot prove absence of every secret. Human review remains required.',
                            'Rights evidence must be reviewed by a person; the program does not determine ownership.']}


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'AUDIT_ARGUMENTS_INVALID\n')


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True)
    parser.add_argument('--record', required=True)
    args = parser.parse_args()
    try:
        root = Path(args.root)
        record = json.loads(Path(args.record).read_text())
        result = audit(root, record)
    except (OSError, ValueError, AuditError):
        result = {'status': 'HOLD', 'findings': [{'rule': 'AUDIT_INPUT_INVALID'}]}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
