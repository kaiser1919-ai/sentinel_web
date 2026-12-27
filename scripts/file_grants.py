#!/usr/bin/env python3
"""Plan owner-selected directory grants. No all-files mode or service changes.

Planning is read-only; application is disabled pending conflict-safe commit.
This experimental tool does not restart services or change AI permissions.
"""
import argparse
import ctypes
import json
import os
import re
import stat
import sys
import unicodedata
# The installed release is manifest-bound; CLI imports must not add pycache.
sys.dont_write_bytecode = True
from install import (InstallError, LAYOUT, absolute_path, canonical,
                     digest, open_absolute_dir, parse_json, read_file, subdir,
                     validate_settings)


def deny(code):
    raise InstallError(code)


def _escape_codepoint(char):
    value=ord(char)
    if value<=0xffff:
        return f"\\u{value:04x}"
    value-=0x10000
    return f"\\u{0xd800+(value>>10):04x}\\u{0xdc00+(value&0x3ff):04x}"


def owner_path_display(path):
    """Render invisible/directional characters as literal Unicode escapes."""
    return ''.join(_escape_codepoint(c) if unicodedata.category(c).startswith('C') or unicodedata.category(c) in ('Zl','Zp') else c for c in path)


def owner_path_ascii(path):
    """Reversible JSON string using ASCII escapes, including visible lookalikes."""
    return json.dumps(path,ensure_ascii=True,separators=(',',':'))


def safe_plan_json(value):
    """Keep readable Russian but never print invisible controls as raw glyphs."""
    text=json.dumps(value,ensure_ascii=False,indent=2)
    return ''.join(_escape_codepoint(c) if c!='\n' and (unicodedata.category(c).startswith('C') or unicodedata.category(c) in ('Zl','Zp')) else c for c in text)


def ident(fd):
    s = os.fstat(fd)
    return [s.st_dev, s.st_ino]


def private_file(fd, name):
    item = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    try:
        before = os.fstat(item)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) & 0o077 or before.st_size > 2*1024*1024:
            deny('PRIVATE_CONFIG_UNSAFE')
        chunks, total = [], 0
        while True:
            part = os.read(item, min(65536, 2*1024*1024+1-total))
            if not part: break
            chunks.append(part); total += len(part)
            if total > 2*1024*1024: deny('PRIVATE_CONFIG_UNSAFE')
        after = os.fstat(item)
        if (before.st_dev,before.st_ino,before.st_mode,before.st_uid,before.st_nlink,before.st_size,before.st_mtime_ns,before.st_ctime_ns) != (after.st_dev,after.st_ino,after.st_mode,after.st_uid,after.st_nlink,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or total != before.st_size:
            deny('PRIVATE_CONFIG_CHANGED')
        return b''.join(chunks)
    finally:
        os.close(item)


class _Timestamp(ctypes.Structure):
    _fields_ = [('sec', ctypes.c_int64), ('nsec', ctypes.c_uint32), ('reserved', ctypes.c_int32)]


class _Statx(ctypes.Structure):
    # Linux statx ABI is a fixed 256-byte structure; unused tail is reserved.
    _fields_ = [('mask', ctypes.c_uint32), ('blksize', ctypes.c_uint32),
                ('attributes', ctypes.c_uint64), ('nlink', ctypes.c_uint32),
                ('uid', ctypes.c_uint32), ('gid', ctypes.c_uint32),
                ('mode', ctypes.c_uint16), ('spare0', ctypes.c_uint16),
                ('ino', ctypes.c_uint64), ('size', ctypes.c_uint64),
                ('blocks', ctypes.c_uint64), ('attributes_mask', ctypes.c_uint64),
                ('atime', _Timestamp), ('btime', _Timestamp),
                ('ctime', _Timestamp), ('mtime', _Timestamp),
                ('rdev_major', ctypes.c_uint32), ('rdev_minor', ctypes.c_uint32),
                ('dev_major', ctypes.c_uint32), ('dev_minor', ctypes.c_uint32),
                ('tail', ctypes.c_uint8 * 112)]


def root_identity(fd):
    """Experimental Linux birth-time identity; no guarantee against privileged tampering."""
    if ctypes.sizeof(_Statx) != 256:
        deny('ROOT_IDENTITY_UNAVAILABLE')
    try:
        statx = ctypes.CDLL(None, use_errno=True).statx
        statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Statx)]
        statx.restype = ctypes.c_int
        data = _Statx()
        if statx(fd, b'', 0x1000, 0x100 | 0x800, ctypes.byref(data)) != 0:
            deny('ROOT_IDENTITY_UNAVAILABLE')
    except (AttributeError, OSError):
        deny('ROOT_IDENTITY_UNAVAILABLE')
    st = os.fstat(fd)
    if not data.mask & 0x800 or not data.mask & 0x100 or data.ino == 0 or data.ino != st.st_ino or data.btime.sec < 0 or not 0 <= data.btime.nsec < 1000000000:
        deny('ROOT_IDENTITY_UNAVAILABLE')
    birth = data.btime.sec * 1000000000 + data.btime.nsec
    if birth == 0:
        deny('ROOT_IDENTITY_UNAVAILABLE')
    return {'device': str(st.st_dev), 'inode': str(st.st_ino), 'birthNs': str(birth)}


def checked_grants(grants):
    if not isinstance(grants, list) or len(grants) > 100:
        deny('INVALID_FILE_GRANTS')
    result, identities, seen, seen_identities = [], [], set(), set()
    for item in grants:
        if not isinstance(item, dict) or set(item) != {'root', 'mode'} or item['mode'] not in ('read', 'write'):
            deny('INVALID_FILE_GRANTS')
        root = item['root']
        if not isinstance(root, str) or re.search(r'[\x00-\x1f\x7f]', root) or absolute_path(root) != root:
            deny('INVALID_FILE_GRANTS')
        if any(part.lower() in ('.ssh', '.aws', '.gnupg', '.azure', '.kube', '.agent-web', '.runtime', '.agent', '.codex', '.claude', '.maintenance', 'logs', 'keyrings', '.env', '.netrc', '.npmrc', '.pypirc', '.claude.json', 'auth.json', 'credentials.json', 'bots.json', 'gateway-token', 'web-auth.json') or re.search(r'(credential|password|secret|access_token|refresh_token)', part, re.I) or re.search(r'\.(pem|key|p12|pfx|kdbx)$', part, re.I) or part.lower().startswith(('.env.', '.agent-web-')) for part in root.split('/')):
            deny('SENSITIVE_ROOT_NOT_SUPPORTED')
        if root in seen:
            deny('DUPLICATE_FILE_GRANT')
        seen.add(root)
        with open_absolute_dir(root) as fd:
            identity = root_identity(fd)
        identity_key = (identity['device'], identity['inode'], identity['birthNs'])
        if identity_key in seen_identities:
            deny('DUPLICATE_FILE_GRANT_IDENTITY')
        seen_identities.add(identity_key)
        identities.append(identity)
        result.append({'root': root, 'mode': item['mode']})
    return result, identities


def make_plan(home, grants):
    home = absolute_path(home)
    grants, roots = checked_grants(grants)
    with open_absolute_dir(home) as root:
        st = os.fstat(root)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            deny('HOME_NOT_PRIVATE')
        if parse_json(private_file(root, 'layout.json')) != LAYOUT:
            deny('INSTALLATION_REQUIRED')
        with subdir(root, ['config']) as config:
            cs = os.fstat(config)
            if cs.st_uid != os.getuid() or stat.S_IMODE(cs.st_mode) & 0o077:
                deny('PRIVATE_CONFIG_UNSAFE')
            raw = private_file(config, 'settings.json')
            settings = validate_settings(parse_json(raw))
            body = {'schema': 1, 'home': home, 'homeIdentity': ident(root),
                    'configIdentity': ident(config), 'settingsSha256': digest(raw),
                    'previousGrants': settings['fileAccess'], 'grants': grants,
                    'previousRootDisplayEscaped': [owner_path_display(g['root']) for g in settings['fileAccess']],
                    'rootDisplayEscaped': [owner_path_display(g['root']) for g in grants],
                    'previousRootDisplayAscii': [owner_path_ascii(g['root']) for g in settings['fileAccess']],
                    'rootDisplayAscii': [owner_path_ascii(g['root']) for g in grants],
                    'rootIdentities': roots, 'applicationReady': False,
                    'warning': 'Веб-владелец получит указанный доступ к выбранным каталогам; запись может изменять и удалять файлы. Права ИИ не расширяются. В выбранных каталогах могут находиться секреты; не предоставляй доступ без отдельного согласия владельца. Для проверки точных путей используй видимые и ASCII-поля rootDisplayEscaped, previousRootDisplayEscaped, rootDisplayAscii и previousRootDisplayAscii.',
                    'effects': ['planning only: no settings or service changes',
                                'application unavailable: conflict-safe commit not complete']}
    return {**body, 'plan_sha256': digest(canonical(body))}


def make_reapproval_plan(home):
    """Draft only: propose explicit reapproval, never activate old grants."""
    home = absolute_path(home)
    with open_absolute_dir(home) as root:
        with subdir(root, ['config']) as config:
            raw = private_file(config, 'settings.json')
            grants = validate_settings(parse_json(raw))['fileAccess']
    legacy = [i for i, item in enumerate(grants) if 'identity' not in item]
    if not legacy:
        deny('LEGACY_GRANT_REAPPROVAL_NOT_REQUIRED')
    plan = make_plan(home, [{'root': item['root'], 'mode': item['mode']} for item in grants])
    if plan['settingsSha256'] != digest(raw) or plan['previousGrants'] != grants:
        deny('FILE_GRANTS_PLAN_STALE')
    if len(grants) != len(plan['rootIdentities']):
        deny('FILE_GRANTS_PLAN_STALE')
    for item, actual in zip(grants, plan['rootIdentities']):
        if 'identity' in item and item['identity'] != actual:
            deny('FILE_GRANT_ROOT_CHANGED')
    body = {k: v for k, v in plan.items() if k != 'plan_sha256'}
    body.update({'kind':'legacy-grant-reapproval-draft', 'legacyIndexes':legacy,
                 'reapprovalWarning':'Старые разрешения не подтверждают текущую идентичность каталогов. План не возобновляет доступ; требуется отдельное согласие владельца и безопасное применение.'})
    return {**body, 'plan_sha256':digest(canonical(body))}


def apply(plan, confirmation, *, acknowledged_secret_risk=False):
    # FAIL CLOSED: a non-cooperating writer can change settings after the final
    # read and before os.replace. Do not enable until exact atomic update or a
    # confirmed conflict-safe recovery protocol is implemented and reviewed.
    deny('GRANT_APPLICATION_NOT_READY')


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'FILE_GRANTS_ARGUMENTS_INVALID\n')


def main():
    parser = SafeArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('plan'); p.add_argument('--home', required=True)
    p.add_argument('--grant', action='append', default=[], metavar='MODE:/ABSOLUTE/PATH')
    reapproval = sub.add_parser('reapproval-plan'); reapproval.add_argument('--home', required=True)
    a = sub.add_parser('apply'); a.add_argument('--plan-file', required=True); a.add_argument('--confirm', required=True); a.add_argument('--accept-secrets-risk', action='store_true', help='Отдельно подтверждаю риск доступа к секретам и изменения файлов')
    args = parser.parse_args()
    try:
        if args.command == 'plan':
            grants = []
            for entry in args.grant:
                mode, sep, root = entry.partition(':')
                if not sep:
                    deny('INVALID_FILE_GRANTS')
                grants.append({'root': root, 'mode': mode})
            result = make_plan(args.home, grants)
        elif args.command == 'reapproval-plan':
            result = make_reapproval_plan(args.home)
        else:
            parent, name = os.path.split(absolute_path(args.plan_file))
            with open_absolute_dir(parent) as fd:
                plan = parse_json(read_file(fd, name), 'INVALID_PLAN')
            result = apply(plan, args.confirm, acknowledged_secret_risk=args.accept_secrets_risk)
        print(safe_plan_json(result))
        return 0
    except (InstallError, OSError, ValueError, KeyError, TypeError):
        print('FILE_GRANTS_OPERATION_FAILED', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
