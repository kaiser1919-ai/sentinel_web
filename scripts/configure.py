#!/usr/bin/env python3
"""Configuration planning for managed-host. Standalone apply is disabled.

Only a trusted host can authorize first setup via ManagedInstall. Fixture
entry points are not deployment procedures. Never print credentials.
"""
import binascii
import ctypes
import errno
import argparse
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
import unicodedata
import urllib.parse
import urllib.request
import warnings
import zlib
# Installed package files are checked against an exact manifest.
sys.dont_write_bytecode = True
from origin_validation import check_runtime_origin, OriginRuntimeUnavailable
from install import (InstallError, LAYOUT, absolute_path, canonical,
                     digest, open_absolute_dir, parse_json, read_file, subdir,
                     validate_settings)

FEATURES = ('conversations', 'turns', 'approvals', 'files', 'attachments',
            'controls', 'models', 'voice', 'steering', 'oauth', 'restart', 'reserve')
PENDING = '.configure-pending.json'
COMPLETE = '.configure-complete.json'
COMMIT_KIND = 'configuration-commit-v1'
COMMIT_HASHES = ('planSha256', 'settingsSha256', 'authSha256',
                 'connectionSha256', 'tokenSha256')


def reject(code):
    raise InstallError(code)


def identity(fd):
    st = os.fstat(fd)
    return [st.st_dev, st.st_ino]


def private_file(directory, name, *, optional=False, limit=1048576):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        if optional:
            return None
        reject('PRIVATE_CONFIG_UNAVAILABLE')
    except OSError:
        reject('PRIVATE_CONFIG_UNSAFE')
    try:
        a = os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_nlink != 1 or a.st_uid != os.getuid() or a.st_mode & 0o077 or a.st_size > limit:
            reject('PRIVATE_CONFIG_UNSAFE')
        chunks, total = [], 0
        while True:
            data = os.read(fd, min(65536, limit + 1 - total))
            if not data:
                break
            total += len(data)
            if total > limit:
                reject('PRIVATE_CONFIG_UNSAFE')
            chunks.append(data)
        b = os.fstat(fd)
        if (a.st_dev, a.st_ino, a.st_mode, a.st_uid, a.st_nlink, a.st_size, a.st_mtime_ns, a.st_ctime_ns) != (b.st_dev, b.st_ino, b.st_mode, b.st_uid, b.st_nlink, b.st_size, b.st_mtime_ns, b.st_ctime_ns) or total != a.st_size:
            reject('PRIVATE_CONFIG_CHANGED')
        return b''.join(chunks)
    finally:
        os.close(fd)


def checked_token(path):
    parent, name = os.path.split(absolute_path(path))
    with open_absolute_dir(parent) as directory:
        data = private_file(directory, name, limit=256).strip()
    if not re.fullmatch(rb'[a-f0-9]{64}', data):
        reject('GATEWAY_TOKEN_INVALID')
    return data


def canonical_numeric_host(host):
    # WHATWG treats hosts ending in a numeric label as IPv4 candidates.
    # Reject noncanonical aliases instead of silently changing an approved origin.
    labels=host.split('.')
    last=labels[-2] if labels[-1]=='' and len(labels)>1 else labels[-1]
    if not re.fullmatch(r'(?:[0-9]+|0[xX][0-9a-fA-F]*)',last):return True
    try:return str(ipaddress.IPv4Address(host))==host
    except ValueError:return False

def canonical_ipv6(host):
    # WHATWG URL uses hexadecimal IPv6, including IPv4-mapped addresses.
    if '%' in host:raise ValueError('zone identifier not supported')
    value=int(ipaddress.IPv6Address(host))
    words=[format((value >> shift)&0xffff,'x') for shift in range(112,-1,-16)]
    best_start,best_len,start=0,0,0
    while start<len(words):
        if words[start]!='0':start+=1;continue
        end=start
        while end<len(words) and words[end]=='0':end+=1
        if end-start>best_len:best_start,best_len=start,end-start
        start=end
    if best_len<2:return ':'.join(words)
    return ':'.join(words[:best_start])+'::'+':'.join(words[best_start+best_len:])

def check_connection(value):
    required = {'origin','listenPort','gatewayBase','gatewayTokenPath','development','fontFamily'}
    if not isinstance(value, dict) or set(value) not in (required, required | {'allowInsecureHttp'}):
        reject('CONNECTION_SCHEMA_INVALID')
    allow_insecure = 'allowInsecureHttp' in value
    if allow_insecure and value['allowInsecureHttp'] is not True:
        reject('CONNECTION_SCHEMA_INVALID')
    if any(not isinstance(value[k], str) for k in ('origin','gatewayBase','gatewayTokenPath','fontFamily')) or type(value['development']) is not bool or type(value['listenPort']) is not int or not 1024 <= value['listenPort'] <= 65535:
        reject('CONNECTION_SCHEMA_INVALID')
    try:
        origin = urllib.parse.urlsplit(value['origin'])
        gateway = urllib.parse.urlsplit(value['gatewayBase'])
        op, gp = origin.port, gateway.port
        hostname = (origin.hostname or '').encode('idna').decode('ascii').lower()
    except (ValueError, UnicodeError):
        reject('CONNECTION_INVALID')
    if '%' in hostname:reject('ORIGIN_INVALID')
    if ':' not in hostname and not canonical_numeric_host(hostname):reject('ORIGIN_INVALID')
    if ':' in hostname:
        if '%' in hostname:reject('ORIGIN_INVALID')
        try:hosttext='['+canonical_ipv6(hostname)+']'
        except ValueError:reject('ORIGIN_INVALID')
    else:hosttext=hostname
    default = 443 if origin.scheme == 'https' else 80 if origin.scheme == 'http' else None
    canonical_origin = origin.scheme + '://' + hosttext + (':' + str(op) if op is not None and op != default else '')
    if canonical_origin != value['origin'] or not hostname or origin.username or origin.password or origin.path or origin.query or origin.fragment:
        reject('ORIGIN_INVALID')
    try:valid=check_runtime_origin(value['origin'])
    except OriginRuntimeUnavailable:reject('ORIGIN_RUNTIME_UNAVAILABLE')
    if not valid:reject('ORIGIN_INVALID')
    if allow_insecure and (value['development'] or origin.scheme != 'http'):
        reject('INSECURE_HTTP_MODE_INVALID')
    if value['development']:
        if origin.scheme != 'http' or hostname != '127.0.0.1' or op != value['listenPort']:
            reject('DEVELOPMENT_LOOPBACK_REQUIRED')
    elif origin.scheme != 'https' and not allow_insecure:
        reject('HTTPS_ORIGIN_REQUIRED')
    if gateway.scheme != 'http' or gateway.hostname != '127.0.0.1' or gateway.username or gateway.password or gateway.path or gateway.query or gateway.fragment:
        reject('GATEWAY_LOOPBACK_REQUIRED')
    canonical_gateway='http://127.0.0.1'+((':'+str(gp)) if gp not in (None,80) else '')
    if gp==0 or value['gatewayBase']!=canonical_gateway:
        reject('GATEWAY_LOOPBACK_REQUIRED')
    if value['fontFamily'] not in ('Manrope','Gilroy','system'):
        reject('FONT_CHOICE_INVALID')
    absolute_path(value['gatewayTokenPath'])
    return {'schema': 1, **value}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        reject('GATEWAY_REDIRECT_REJECTED')


def probe(connection, token):
    request = urllib.request.Request(connection['gatewayBase'] + '/v1/web/capabilities',
        headers={'Authorization': 'Bearer ' + token.decode('ascii'), 'Accept': 'application/json'})
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(request, timeout=15) as response:
            if response.headers.get_content_type() != 'application/json':
                reject('GATEWAY_INCOMPATIBLE')
            data = response.read(16385)
            if len(data) > 16384:
                reject('GATEWAY_INCOMPATIBLE')
            result = parse_json(data, 'GATEWAY_INCOMPATIBLE')
    except InstallError:
        raise
    except Exception:
        reject('GATEWAY_PREFLIGHT_FAILED')
    return validate_profile(result)


def validate_profile(result):
    if not isinstance(result, dict) or set(result) != {'profile','features'} or result['profile'] != 'agent-web/1':
        reject('GATEWAY_INCOMPATIBLE')
    f = result['features']
    if not isinstance(f, dict) or set(f) != set(FEATURES) or any(type(x) is not bool for x in f.values()) or not all(f[k] for k in FEATURES[:3]) or f['files'] != f['attachments'] or any(f[k] and not f['controls'] for k in ('oauth','restart','reserve')):
        reject('GATEWAY_INCOMPATIBLE')
    return result


def username(value):
    if not isinstance(value, str) or not value or value != value.strip() or any(unicodedata.category(c).startswith('C') for c in value):
        reject('USERNAME_INVALID')
    if len(value.encode('utf-16-le')) // 2 > 100:
        reject('USERNAME_INVALID')
    return value


def auth_record(value):
    if not isinstance(value, dict) or set(value) != {'username','salt','hash'}:
        reject('AUTH_RECORD_INVALID')
    username(value['username'])
    if not isinstance(value['salt'],str) or not re.fullmatch('[a-f0-9]{48}',value['salt']) or not isinstance(value['hash'],str) or not re.fullmatch('[a-f0-9]{128}',value['hash']):
        reject('AUTH_RECORD_INVALID')
    return value


def prepare_auth_record(name, password, confirmation):
    """Derive a new auth record in memory only; does not persist or authorise apply."""
    username(name)
    if not isinstance(password, str) or password != confirmation:
        reject('PASSWORD_MISMATCH')
    try:
        encoded = password.encode('utf-8')
        units = len(password.encode('utf-16-le')) // 2
    except UnicodeError:
        reject('PASSWORD_INVALID')
    if len(password) < 12 or units > 1024:
        reject('PASSWORD_MINIMUM_12_CHARACTERS')
    salt = os.urandom(24).hex()
    hashed = hashlib.scrypt(encoded, salt=salt.encode('ascii'), n=16384, r=8, p=1, dklen=64).hex()
    return auth_record({'username':name, 'salt':salt, 'hash':hashed})


def commit_markers(directory):
    return tuple(private_file(directory, name, optional=True, limit=2048)
                 for name in (PENDING, COMPLETE))


def validate_commit(pending, complete):
    # Match the canonical marker format consumed by src/config.mjs.
    if pending is None and complete is None:
        return None
    if pending is None or pending != complete:
        reject('FIXTURE_CONFIG_RECOVERY_REQUIRED')
    record = parse_json(pending, 'FIXTURE_CONFIG_RECOVERY_REQUIRED')
    fields = {'schema', 'kind', 'emblemSha256', *COMMIT_HASHES}
    def hex_digest(value):
        return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value)
    if (not isinstance(record, dict) or set(record) != fields or
        type(record['schema']) is not int or record['schema'] != 1 or
        record['kind'] != COMMIT_KIND or not all(hex_digest(record[k]) for k in COMMIT_HASHES) or
        (record['emblemSha256'] is not None and not hex_digest(record['emblemSha256'])) or
        canonical(record) != pending):
        reject('FIXTURE_CONFIG_RECOVERY_REQUIRED')
    return record


def visible_commit_hashes(directory, connection):
    rows = (('settingsSha256', 'settings.json', 1048576),
            ('authSha256', 'auth.json', 1048576),
            ('connectionSha256', 'connection.json', 1048576),
            ('emblemSha256', 'emblem.png', 256 * 1024))
    result = {}
    for key, name, limit in rows:
        raw = private_file(directory, name, optional=True, limit=limit)
        result[key] = digest(raw) if raw is not None else None
    result['tokenSha256'] = digest(checked_token(connection['gatewayTokenPath']))
    return result


def inspect(home):
    with open_absolute_dir(home) as root:
        st = os.fstat(root)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            reject('HOME_NOT_PRIVATE')
        if parse_json(private_file(root,'layout.json')) != LAYOUT:
            reject('INSTALLATION_REQUIRED')
        with subdir(root,['config']) as cfg:
            st = os.fstat(cfg)
            if st.st_uid != os.getuid() or st.st_mode & 0o077:
                reject('PRIVATE_CONFIG_UNSAFE')
            pending, complete = commit_markers(cfg)
            journal = validate_commit(pending, complete)
            raw = private_file(cfg,'settings.json')
            settings = validate_settings(parse_json(raw))
            before = {'homeIdentity': identity(root), 'configIdentity': identity(cfg), 'settings': digest(raw)}
            connection = None
            for name in ('connection.json','auth.json','emblem.png'):
                raw = private_file(cfg,name,optional=True,limit=256*1024 if name == 'emblem.png' else 1048576)
                if raw is not None and name == 'auth.json':
                    auth_record(parse_json(raw))
                if raw is not None and name == 'connection.json':
                    obj = parse_json(raw)
                    if not isinstance(obj,dict) or type(obj.get('schema')) is not int or obj.get('schema') != 1:
                        reject('CONNECTION_SCHEMA_INVALID')
                    connection = check_connection({k:v for k,v in obj.items() if k != 'schema'})
                before[name] = digest(raw) if raw is not None else None
            if journal is None:
                # The runtime can load older configurations, but this experiment
                # does not adopt them or try to finish an unmarked partial setup.
                if before['auth.json'] is not None or before['connection.json'] is not None:
                    reject('FIXTURE_CONFIG_LEGACY_REVIEW')
            elif (connection is None or before['auth.json'] is None or
                  journal['settingsSha256'] != before['settings'] or
                  journal['authSha256'] != before['auth.json'] or
                  journal['connectionSha256'] != before['connection.json'] or
                  journal['emblemSha256'] != before['emblem.png'] or
                  journal['tokenSha256'] != digest(checked_token(connection['gatewayTokenPath']))):
                reject('FIXTURE_CONFIG_RECOVERY_REQUIRED')
            if commit_markers(cfg) != (pending, complete):
                reject('FIXTURE_CONFIG_RECOVERY_REQUIRED')
            before['commitSha256'] = digest(pending) if pending is not None else None
    return settings, before


def png_bytes(path):
    parent, name = os.path.split(absolute_path(path))
    with open_absolute_dir(parent) as directory:
        st = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if st.st_uid != os.getuid():
            reject('EMBLEM_SOURCE_UNSAFE')
        data = read_file(directory, name, 256 * 1024)
    if len(data) < 45 or data[:8] != b'\x89PNG\r\n\x1a\n':
        reject('EMBLEM_PNG_INVALID')
    cursor, header, body, ended = 8, None, [], False
    while cursor + 12 <= len(data):
        size = int.from_bytes(data[cursor:cursor+4], 'big')
        kind = data[cursor+4:cursor+8]
        end = cursor + 12 + size
        if size > 256*1024 or end > len(data) or not re.fullmatch(rb'[A-Za-z]{4}', kind):
            reject('EMBLEM_PNG_INVALID')
        payload = data[cursor+8:cursor+8+size]
        expected_crc = int.from_bytes(data[cursor+8+size:end], 'big')
        if binascii.crc32(kind + payload) & 0xffffffff != expected_crc:
            reject('EMBLEM_PNG_INVALID')
        if header is None:
            if kind != b'IHDR' or size != 13:
                reject('EMBLEM_PNG_INVALID')
            width, height = int.from_bytes(payload[:4], 'big'), int.from_bytes(payload[4:8], 'big')
            channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(payload[9])
            if not 1 <= width <= 1024 or not 1 <= height <= 1024 or payload[8] != 8 or channels is None or payload[10:] != b'\x00\x00\x00':
                reject('EMBLEM_PNG_FORMAT_UNSUPPORTED')
            header = width, height, channels
        elif kind == b'IHDR':
            reject('EMBLEM_PNG_INVALID')
        if kind == b'IDAT' and size:
            body.append(payload)
        cursor = end
        if kind == b'IEND':
            if size or cursor != len(data):
                reject('EMBLEM_PNG_INVALID')
            ended = True
            break
    if not ended or not body or header is None:
        reject('EMBLEM_PNG_INVALID')
    stride = header[0] * header[2] + 1
    expected = stride * header[1]
    try:
        decoder = zlib.decompressobj()
        pixels = decoder.decompress(b''.join(body), expected + 1)
    except zlib.error:
        reject('EMBLEM_PNG_INVALID')
    if len(pixels) != expected or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or any(pixels[row*stride] > 4 for row in range(header[1])):
        reject('EMBLEM_PNG_INVALID')
    return data


def make_plan(home, c, emblem_path=None, *, before_probe=None):
    home = absolute_path(home)
    if not isinstance(c,dict) or ('schema' in c and (type(c['schema']) is not int or c['schema'] != 1)):
        reject('CONNECTION_SCHEMA_INVALID')
    connection = check_connection({k:v for k,v in c.items() if k != 'schema'})
    if before_probe is not None:
        before_probe()
    settings, before = inspect(home)
    image = png_bytes(emblem_path) if emblem_path else None
    if emblem_path and settings['emblem'] != '@image':
        reject('EMBLEM_IMAGE_MARKER_REQUIRED')
    if settings['emblem'] == '@image' and image is None:
        png_bytes(os.path.join(home,'config','emblem.png'))
    if before['commitSha256'] is not None and (
        before['connection.json'] != digest(canonical(connection)) or
        (image is not None and before['emblem.png'] != digest(image))
    ):
        reject('FIXTURE_REPLACE_NOT_READY')
    token = checked_token(connection['gatewayTokenPath'])
    if before_probe is not None:
        before_probe()
    profile = probe(connection, token)
    if checked_token(connection['gatewayTokenPath']) != token:
        reject('GATEWAY_TOKEN_CHANGED')
    body = {'schema': 1, 'applicationReady': False,
            'partialSetupNeedsReview': (before.get('auth.json') is None) != (before.get('connection.json') is None),
            'home': home, 'connection': connection, 'expected': before,
            'tokenSha256': digest(token),
            'profile': profile, 'emblemSource': emblem_path, 'emblemSha256': digest(image) if image else None,
            'effects': (['validate and sync the committed configuration without replacing files']
                if before['commitSha256'] is not None else
                ['write private pending marker before configuration files',
                 'write private connection.json atomically', 'initialize scrypt auth.json',
                 'verify configuration before writing private complete marker',
                 'preserve existing settings and data']),
            'excludedEffects': ['no services, DNS, model requests or agent changes', 'no bot env import or secret output']}
    if connection.get('allowInsecureHttp') is True:
        body['effects'].insert(0, 'WARNING: Public HTTP is unencrypted. Login credentials, session cookies and data may be read or changed in transit. Confirm this exact origin only after explicitly accepting the risk.')
    return {**body, 'plan_sha256': digest(canonical(body))}


def revalidate_plan(plan, confirmation, *, before_probe=None):
    """Read-only preliminary check; never authorizes a write or proves atomicity."""
    if not isinstance(plan, dict) or not isinstance(confirmation, str) or not re.fullmatch(r'[a-f0-9]{64}', confirmation):
        reject('CONFIRMATION_REQUIRED')
    if plan.get('applicationReady') is not False or plan.get('plan_sha256') != confirmation:
        reject('PLAN_CONFIRMATION_MISMATCH')
    try:
        body = {k: v for k, v in plan.items() if k != 'plan_sha256'}
        if digest(canonical(body)) != confirmation:
            reject('PLAN_CONFIRMATION_MISMATCH')
        if make_plan(plan['home'], plan['connection'], plan['emblemSource'],before_probe=before_probe) != plan:
            reject('PLAN_STALE')
    except (KeyError, TypeError, ValueError):
        reject('PLAN_INVALID')


def _fixture_create_only(directory, name, raw):
    """Create without replace for the isolated fixture experiment only."""
    if name not in ('auth.json','connection.json','emblem.png',PENDING,COMPLETE) or not isinstance(raw,bytes):reject('FIXTURE_INPUT_INVALID')
    item=None;linked=False
    try:
        if not hasattr(os,'O_TMPFILE'):reject('FIXTURE_ATOMIC_CREATE_UNAVAILABLE')
        try:item=os.open('.',os.O_RDWR|os.O_TMPFILE|os.O_CLOEXEC,0o600,dir_fd=directory)
        except OSError as exc:
            if exc.errno in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EISDIR,errno.EPERM):reject('FIXTURE_ATOMIC_CREATE_UNAVAILABLE')
            reject('FIXTURE_OUTCOME_UNKNOWN')
        remaining=memoryview(raw)
        while remaining:
            count=os.write(item,remaining)
            if count<=0:reject('FIXTURE_OUTCOME_UNKNOWN')
            remaining=remaining[count:]
        os.fsync(item)
        fn=getattr(ctypes.CDLL(None,use_errno=True),'linkat',None)
        if fn is None:reject('FIXTURE_ATOMIC_CREATE_UNAVAILABLE')
        fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_int];fn.restype=ctypes.c_int
        target=os.fsencode(name)
        result=fn(item,b'',directory,target,0x1000)  # AT_EMPTY_PATH
        if result!=0 and ctypes.get_errno()==errno.ENOENT:
            # Private, pinned directory and our still-open anonymous file.
            result=fn(-100,os.fsencode(f'/proc/self/fd/{item}'),directory,target,0x400)
        if result!=0:
            code=ctypes.get_errno()
            if code==errno.EEXIST:reject('FIXTURE_CONCURRENT_CHANGE')
            if code in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EPERM):reject('FIXTURE_ATOMIC_CREATE_UNAVAILABLE')
            reject('FIXTURE_OUTCOME_UNKNOWN')
        linked=True;os.fsync(directory)
        fields=lambda st:(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        initial=os.fstat(item);visible=os.stat(name,dir_fd=directory,follow_symlinks=False)
        if initial.st_nlink!=1 or fields(initial)!=fields(visible) or private_file(directory,name,limit=len(raw))!=raw:reject('FIXTURE_OUTCOME_UNKNOWN')
        if fields(initial)!=fields(os.fstat(item)) or fields(initial)!=fields(os.stat(name,dir_fd=directory,follow_symlinks=False)):reject('FIXTURE_OUTCOME_UNKNOWN')
    except InstallError:
        if linked:reject('FIXTURE_OUTCOME_UNKNOWN')
        raise
    except OSError:reject('FIXTURE_OUTCOME_UNKNOWN')
    finally:
        if item is not None:os.close(item)


def _fixture_check_lock(root, lock):
    held=os.fstat(lock)
    try: visible=os.stat('.install.lock',dir_fd=root,follow_symlinks=False)
    except OSError: reject('FIXTURE_LOCK_UNSAFE')
    if (not stat.S_ISREG(held.st_mode) or held.st_uid!=os.getuid() or held.st_nlink!=1 or
        held.st_mode&0o077 or held.st_size!=0 or
        (held.st_dev,held.st_ino,held.st_mode,held.st_uid,held.st_nlink,held.st_size)!=
        (visible.st_dev,visible.st_ino,visible.st_mode,visible.st_uid,visible.st_nlink,visible.st_size)):
        reject('FIXTURE_LOCK_UNSAFE')


def apply_fixture_only(plan, confirmation, credentials):
    """Synthetic fixture experiment. Never use for real data or as release apply.

    This intentionally does not change applicationReady or enable CLI/apply.
    Markers detect incomplete publication; this is not multi-file atomicity or
    recovery. An error after a visible write has an unknown outcome.
    """
    return _apply_create_only(plan, confirmation, credentials, fixture=True, before_write=lambda: None)


def _apply_create_only(plan, confirmation, credentials, *, fixture, before_write, before_probe=None):
    """Create-only journal shared by the fixture and the protected host route."""
    revalidate_plan(plan,confirmation,before_probe=before_probe)
    if plan.get('partialSetupNeedsReview'):reject('FIXTURE_PARTIAL_SETUP_REVIEW')
    with open_absolute_dir(plan['home']) as root:
        if identity(root)!=plan['expected']['homeIdentity']:reject('FIXTURE_HOME_CHANGED')
        lock=os.open('.install.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=root)
        try:
            _fixture_check_lock(root,lock)
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:reject('FIXTURE_LOCK_BUSY')
            _fixture_check_lock(root,lock)
            revalidate_plan(plan,confirmation,before_probe=before_probe)
            with subdir(root,['config']) as cfg:
                if identity(cfg)!=plan['expected']['configIdentity']:reject('FIXTURE_CONFIG_CHANGED')
                old_auth=private_file(cfg,'auth.json',optional=True)
                old_connection=private_file(cfg,'connection.json',optional=True)
                old_commit = plan['expected']['commitSha256']
                if old_commit is None and (old_auth is not None or old_connection is not None):
                    reject('FIXTURE_CONFIG_LEGACY_REVIEW')
                desired_connection=canonical(plan['connection'])
                if old_connection is not None and old_connection!=desired_connection:reject('FIXTURE_REPLACE_NOT_READY')
                if old_auth is None and (not isinstance(credentials,(tuple,list)) or len(credentials)!=3):
                    reject('FIXTURE_CREDENTIALS_REQUIRED')
                new_auth=canonical(prepare_auth_record(*credentials)) if old_auth is None else None
                if old_auth is not None:auth_record(parse_json(old_auth))
                image=None
                if plan.get('emblemSource'):
                    image=png_bytes(plan['emblemSource'])
                    if digest(image)!=plan['emblemSha256']:reject('FIXTURE_IMAGE_CHANGED')
                    existing_image=private_file(cfg,'emblem.png',optional=True)
                    if existing_image is not None and existing_image!=image:reject('FIXTURE_REPLACE_NOT_READY')
                    if existing_image is not None:image=None
                revalidate_plan(plan,confirmation,before_probe=before_probe)
                _fixture_check_lock(root,lock)
                committed=False
                expected_image=plan['emblemSha256'] if plan.get('emblemSource') else plan['expected']['emblem.png']
                expected_hashes = {
                    'settingsSha256': plan['expected']['settings'],
                    'authSha256': digest(new_auth if new_auth is not None else old_auth),
                    'connectionSha256': digest(desired_connection),
                    'emblemSha256': expected_image,
                    'tokenSha256': plan['tokenSha256'],
                }
                if old_commit is not None and (new_auth is not None or old_connection is None or image is not None):
                    reject('FIXTURE_REPLACE_NOT_READY')
                new_marker=canonical({'schema':1, 'kind':COMMIT_KIND, 'planSha256':confirmation,
                                      **expected_hashes})
                def check_private_dirs():
                    for fd,expected in ((root,plan['expected']['homeIdentity']),
                                        (cfg,plan['expected']['configIdentity'])):
                        st=os.fstat(fd)
                        if identity(fd)!=expected or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:
                            reject('FIXTURE_DIRECTORY_UNSAFE')
                def check_visible_dirs():
                    # Check the names still select the pinned root/config.
                    # This narrows, but cannot eliminate, the race after this check.
                    with open_absolute_dir(plan['home']) as visible_root:
                        st=os.fstat(visible_root)
                        if identity(visible_root)!=plan['expected']['homeIdentity'] or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:reject('FIXTURE_OUTCOME_UNKNOWN')
                        with subdir(visible_root,['config']) as visible_cfg:
                            st=os.fstat(visible_cfg)
                            if identity(visible_cfg)!=plan['expected']['configIdentity'] or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:reject('FIXTURE_OUTCOME_UNKNOWN')
                try:
                    check_private_dirs()
                    before_write()
                    pending, complete = commit_markers(cfg)
                    if old_commit is None:
                        if pending is not None or complete is not None:
                            reject('FIXTURE_CONFIG_RECOVERY_REQUIRED')
                        _fixture_create_only(cfg,PENDING,new_marker);committed=True
                        check_private_dirs()
                        if image is not None:_fixture_create_only(cfg,'emblem.png',image)
                        check_private_dirs()
                        if new_auth is not None:_fixture_create_only(cfg,'auth.json',new_auth)
                        check_private_dirs()
                        if old_connection is None:_fixture_create_only(cfg,'connection.json',desired_connection)
                    elif (pending is None or pending != complete or digest(pending) != old_commit):
                        reject('FIXTURE_CONFIG_RECOVERY_REQUIRED')
                    before_write()
                    check_private_dirs()
                    _fixture_check_lock(root,lock)
                    if visible_commit_hashes(cfg, plan['connection']) != expected_hashes:
                        reject('FIXTURE_OUTCOME_UNKNOWN')
                    if plan.get('emblemSource') and digest(png_bytes(plan['emblemSource']))!=expected_image:
                        reject('FIXTURE_OUTCOME_UNKNOWN')
                    check_visible_dirs()
                    if old_commit is None:
                        if commit_markers(cfg) != (new_marker, None):
                            reject('FIXTURE_OUTCOME_UNKNOWN')
                        _fixture_create_only(cfg,COMPLETE,new_marker)
                        _fixture_check_lock(root,lock)
                        check_private_dirs()
                        check_visible_dirs()
                        if (commit_markers(cfg) != (new_marker, new_marker) or
                            visible_commit_hashes(cfg, plan['connection']) != expected_hashes):
                            reject('FIXTURE_OUTCOME_UNKNOWN')
                    elif commit_markers(cfg) != (pending, complete):
                        reject('FIXTURE_CONFIG_RECOVERY_REQUIRED')
                    if not fixture:
                        # The complete marker may be visible after an uncertain ACK.
                        # Synchronize it and all files it refers to before claiming success.
                        names = (PENDING,COMPLETE,'settings.json','auth.json','connection.json')
                        if expected_image is not None:
                            names += ('emblem.png',)
                        for name in names:
                            child = os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=cfg)
                            try:
                                entry = os.fstat(child)
                                if (not stat.S_ISREG(entry.st_mode) or entry.st_uid != os.getuid()
                                        or entry.st_mode & 0o077 or entry.st_nlink != 1):
                                    reject('FIXTURE_OUTCOME_UNKNOWN')
                                os.fsync(child)
                            finally:
                                os.close(child)
                        os.fsync(cfg)
                        os.fsync(root)
                        before_write()
                        _fixture_check_lock(root,lock)
                        check_visible_dirs()
                        marker = new_marker if old_commit is None else pending
                        if (commit_markers(cfg) != (marker,marker) or
                                visible_commit_hashes(cfg,plan['connection']) != expected_hashes):
                            reject('FIXTURE_OUTCOME_UNKNOWN')
                except Exception:
                    if committed:reject('FIXTURE_OUTCOME_UNKNOWN')
                    raise
                return {'configured':True,'authPreserved':old_auth is not None,'fixtureOnly':fixture}
        finally:os.close(lock)

def apply(plan, confirm, credentials=None):
    # Fail closed until all compatibility/security and PNG tests are complete.
    reject('INDEPENDENT_CONFIGURATION_NOT_READY')


class _SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'CONFIGURATION_ARGUMENTS_INVALID\n')


def private_plan(path):
    parent, name = os.path.split(absolute_path(path))
    with open_absolute_dir(parent) as directory:
        return parse_json(private_file(directory, name), 'PLAN_INVALID')


def local_credentials():
    if not sys.stdin.isatty():
        reject('CONFIGURATION_TERMINAL_REQUIRED')
    try:
        with warnings.catch_warnings():
            # getpass can fall back to an echoing stream. Stop before it reads.
            warnings.simplefilter('error', getpass.GetPassWarning)
            return tuple(getpass.getpass(prompt) for prompt in ('Login: ', 'Password: ', 'Repeat password: '))
    except (getpass.GetPassWarning, OSError, EOFError):
        reject('CONFIGURATION_TERMINAL_REQUIRED')
    except KeyboardInterrupt:
        reject('CONFIGURATION_CANCELLED')


def main(argv=None, *, fixture_apply=None):
    """CLI layout for local planning; a test harness alone can supply an executor."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0].startswith('--') and argv[0] != '--help':
        argv.insert(0, 'plan')  # initial experimental planner invocation
    parser = _SafeParser(description='Experimental configuration planning; real apply is disabled.')
    commands = parser.add_subparsers(dest='command', required=True)
    planning = commands.add_parser('plan')
    planning.add_argument('--home', required=True)
    planning.add_argument('--origin', required=True)
    planning.add_argument('--listen-port', required=True, type=int)
    planning.add_argument('--gateway-base', required=True)
    planning.add_argument('--token-file', required=True)
    planning.add_argument('--development', action='store_true')
    planning.add_argument('--accept-insecure-http', action='store_true',
                          help='Allow a public HTTP origin only after explicit owner acceptance of the unencrypted login and session risk.')
    planning.add_argument('--font-family', choices=('Manrope', 'Gilroy', 'system'), default='Manrope')
    planning.add_argument('--emblem-png')
    applying = commands.add_parser('apply')
    applying.add_argument('--plan', required=True)
    applying.add_argument('--confirm', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'plan':
            connection = {'origin':args.origin, 'listenPort':args.listen_port,
                          'gatewayBase':args.gateway_base, 'gatewayTokenPath':args.token_file,
                          'development':args.development, 'fontFamily':args.font_family}
            if args.accept_insecure_http:
                connection['allowInsecureHttp'] = True
            result = make_plan(args.home, connection, args.emblem_png)
        else:
            if fixture_apply is None:
                reject('INDEPENDENT_CONFIGURATION_NOT_READY')
            plan = private_plan(args.plan)
            revalidate_plan(plan, args.confirm)
            credentials = local_credentials() if plan['expected']['auth.json'] is None else None
            result = fixture_apply(plan, args.confirm, credentials)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (InstallError, OSError, KeyError, TypeError, ValueError) as exc:
        code = str(exc) if isinstance(exc, InstallError) and re.fullmatch(r'[A-Z][A-Z0-9_]{1,80}', str(exc)) else 'CONFIGURATION_REFUSED'
        print(json.dumps({'error':code}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
