#!/usr/bin/env python3
"""Plan and apply an owner-approved local branding overlay. No host deployment."""

import argparse
import base64
import binascii
from contextlib import contextmanager
import fcntl
import json
import os
import re
import stat
import sys
import uuid
import zlib

# Even a direct CLI invocation must leave the manifest-bound release unchanged.
sys.dont_write_bytecode = True
import configure
from install import (InstallError, absolute_path, canonical, digest, fail,
                     open_absolute_dir, parse_json, read_file, rename_new_directory,
                     subdir, validate_settings, validate_text)

NAME = 'branding.json'
PLAN_KIND = 'branding-plan-v1'
PNG_LIMIT = 256 * 1024
MAX_BRANDING_RECORD = 384 * 1024
HEX = re.compile(r'[a-f0-9]{64}')
FIELDS = ('agentName', 'ownerName', 'emblem')


def safe_path(path):
    value = absolute_path(path)
    if re.search(r'[\x00-\x1f\x7f]', value):
        fail('BRANDING_PATH_INVALID')
    return value


def identity(fd):
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        fail('BRANDING_DIRECTORY_UNSAFE')
    return [st.st_dev, st.st_ino]


@contextmanager
def private_dirs(home):
    with open_absolute_dir(home) as location, subdir(location, ['config']) as config:
        yield config, dict(home=identity(location), config=identity(config))


def confirm_visible(home, expected):
    with private_dirs(home) as (_, visible):
        if visible != expected:
            fail('BRANDING_PLAN_STALE')


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)


def private_read(fd, name, limit=1024 * 1024, *, optional=False):
    try:
        first = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        if optional:
            return None
        raise
    data = read_file(fd, name, limit=limit, private=True)
    if stamp(first) != stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)):
        fail('BRANDING_SOURCE_CHANGED')
    return data


def text_values(row):
    return {name: validate_text(row.get(name), name.upper(), 256 if name == 'emblem' else 80,
                                emblem=name == 'emblem') for name in FIELDS}


def retained_png(data):
    # Existing overlay and original private emblem are already pinned bytes.
    # Apply the same bounded 8-bit/1024px PNG subset as the runtime.
    if len(data) < 45 or len(data) > PNG_LIMIT or data[:8] != b'\x89PNG\r\n\x1a\n':
        fail('EMBLEM_PNG_INVALID')
    cursor, header, compressed, ended = 8, None, [], False
    while cursor + 12 <= len(data):
        n = int.from_bytes(data[cursor:cursor + 4], 'big')
        tag = data[cursor + 4:cursor + 8]
        end = cursor + 12 + n
        if n > PNG_LIMIT or end > len(data) or not re.fullmatch(rb'[A-Za-z]{4}', tag):
            fail('EMBLEM_PNG_INVALID')
        payload = data[cursor + 8:end - 4]
        if binascii.crc32(tag + payload) != int.from_bytes(data[end - 4:end], 'big'):
            fail('EMBLEM_PNG_INVALID')
        if header is None:
            if tag != b'IHDR' or n != 13:
                fail('EMBLEM_PNG_INVALID')
            width = int.from_bytes(payload[:4], 'big')
            height = int.from_bytes(payload[4:8], 'big')
            channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(payload[9])
            if not (1 <= width <= 1024 and 1 <= height <= 1024 and payload[8] == 8
                    and channels and payload[10:] == b'\x00\x00\x00'):
                fail('EMBLEM_PNG_FORMAT_UNSUPPORTED')
            header = width, height, channels
        elif tag == b'IHDR':
            fail('EMBLEM_PNG_INVALID')
        if tag == b'IDAT' and payload:
            compressed.append(payload)
        cursor = end
        if tag == b'IEND':
            if n or cursor != len(data):
                fail('EMBLEM_PNG_INVALID')
            ended = True
            break
    if not ended or not compressed or header is None:
        fail('EMBLEM_PNG_INVALID')
    width, height, channels = header
    stride = width * channels + 1
    try:
        decoder = zlib.decompressobj()
        pixels = decoder.decompress(b''.join(compressed), stride * height + 1)
    except zlib.error:
        fail('EMBLEM_PNG_INVALID')
    if (len(pixels) != stride * height or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail or any(pixels[y * stride] > 4 for y in range(height))):
        fail('EMBLEM_PNG_INVALID')
    return data


def stored_branding(raw):
    data = parse_json(raw, 'BRANDING_OVERLAY_INVALID')
    if (not isinstance(data, dict) or set(data) != {'schema', *FIELDS, 'emblemPng'}
            or type(data['schema']) is not int or data['schema'] != 1):
        fail('BRANDING_OVERLAY_INVALID')
    values = text_values(data)
    text = data['emblemPng']
    if values['emblem'] != '@image':
        if text is not None:
            fail('BRANDING_OVERLAY_INVALID')
        return values, None
    if not isinstance(text, str) or len(text) > 4 * ((PNG_LIMIT + 2) // 3):
        fail('BRANDING_OVERLAY_INVALID')
    try:
        image = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        fail('BRANDING_OVERLAY_INVALID')
    if base64.b64encode(image).decode('ascii') != text:
        fail('BRANDING_OVERLAY_INVALID')
    return values, retained_png(image)


def supplied_png(path):
    # The managed profile ships configure_independent under configure.py;
    # the standard profile ships the equivalent original image_bytes helper.
    read_png = getattr(configure, 'png_bytes', None) or configure.image_bytes
    return retained_png(read_png(path))


def requested(changes):
    if (not isinstance(changes, dict) or set(changes) - {*FIELDS, 'emblemPngSource'}
            or 'emblem' in changes and 'emblemPngSource' in changes):
        fail('BRANDING_CHANGE_INVALID')
    normalized = {}
    for key, value in changes.items():
        if not isinstance(value, str):
            fail('BRANDING_CHANGE_INVALID')
        if key == 'emblemPngSource':
            normalized[key] = safe_path(value)
        else:
            if key == 'emblem' and value == '@image':
                fail('EMBLEM_SOURCE_REQUIRED')
            normalized[key] = validate_text(value, key.upper(), 256 if key == 'emblem' else 80,
                                            emblem=key == 'emblem')
    return normalized


def snapshot(home, cfg, dirs, changes):
    changes = requested(changes)
    original = private_read(cfg, 'settings.json')
    settings = validate_settings(parse_json(original, 'BRANDING_SETTINGS_INVALID'))
    overlay = private_read(cfg, NAME, MAX_BRANDING_RECORD, optional=True)
    legacy = None
    if overlay is None:
        values = text_values(settings)
        if values['emblem'] == '@image':
            legacy = retained_png(private_read(cfg, 'emblem.png', PNG_LIMIT))
        image = legacy
    else:
        values, image = stored_branding(overlay)
    desired = dict(values, **{k: changes[k] for k in FIELDS if k in changes})
    chosen_image = image
    if 'emblemPngSource' in changes:
        desired['emblem'], chosen_image = '@image', supplied_png(changes['emblemPngSource'])
    elif 'emblem' in changes:
        chosen_image = None
    encoded = base64.b64encode(chosen_image).decode('ascii') if chosen_image is not None else None
    data = canonical(dict(schema=1, **desired, emblemPng=encoded))
    fields = dict(schema=1, kind=PLAN_KIND, home=home, changes=changes,
                  expected=dict(**dirs, settingsSha256=digest(original),
                                overlaySha256=digest(overlay) if overlay is not None else None,
                                legacyEmblemSha256=digest(legacy) if legacy is not None else None),
                  branding=dict(**desired, emblemPngSha256=digest(chosen_image) if chosen_image is not None else None),
                  afterSha256=digest(data), changed=values != desired or image != chosen_image)
    return dict(**fields, plan_sha256=digest(canonical(fields))), data


def make_plan(home, changes):
    home = safe_path(home)
    with private_dirs(home) as (cfg, dirs):
        plan, _ = snapshot(home, cfg, dirs, changes)
        confirm_visible(home, dirs)
        return plan


def write_stage(file, data):
    os.fchmod(file, 0o600)
    left = memoryview(data)
    while left:
        count = os.write(file, left)
        if count <= 0:
            fail('BRANDING_WRITE_FAILED')
        left = left[count:]
    os.fsync(file)


def cleanup_stage(cfg, name, file):
    try:
        visible = os.stat(name, dir_fd=cfg, follow_symlinks=False)
        pinned = os.fstat(file)
        if (pinned.st_dev, pinned.st_ino) == (visible.st_dev, visible.st_ino):
            os.unlink(name, dir_fd=cfg)
    except OSError:
        # Never try another name, remove a replaced stage, or claim success.
        pass


def apply(plan, confirm):
    if (not isinstance(plan, dict) or not isinstance(confirm, str) or not HEX.fullmatch(confirm)
            or plan.get('plan_sha256') != confirm):
        fail('BRANDING_CONFIRMATION_REQUIRED')
    body = {k: v for k, v in plan.items() if k != 'plan_sha256'}
    if digest(canonical(body)) != confirm or body.get('kind') != PLAN_KIND:
        fail('BRANDING_PLAN_INVALID')
    home = safe_path(body.get('home'))
    with private_dirs(home) as (cfg, dirs):
        try:
            fcntl.flock(cfg, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail('BRANDING_BUSY')

        def recheck():
            observed, data = snapshot(home, cfg, dirs, body.get('changes'))
            if canonical(observed) != canonical(plan):
                fail('BRANDING_PLAN_STALE')
            confirm_visible(home, dirs)
            return data

        raw = recheck()
        if not plan['changed']:
            return {'ok': True, 'changed': False, 'plan_sha256': confirm}
        name = '.branding-' + uuid.uuid4().hex + '.tmp'
        stage = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
                        | os.O_CLOEXEC, 0o600, dir_fd=cfg)
        try:
            write_stage(stage, raw)
            written = stamp(os.fstat(stage))
            recheck()
            if (stamp(os.fstat(stage)) != written
                    or stamp(os.stat(name, dir_fd=cfg, follow_symlinks=False)) != written):
                fail('BRANDING_STAGE_CHANGED')
            # Flock serializes cooperating CLI processes only. In particular,
            # replacement of an existing overlay is not CAS against the same UID.
            if plan['expected']['overlaySha256'] is None:
                try:
                    rename_new_directory(cfg, name, NAME)  # renameat2(NOREPLACE), also for files
                except InstallError as exc:
                    fail({'RELEASE_DESTINATION_CONFLICT': 'BRANDING_PLAN_STALE',
                          'ATOMIC_DIRECTORY_CREATE_UNAVAILABLE': 'BRANDING_ATOMIC_CREATE_UNAVAILABLE'
                          }.get(str(exc), 'BRANDING_OUTCOME_UNKNOWN'))
            else:
                try:
                    os.replace(name, NAME, src_dir_fd=cfg, dst_dir_fd=cfg)
                except OSError:
                    fail('BRANDING_OUTCOME_UNKNOWN')
            try:
                os.fsync(cfg)
                confirm_visible(home, dirs)
                if private_read(cfg, NAME, MAX_BRANDING_RECORD) != raw:
                    fail('BRANDING_OUTCOME_UNKNOWN')
            except (InstallError, OSError):
                fail('BRANDING_OUTCOME_UNKNOWN')
            return {'ok': True, 'changed': True, 'plan_sha256': confirm}
        finally:
            cleanup_stage(cfg, name, stage)
            os.close(stage)


class SafeParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, 'BRANDING_ARGUMENTS_INVALID\n')


def main(argv=None):
    cli = SafeParser(description=__doc__)
    mode = cli.add_subparsers(dest='command', required=True)
    planning = mode.add_parser('plan')
    planning.add_argument('--home', required=True)
    planning.add_argument('--agent-name', dest='agentName')
    planning.add_argument('--owner-name', dest='ownerName')
    emblem = planning.add_mutually_exclusive_group()
    emblem.add_argument('--emblem')
    emblem.add_argument('--emblem-png', dest='emblemPngSource')
    applying = mode.add_parser('apply')
    applying.add_argument('--plan', required=True)
    applying.add_argument('--confirm', required=True)
    args = cli.parse_args(argv)
    try:
        if args.command == 'plan':
            changes = {k: getattr(args, k) for k in (*FIELDS, 'emblemPngSource') if getattr(args, k) is not None}
            result = make_plan(args.home, changes)
        else:
            parent, name = os.path.split(safe_path(args.plan))
            with open_absolute_dir(parent) as fd:
                saved = parse_json(private_read(fd, name), 'BRANDING_PLAN_INVALID')
            result = apply(saved, args.confirm)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (InstallError, OSError, TypeError, ValueError, UnicodeError) as exc:
        code = str(exc) if isinstance(exc, InstallError) and re.fullmatch(r'[A-Z0-9_]+', str(exc)) else 'BRANDING_REFUSED'
        print(json.dumps({'error': code}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
