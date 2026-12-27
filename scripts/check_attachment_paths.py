#!/usr/bin/env python3
"""Read-only point-in-time comparison of existing attachment directories.

This is not an authorization, a race-proof lease, or permission to edit a host.
It neither creates directories nor tests transfer, rights, or runtime lifecycles.
"""
import argparse
import json
import os
import re
import stat
import sys

sys.dont_write_bytecode = True
from install import InstallError, open_absolute_dir


def check(web_path, host_path):
    """Compare opened directories, then check their names again; never write."""
    with open_absolute_dir(web_path) as web, open_absolute_dir(host_path) as host:
        a, b = os.fstat(web), os.fstat(host)
        if not stat.S_ISDIR(a.st_mode) or not stat.S_ISDIR(b.st_mode):
            raise InstallError('ATTACHMENT_DIRECTORY_UNSAFE')
        if a.st_uid != os.getuid() or b.st_uid != os.getuid():
            raise InstallError('ATTACHMENT_OWNER_MISMATCH')
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
            raise InstallError('ATTACHMENT_DIRECTORY_MISMATCH')
        with open_absolute_dir(web_path) as web_again, open_absolute_dir(host_path) as host_again:
            values = [os.fstat(fd) for fd in (web, host, web_again, host_again)]
            if any((s.st_dev, s.st_ino, s.st_uid) != (a.st_dev, a.st_ino, a.st_uid) for s in values):
                raise InstallError('ATTACHMENT_DIRECTORY_CHANGED')
        return {'matchesAtCheck': True, 'continuousGuarantee': False,
                'scope': 'existing-directory-identity-only',
                'warning': 'Не подтверждает будущую неизменность, права, передачу файлов или разрешение на установку.'}


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'ATTACHMENT_CHECK_ARGUMENTS_INVALID\n')


def main():
    parser = SafeParser(description=__doc__)
    parser.add_argument('--web-directory', required=True)
    parser.add_argument('--host-directory', required=True)
    args = parser.parse_args()
    try:
        result = check(args.web_directory, args.host_directory)
    except (InstallError, OSError) as exc:
        # Do not reveal pathnames or untrusted exception text in logs.
        code = str(exc) if isinstance(exc, InstallError) and re.fullmatch(r'[A-Z][A-Z0-9_]{1,80}', str(exc)) else 'ATTACHMENT_CHECK_REFUSED'
        print(json.dumps({'matchesAtCheck': False, 'error': code}))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
