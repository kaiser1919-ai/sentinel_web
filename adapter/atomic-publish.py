#!/usr/bin/env python3
"""Host-only fd-relative, no-replace publication; never removes a named entry."""
import ctypes
import errno
import os
import re
import stat
import sys

NAME = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}(?:\.[a-zA-Z0-9]{1,12})?$')
MAX_BYTES = 512 * 1024 * 1024


def publish(directory, name, data):
    if not NAME.fullmatch(name) or not stat.S_ISDIR(os.fstat(directory).st_mode) or len(data) > MAX_BYTES:
        return 'INVALID'
    fd = None
    try:
        if not hasattr(os, 'O_TMPFILE'):
            return 'UNAVAILABLE'
        try:
            fd = os.open('.', os.O_WRONLY | os.O_TMPFILE | os.O_CLOEXEC, 0o600, dir_fd=directory)
        except OSError as exc:
            if exc.errno in (errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL, errno.EISDIR, errno.EPERM):
                return 'UNAVAILABLE'
            return 'UNKNOWN'
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                return 'UNKNOWN'
            view = view[count:]
        os.fsync(fd)
        libc = ctypes.CDLL(None, use_errno=True)
        link = getattr(libc, 'linkat', None)
        if link is None:
            return 'UNAVAILABLE'
        link.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        link.restype = ctypes.c_int
        target = os.fsencode(name)
        result = link(fd, b'', directory, target, 0x1000)  # AT_EMPTY_PATH
        if result != 0 and ctypes.get_errno() == errno.ENOENT:
            # Follow our still-open O_TMPFILE on unprivileged Linux.
            result = link(-100, os.fsencode(f'/proc/self/fd/{fd}'), directory, target, 0x400)
        if result != 0:
            e = ctypes.get_errno()
            if e == errno.EEXIST:
                return 'EXISTS'
            if e in (errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL, errno.EPERM):
                return 'UNAVAILABLE'
            return 'UNKNOWN'
        os.fsync(directory)
        return 'CREATED'
    except (OSError, ValueError, OverflowError):
        return 'UNKNOWN'
    finally:
        if fd is not None:
            os.close(fd)


def main():
    try:
        if len(sys.argv) != 3 or not sys.argv[2].isdigit():
            print('INVALID'); return
        size = int(sys.argv[2])
        if size > MAX_BYTES:
            print('INVALID'); return
        data = sys.stdin.buffer.read(size)
        if len(data) != size:
            print('INVALID'); return
        print(publish(3, sys.argv[1], data))
    except Exception:
        print('UNKNOWN')


if __name__ == '__main__':
    main()
