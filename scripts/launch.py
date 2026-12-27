#!/usr/bin/env python3
"""Run the active, integrity-checked local release in foreground, without supervision.

The installer and launcher must come from a trusted source. Integrity is not
publisher authentication. The owner is responsible for process lifecycle and for
restarting after an update/rollback; no daemon or service is changed here.
"""
import argparse
import fcntl
import os
import shutil
import sys
# Preserve the manifest-bound release tree when loading the local installer.
sys.dont_write_bytecode = True
from install import (InstallError, absolute_path, open_absolute_dir, snapshot_fd,
                     subdir, inspect_bundle, reconcile_completed_initial, fail)


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'LAUNCH_ARGUMENTS_INVALID\n')


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument('--home', required=True, help='Owner-selected private install directory')
    args = parser.parse_args()
    try:
        home = absolute_path(args.home)
        node = shutil.which('node')
        if not node:
            fail('NODE_UNAVAILABLE')
        with open_absolute_dir(home) as root:
            lock = os.open('.install.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root)
            try:
                fcntl.flock(lock, fcntl.LOCK_SH)
                snapshot, _ = snapshot_fd(root)
                active = snapshot['state']['active']
                if not active:
                    fail('NO_ACTIVE_RELEASE')
                # Unjournaled legacy state cannot distinguish a confirmed install
                # from an older commit with an unknown outcome. Preserve it for
                # explicit review rather than executing it as if verified.
                if not snapshot.get('initial_journal_sha256'):
                    fail('LEGACY_INSTALL_REVIEW_REQUIRED')
                # Completion may have been visible after an uncertain fsync.
                # Revalidate and synchronize it before executing any app code.
                reconcile_completed_initial(root, home)
                with subdir(root, ['releases', active]) as release:
                    info, _ = inspect_bundle(release)
                    if info['bundle_sha256'] != active:
                        fail('INSTALLED_RELEASE_CHANGED')
                    # inspect_bundle validates the full manifest; require a real entrypoint.
                    # The exact payload is still subject to the separate release/provenance gates.
                    # Use the manifest already covered by inspect_bundle's digest;
                    # a second read could refer to changed bytes.
                    manifest = info['manifest']
                    if 'src/main.mjs' not in manifest['files'] or 'package.json' not in manifest['files']:
                        fail('APP_PAYLOAD_MISSING')
                # The web process has no reason to inherit bot/API credentials,
                # agent sockets, Python import overrides or Node preload hooks.
                # Keep only basic execution/locale settings; explicit product
                # configuration is passed separately below.
                env = {key: os.environ[key] for key in ('PATH', 'LANG', 'LC_ALL', 'TZ') if key in os.environ}
                env['AGENT_WEB_HOME'] = home
                # Always replace inherited values with the verified manifest version.
                env['AGENT_WEB_RELEASE_VERSION'] = manifest['version']
                # Do not inherit a claimed health identity from an unrelated process.
                env.pop('AGENT_WEB_RELEASE_SHA', None)
                env.pop('AGENT_WEB_HEALTH_NONCE', None)
                os.execve(node, [node, os.path.join(home, 'releases', active, 'src', 'main.mjs')], env)
            finally:
                os.close(lock)
    except (InstallError, OSError, ValueError):
        print('AGENT_WEB_LAUNCH_FAILED: verify the installation and configuration.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
