"""Internal composition of the pointer writer and its protected bundle store.

The host provisions the private root and releases/ and keeps untrusted UIDs
unable to modify their paths and contents. Callers are trusted host code, not
agent requests. No service activation, signature trust policy or legacy import.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import fcntl
import os
from pathlib import Path
import stat
from uuid import uuid4

import install as bundle
import backup_prototype as backup
from protected_release_state import (
    HASH, BackupIdentity, Intent, ProtectedReleaseState, ReleaseTrust, RemovalPlan, State, WriterError,
)


class CutoverError(RuntimeError):
    """Fixed diagnostic codes; never embed an untrusted path."""


def _private_directory(fd):
    entry = os.fstat(fd)
    if entry.st_uid != os.geteuid() or entry.st_mode & 0o077:
        raise CutoverError("CUTOVER_DIRECTORY_UNSAFE")
    return (entry.st_dev, entry.st_ino)


def _require_id(value):
    if type(value) is not str or HASH.fullmatch(value) is None:
        raise CutoverError("CUTOVER_BUNDLE_ID_INVALID")


def _safe_info(fd, expected):
    info, raw = bundle.inspect_bundle(fd)
    if info["bundle_sha256"] != expected:
        raise CutoverError("CUTOVER_BUNDLE_MISMATCH")
    if not {"package.json", "src/main.mjs"}.issubset(info["manifest"]["files"]):
        raise CutoverError("CUTOVER_PAYLOAD_INCOMPLETE")
    return info, raw


def _protected_info(fd, expected):
    _private_directory(fd)
    info, _ = _safe_info(fd, expected)
    def check_modes(parent):
        for name in os.listdir(parent):
            entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if stat.S_ISDIR(entry.st_mode):
                with bundle.subdir(parent, [name]) as child:
                    _private_directory(child)
                    check_modes(child)
                continue
            if (not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1
                    or entry.st_uid != os.geteuid() or entry.st_mode & 0o377):
                raise CutoverError("CUTOVER_FILE_UNSAFE")
    # Supplements, but does not replace, OS protection of this tree.
    check_modes(fd)
    return info


class ProtectedReleaseCutover:
    def __init__(self, directory, *, allow_unsigned_fixture=False):
        self._identity = None
        try:
            self._directory = Path(bundle.absolute_path(directory))
            with self._releases() as (root, releases):
                self._identity = (_private_directory(root), _private_directory(releases))
            self._writer = ProtectedReleaseState(self._directory, allow_unsigned_fixture=allow_unsigned_fixture)
        except (bundle.InstallError, OSError):
            raise CutoverError("CUTOVER_DIRECTORY_UNAVAILABLE") from None

    @contextmanager
    def _releases(self):
        with ExitStack() as opened:
            try:
                root = opened.enter_context(bundle.open_absolute_dir(self._directory))
                root_id = _private_directory(root)
                releases = opened.enter_context(bundle.subdir(root, ["releases"]))
                releases_id = _private_directory(releases)
            except (bundle.InstallError, OSError):
                raise CutoverError("CUTOVER_STORE_UNAVAILABLE") from None
            if self._identity is not None and (root_id, releases_id) != self._identity:
                raise CutoverError("CUTOVER_DIRECTORY_CHANGED")
            yield root, releases

    def stage(self, source, expected):
        """Copy an independently selected exact local bundle, never replace one.

        The expected digest is not a signature nor authorization. A trusted
        caller must supply it from its verified plan. Partial staging names
        aren't selectable. A name visible after a failed sync is unconfirmed;
        reusing it requires verifying the whole tree and syncing again.
        """
        _require_id(expected)
        with self._releases() as (_, releases):
            try:
                if self._present(releases, expected):
                    os.fsync(releases)
                    return expected
                with bundle.open_absolute_dir(source) as incoming:
                    info, raw = _safe_info(incoming, expected)
                    name = ".stage-" + uuid4().hex
                    os.mkdir(name, 0o700, dir_fd=releases)
                    with bundle.subdir(releases, [name]) as staged:
                        bundle.write_new(staged, "manifest.json", raw)
                        for relative, digest in sorted(info["manifest"]["files"].items()):
                            parts = bundle.relative_path(relative)
                            with bundle.subdir(incoming, parts[:-1]) as parent:
                                data = bundle.read_file(parent, parts[-1], bundle.MAX_FILE)
                            if bundle.digest(data) != digest:
                                raise CutoverError("CUTOVER_SOURCE_CHANGED")
                            with bundle.subdir(staged, parts[:-1], create=True) as parent:
                                bundle.write_new(parent, parts[-1], data)
                        _protected_info(staged, expected)
                        _safe_info(incoming, expected)
                        os.fsync(staged)
                    try:
                        bundle.rename_new_directory(releases, name, expected)
                    except bundle.InstallError as exc:
                        if str(exc) != "RELEASE_DESTINATION_CONFLICT" or not self._present(releases, expected):
                            raise
                    os.fsync(releases)
                    if not self._present(releases, expected):
                        raise CutoverError("CUTOVER_STAGE_UNCONFIRMED")
            except (bundle.InstallError, OSError):
                raise CutoverError("CUTOVER_STAGE_UNCONFIRMED") from None
        return expected

    @staticmethod
    def _present(releases, digest):
        try:
            with bundle.subdir(releases, [digest]) as fd:
                _protected_info(fd, digest)
        except FileNotFoundError:
            # Only absence of the whole name is a staging opportunity, not
            # a partially missing payload in an existing selection.
            try:
                os.stat(digest, dir_fd=releases, follow_symlinks=False)
            except FileNotFoundError:
                return False
            raise CutoverError("CUTOVER_EXISTING_BUNDLE_INCOMPLETE") from None
        return True

    def initialize(self, active, *, key_fingerprint=None, home_identity=None, home_claim=None):
        """New protected installation only; never import a legacy pointer."""
        _require_id(active)
        with self._releases() as (_, releases):
            try:
                try:
                    with bundle.subdir(releases, [active]) as fd:
                        info = _protected_info(fd, active)
                except FileNotFoundError:
                    raise CutoverError("CUTOVER_BUNDLE_UNAVAILABLE") from None
                os.fsync(releases)
            except (bundle.InstallError, OSError):
                raise CutoverError("CUTOVER_BUNDLE_UNAVAILABLE") from None
            trust = (None if key_fingerprint is None else
                     ReleaseTrust(key_fingerprint, info["manifest"]["version"], active))
            return self._writer.initialize(active, trust=trust, home_identity=home_identity, home_claim=home_claim)

    def assert_managed_home(self, identity, claim):
        with self._releases():
            return self._writer.assert_managed_home(identity, claim)

    def record_managed_configuration(self, expected, claim, digest):
        with self._releases():
            return self._writer.record_managed_configuration(expected, claim, digest)

    def assert_managed_configuration(self, claim, digest):
        with self._releases():
            return self._writer.assert_managed_configuration(claim, digest)

    def directory_identity(self):
        with self._releases() as (root, releases):
            return (_private_directory(root), _private_directory(releases))

    def claim_process_slot(self):
        """One cooperating supervisor/worker lifetime; keep the FD open in both."""
        with self._releases() as (root, _):
            slot = os.open(".web-process.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
                           | os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=root)
            try:
                opened = os.fstat(slot)
                if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid()
                        or opened.st_nlink != 1 or opened.st_mode & 0o077 or opened.st_size):
                    raise CutoverError("CUTOVER_PROCESS_SLOT_UNSAFE")
                try:
                    fcntl.flock(slot, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise CutoverError("CUTOVER_PROCESS_SLOT_BUSY") from None
                visible = os.stat(".web-process.lock", dir_fd=root, follow_symlinks=False)
                if (opened.st_dev, opened.st_ino) != (visible.st_dev, visible.st_ino):
                    raise CutoverError("CUTOVER_PROCESS_SLOT_UNSAFE")
            except BaseException:
                os.close(slot)
                raise
            return slot

    def commit(self, intent, *, verify_host):
        """Seal tree verification into the writer's compare/commit boundary.

        verify_host is trusted, exact-plan policy. It must attest authority,
        signature/provenance, admission and protected backup; the host holds
        those fences until the commit and launch sequence have been resolved.
        """
        if type(intent) is not Intent or not callable(verify_host):
            raise CutoverError("CUTOVER_HOST_VERIFIER_REQUIRED")
        preflight_error = None

        def verify(exact):
            nonlocal preflight_error
            if verify_host(exact) is not True:
                return False
            try:
                with self._releases() as (_, releases):
                    with bundle.subdir(releases, [exact.expected.active]) as old, \
                         bundle.subdir(releases, [exact.target]) as target:
                        before = _protected_info(old, exact.expected.active)
                        after = _protected_info(target, exact.target)
                        bundle.require_same_pending_protocol(before, after)
                    os.fsync(releases)
            except (CutoverError, bundle.InstallError, OSError):
                preflight_error = "CUTOVER_RELEASE_NOT_VERIFIED"
                return False
            return True

        with self._releases():
            try:
                return self._writer.commit(intent, verify_cutover=verify)
            except WriterError as exc:
                if str(exc) == "WRITER_CUTOVER_NOT_VERIFIED" and preflight_error is not None:
                    raise CutoverError(preflight_error) from None
                raise

    def state(self):
        with self._releases():
            return self._writer.plan_state()

    def trust_for(self, expected):
        with self._releases():
            return self._writer.trust_for(expected)

    def inspect_staged(self, expected):
        """Read exact protected bundle metadata without selecting/launching it."""
        _require_id(expected)
        with self._releases() as (_, releases):
            with bundle.subdir(releases, [expected]) as fd:
                return _protected_info(fd, expected)

    def status(self, intent):
        with self._releases():
            return self._writer.status(intent)

    def reserve_update(self, attempt):
        if attempt.trust is not None and (
            self.inspect_staged(attempt.switch.target)["manifest"]["version"] != attempt.target_version
        ):
            raise CutoverError("CUTOVER_TARGET_VERSION_MISMATCH")
        with self._releases():
            return self._writer.reserve_update(attempt)

    def inspect_update(self, attempt):
        with self._releases():
            return self._writer.inspect_update(attempt)

    @contextmanager
    def _backups(self):
        # The host must provision and isolate this child along with the writer.
        # An owner-private mode alone is not protection from same-UID writers.
        with self._releases() as (root, _):
            with bundle.subdir(root, ["backups"]) as copies:
                _private_directory(copies)
                yield copies

    @contextmanager
    def open_backups(self):
        """Only for the trusted managed host; never accept an arbitrary path."""
        with self._backups() as fd:
            yield fd

    def check_backup_directory(self, fd):
        with self._backups() as attached:
            if _private_directory(fd) != _private_directory(attached):
                raise CutoverError("CUTOVER_BACKUP_DIRECTORY_MISMATCH")
            return _private_directory(attached)

    def retain_backup(self, attempt, item, fd):
        if (type(item) is not BackupIdentity or self.check_backup_directory(fd) != item.directory):
            raise CutoverError("CUTOVER_BACKUP_DIRECTORY_MISMATCH")
        identity = backup.verify_backup(fd, item.name, item.manifest)["archiveIdentity"]
        if tuple(identity) != item.archive:
            raise CutoverError("CUTOVER_BACKUP_ARCHIVE_MISMATCH")
        self._writer.retain_backup(attempt, item)

    def plan_backup_removal(self, attempt):
        with self._backups():
            return self._writer.plan_backup_removal(attempt)

    def backup_removal_status(self, attempt):
        with self._releases():
            return self._writer.backup_removal_status(attempt)

    def remove_backup(self, attempt, plan, *, verify_owner):
        if type(plan) is not RemovalPlan or not callable(verify_owner):
            raise CutoverError("CUTOVER_BACKUP_REMOVAL_INVALID")
        with self._backups() as copies:
            def verify(item):
                try:
                    if type(item) is not BackupIdentity or self.check_backup_directory(copies) != item.directory:
                        return False
                    identity = backup.verify_backup(copies, item.name, item.manifest)["archiveIdentity"]
                except (backup.BackupError, CutoverError, bundle.InstallError, OSError):
                    return False
                return tuple(identity) == item.archive

            def unlink(item):
                if not verify(item):
                    return False
                os.unlink(item.name, dir_fd=copies)
                os.fsync(copies)
                return True

            try:
                self._writer.remove_backup(attempt, plan, verify_owner=verify_owner,
                                           verify_backup=verify, unlink_backup=unlink)
            except WriterError:
                raise
            except Exception:
                raise CutoverError("CUTOVER_BACKUP_REMOVAL_UNKNOWN") from None

    def pending_update(self):
        with self._releases():
            return self._writer.pending_update()

    def advance_update(self, attempt, event, *, receipt, nonce):
        with self._releases():
            return self._writer.advance_update(attempt, event, receipt=receipt, nonce=nonce)

    @contextmanager
    def open_selected(self, expected):
        """Yield the pinned checked release descriptor, not a path or process.

        The trusted supervisor must serialize launch against other commits
        and expose only these verified bytes to its read-only runtime.
        """
        if type(expected) is not State:
            raise CutoverError("CUTOVER_SELECTION_INVALID")
        _require_id(expected.active)
        with self._releases() as (_, releases):
            if self._writer.plan_state() != expected:
                raise CutoverError("CUTOVER_SELECTION_STALE")
            with ExitStack() as opened:
                try:
                    selected = opened.enter_context(bundle.subdir(releases, [expected.active]))
                    _protected_info(selected, expected.active)
                except (bundle.InstallError, OSError):
                    raise CutoverError("CUTOVER_RELEASE_NOT_VERIFIED") from None
                if self._writer.plan_state() != expected:
                    raise CutoverError("CUTOVER_SELECTION_STALE")
                yield selected
