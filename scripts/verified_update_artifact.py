"""Verify a local signed archive against protected release bytes; no extraction.

The protected writer supplies the previously provisioned fingerprint and watermark;
this module neither establishes trust nor translates a report into consent.
"""
from dataclasses import dataclass
import hashlib
import json
import os
import selectors
import stat
import struct
import subprocess
import tempfile
import time
import zipfile

import install as bundle
from protected_release_state import HASH, require_forward_release


class ArtifactError(RuntimeError):
    pass


@dataclass(frozen=True)
class ArtifactBinding:
    asset_sha256: str
    asset_bytes: int
    key_fingerprint: str
    trusted_watermark: str
    trusted_bundle: str
    installed_version: str
    installed_sha256: str
    proposed_version: str
    target_sha256: str


@dataclass(frozen=True)
class LocalSignedArtifact:
    archive_path: str
    envelope_path: str
    public_key_path: str
    tag: str

    def verify(self, store, state, target, *, node_path):
        try:
            trust = store.trust_for(state)
            staged = store.inspect_staged(target)
            if staged["manifest"]["version"] != self.tag:
                raise ValueError
            require_forward_release(trust, self.tag, target)
            with store.open_selected(state) as fd:
                selected, _ = bundle.inspect_bundle(fd)
                version = selected["manifest"]["version"]
                if bundle.absolute_path(node_path) != node_path:
                    raise ValueError
                report = _run_checker(
                    [node_path, f"/proc/self/fd/{fd}/scripts/check-update.mjs",
                     "--asset", self.archive_path, "--signature-envelope", self.envelope_path,
                     "--public-key-file", self.public_key_path, "--key-fingerprint", trust.fingerprint,
                     "--installed-version", version, "--current-release-sha256", state.active,
                     "--highest-trusted-version", trust.version, "--tag", self.tag],
                    fd,
                )
            size, digest = report["assetBytes"], report["assetSha256"]
            if (report.get("assetContentVerified") is not True
                    or report.get("applicable") is not False
                    or report.get("currentReleaseSha256") != state.active
                    or report.get("installedVersion") != version
                    or report.get("proposedVersion") != self.tag
                    or report.get("keyFingerprint") != trust.fingerprint
                    or report.get("highestTrustedVersion") != trust.version
                    or type(size) is not int or not 1 <= size <= bundle.MAX_TOTAL
                    or not isinstance(digest, str) or not HASH.fullmatch(digest)):
                raise ValueError
            _match_archive(self.archive_path, size, digest, staged)
            if store.trust_for(state) != trust:
                raise ValueError
            return ArtifactBinding(digest, size, trust.fingerprint, trust.version, trust.bundle,
                                   version, state.active, self.tag, target)
        except Exception:
            # Do not expose local paths, archive contents or subprocess output.
            raise ArtifactError("UPDATE_ARTIFACT_UNVERIFIED") from None


def _run_checker(command, fd):
    # No PATH lookup or inherited runtime options. The host must provision a
    # trusted absolute Node executable, outside the agent's writable tree.
    deadline = time.monotonic() + 30
    result = bytearray()
    with subprocess.Popen(command, pass_fds=(fd,), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"LANG": "C.UTF-8"}) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while len(result) <= 8192:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TimeoutError
                    block = os.read(process.stdout.fileno(), 8193 - len(result))
                    if not block:
                        if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                            raise ValueError
                        return json.loads(result)
                    result.extend(block)
            raise ValueError
        finally:
            if process.poll() is None:
                process.kill()


def _match_archive(path, size, digest, staged):
    # Hash the very snapshot used to inspect members, not another reopen by name.
    with tempfile.TemporaryFile() as snapshot:
        parent, name = os.path.split(bundle.absolute_path(path))
        with bundle.open_absolute_dir(parent) as directory:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as source:
                entry = os.fstat(source.fileno())
                if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or entry.st_size != size:
                    raise ValueError
                _hash_stream(source, size, digest, copy=snapshot)
        expected = {**staged["manifest"]["files"], "manifest.json": staged["manifest_sha256"]}
        _bound_zip_directory(snapshot, size, expected)
        with zipfile.ZipFile(snapshot) as archive:
            members = archive.infolist()
            if (len(members) != len(expected) or {e.filename for e in members} != set(expected)
                    or sum(e.file_size for e in members if e.filename != "manifest.json")
                    != staged["total_bytes"]):
                raise ValueError
            for entry in members:
                limit = bundle.MAX_JSON if entry.filename == "manifest.json" else bundle.MAX_FILE
                if (entry.orig_filename != entry.filename or entry.is_dir() or entry.file_size > limit
                        or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)):
                    raise ValueError
                with archive.open(entry) as member:
                    _hash_stream(member, entry.file_size, expected[entry.filename])


# Standard single-disk ZIP, no archive comment or ZIP64. Apply a bound
# proportional to the protected manifest before ZipFile loads the directory.
_ZIP_END = struct.Struct("<4s4H2LH")


def _bound_zip_directory(snapshot, size, expected):
    if size < _ZIP_END.size:
        raise ValueError
    snapshot.seek(-_ZIP_END.size, os.SEEK_END)
    signature, disk, directory_disk, local, count, length, offset, comment = _ZIP_END.unpack(
        snapshot.read(_ZIP_END.size))
    limit = sum(46 + len(name.encode("utf-8")) + 256 for name in expected)
    if (signature != b"PK\x05\x06" or disk or directory_disk or comment
            or local != count or count != len(expected) or not 0 < length <= limit
            or offset + length + _ZIP_END.size != size):
        raise ValueError
    snapshot.seek(max(0, size - _ZIP_END.size - 20))
    if snapshot.read(4) == b"PK\x06\x07":  # No ZIP64 locator, even if redundant.
        raise ValueError
    snapshot.seek(0)


def _hash_stream(source, size, digest, *, copy=None):
    remaining = size
    actual = hashlib.sha256()
    while remaining:
        block = source.read(min(remaining, 64 * 1024))
        if not block:
            raise ValueError
        remaining -= len(block)
        actual.update(block)
        if copy is not None:
            copy.write(block)
    if source.read(1) or actual.hexdigest() != digest:
        raise ValueError
