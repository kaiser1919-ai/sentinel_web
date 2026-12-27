"""Internal fail-closed update orchestration for a trusted host composition.

No network, sudo, services, production transport, or implicit health callbacks.
This composition uses the bounded fixture backup implementation; never grant it
access to production data before a protected backup and host adapter are accepted.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import os
import secrets

import backup_prototype as backup
import install as bundle
from protected_release_state import HASH, BackupIdentity, Intent, ReleaseTrust, State, UpdateAttempt
from verified_update_artifact import ArtifactBinding, ArtifactError, LocalSignedArtifact


class UpdateError(RuntimeError):
    """Fixed diagnostic codes; do not expose supervisor or user data."""


@dataclass(frozen=True)
class UpdatePlan:
    switch: Intent
    rollback: Intent
    backup_name: str
    backup_sha256: str
    artifact: ArtifactBinding
    append_only_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class Challenge:
    state: State
    nonce: str


@dataclass(frozen=True)
class Observation:
    challenge: Challenge
    outcome: str  # "healthy" or "failed"; anything else is unknown
    stopped: bool


@dataclass(frozen=True)
class UpdateResult:
    outcome: str
    state: State
    backup_name: str


def snapshot_sha256(data_fd):
    return _snapshot_digest(backup.capture(data_fd))


def _snapshot_digest(source):
    return backup.sha(backup.canonical({
        "schema": 1,
        "directories": source["dirs"],
        "files": {name: {"size": len(file["bytes"]), "sha256": backup.sha(file["bytes"]),
                        "mode": file["mode"]} for name, file in source["files"].items()},
    }))


def _append_paths(paths):
    if type(paths) is not tuple or len(paths) > backup.MAX_ENTRIES:
        raise UpdateError("UPDATE_PLAN_INVALID")
    try:
        for path in paths:
            parts = bundle.relative_path(path)
            if len(parts) < 2 or parts[0] != "data" or any(ord(char) < 32 or ord(char) == 127 for char in path):
                raise UpdateError("UPDATE_PLAN_INVALID")
    except (bundle.InstallError, UnicodeError):
        raise UpdateError("UPDATE_PLAN_INVALID") from None
    if tuple(sorted(set(paths))) != paths:
        raise UpdateError("UPDATE_PLAN_INVALID")


class _DataFence:
    """Track only explicitly approved byte-appends; this never restores in-place."""
    def __init__(self, source, paths):
        if not set(paths).issubset(source["files"]):
            raise UpdateError("UPDATE_DATA_POLICY_UNPROVEN")
        self.baseline = source
        self.observed = {path: source["files"][path]["bytes"] for path in paths}

    def verify(self, current):
        baseline = self.baseline
        if current["dirs"] != baseline["dirs"] or current["files"].keys() != baseline["files"].keys():
            raise UpdateError("UPDATE_DATA_CHANGED")
        for path, before in baseline["files"].items():
            after = current["files"][path]
            if path not in self.observed:
                if after != before:
                    raise UpdateError("UPDATE_DATA_CHANGED")
            elif after["mode"] != before["mode"] or not after["bytes"].startswith(self.observed[path]):
                raise UpdateError("UPDATE_DATA_CHANGED")
        self.observed = {path: current["files"][path]["bytes"] for path in self.observed}


def _validate(plan):
    if (type(plan) is not UpdatePlan or type(plan.switch) is not Intent
            or type(plan.rollback) is not Intent
            or type(plan.switch.expected) is not State
            or type(plan.switch.expected.generation) is not int
            or type(plan.backup_name) is not str or not backup.NAME.fullmatch(plan.backup_name)
            or type(plan.backup_sha256) is not str or not HASH.fullmatch(plan.backup_sha256)
            or type(plan.artifact) is not ArtifactBinding):
        raise UpdateError("UPDATE_PLAN_INVALID")
    _append_paths(plan.append_only_paths)
    switch, undo = plan.switch, plan.rollback
    current = switch.expected
    next_state = State(current.installation, current.generation + 1, switch.target, current.active)
    if (switch.action != "update" or undo.action != "rollback"
            or switch.target == current.active or undo.target != current.active
            or undo.expected != next_state or undo.operation_id == switch.operation_id
            or undo.plan_sha256 != switch.plan_sha256
            or plan.artifact.installed_sha256 != current.active
            or plan.artifact.target_sha256 != switch.target):
        raise UpdateError("UPDATE_PLAN_INVALID")


def attempt_for(plan):
    _validate(plan)
    artifact = plan.artifact
    return UpdateAttempt(plan.switch, plan.rollback, backup.sha(backup.canonical(asdict(plan))),
                         ReleaseTrust(artifact.key_fingerprint, artifact.trusted_watermark,
                                      artifact.trusted_bundle),
                         artifact.proposed_version, plan.backup_name, plan.backup_sha256)


def preflight_pending_protocol(store, expected, target):
    """Reject incompatible browser-pending protocols before reserving or stopping.

    This is an early diagnostic, not a replacement for the protected check at
    commit: selection and staged bytes may change between the two boundaries.
    """
    try:
        with store.open_selected(expected) as release:
            before, _ = bundle.inspect_bundle(release)
            after = store.inspect_staged(target)
            bundle.require_same_pending_protocol(before, after)
        if store.state() != expected:
            raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")
    except bundle.InstallError as exc:
        if str(exc) == "PENDING_UPGRADE_REVIEW_REQUIRED":
            raise UpdateError("PENDING_UPGRADE_REVIEW_REQUIRED") from None
        raise UpdateError("UPDATE_PREFLIGHT_UNPROVEN") from None
    except UpdateError:
        raise
    except Exception:
        raise UpdateError("UPDATE_PREFLIGHT_UNPROVEN") from None


def run_update(store, host, plan, *, artifact, data_fd, backup_fd):
    """Execute one approved plan.

    The host supplies its trusted Node executable as node_path, owns a fresh
    exclusive fence, signs off the full plan (including rollback),
    controls process health/stopped evidence and holds the lease until resume.
    Do not repeat this function after an ambiguous error; reconcile the
    original receipt and the observed process under the still-held fence.
    """
    attempt = attempt_for(plan)
    try:
        def assert_fresh():
            if (store.state() != plan.switch.expected or store.status(plan.switch) is not None
                    or store.status(plan.rollback) is not None):
                raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")

        if host.authorize(plan) is not True:
            raise UpdateError("UPDATE_NOT_AUTHORIZED")
        if store.state() != plan.switch.expected:
            raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")
        if type(artifact) is not LocalSignedArtifact:
            raise UpdateError("UPDATE_ARTIFACT_UNVERIFIED")
        try:
            verified = artifact.verify(store, plan.switch.expected, plan.switch.target,
                                       node_path=host.node_path)
        except ArtifactError:
            raise UpdateError("UPDATE_ARTIFACT_UNVERIFIED") from None
        if verified != plan.artifact:
            raise UpdateError("UPDATE_ARTIFACT_PLAN_MISMATCH")
        assert_fresh()
        preflight_pending_protocol(store, plan.switch.expected, plan.switch.target)
        assert_fresh()
        directory = store.check_backup_directory(backup_fd)
        try:
            os.stat(plan.backup_name, dir_fd=backup_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")
        store.reserve_update(attempt)
        lease = host.block_and_drain(plan)
        if lease is None or host.held(lease) is not True:
            raise UpdateError("UPDATE_ADMISSION_UNPROVEN")
        assert_fresh()

        baseline = backup.capture(data_fd)
        if _snapshot_digest(baseline) != plan.backup_sha256:
            raise UpdateError("UPDATE_DATA_CHANGED")
        data_fence = _DataFence(baseline, plan.append_only_paths)
        archive = backup.make_backup(data_fd, backup_fd, plan.backup_name)
        if archive["manifestSha256"] != plan.backup_sha256:
            raise UpdateError("UPDATE_BACKUP_UNPROVEN")
        retained = BackupIdentity(plan.backup_name, plan.backup_sha256, directory,
                                  tuple(archive["archiveIdentity"]))
        store.retain_backup(attempt, retained, backup_fd)

        def assert_fences():
            if host.held(lease) is not True:
                raise UpdateError("UPDATE_ADMISSION_UNPROVEN")
            identity = backup.verify_backup(backup_fd, plan.backup_name, plan.backup_sha256)["archiveIdentity"]
            if store.check_backup_directory(backup_fd) != directory or tuple(identity) != retained.archive:
                raise UpdateError("UPDATE_BACKUP_UNPROVEN")
            data_fence.verify(backup.capture(data_fd))

        assert_fences()
        if host.stop_previous(lease, plan.switch.expected) is not True:
            raise UpdateError("UPDATE_STOP_UNPROVEN")

        def move(intent):
            def verify(exact):
                if exact != intent or host.authorize(plan) is not True:
                    return False
                assert_fences()
                return True
            return store.commit(intent, verify_host=verify)

        def start(receipt, intent):
            assert_fences()
            if store.status(intent) != receipt or store.state() != receipt.state:
                raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")
            challenge = Challenge(receipt.state, secrets.token_hex(32))
            try:
                with store.open_selected(receipt.state) as release_fd:
                    seen = host.launch_and_observe(lease, challenge, release_fd)
            except Exception:
                raise UpdateError("UPDATE_START_OUTCOME_UNKNOWN") from None
            if (type(seen) is not Observation or seen.challenge != challenge
                    or type(seen.outcome) is not str
                    or type(seen.stopped) is not bool
                    or (seen.outcome, seen.stopped) not in (("healthy", False), ("failed", True))):
                raise UpdateError("UPDATE_START_OUTCOME_UNKNOWN")
            assert_fences()
            if store.status(intent) != receipt or store.state() != receipt.state:
                raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")
            return seen

        selected = move(plan.switch)
        finalized = plan.switch
        outcome = "updated"
        seen = start(selected, plan.switch)
        if seen.outcome == "failed":
            # A matching, independently confirmed stopped instance only.
            store.advance_update(attempt, "failed-stopped", receipt=selected, nonce=seen.challenge.nonce)
            selected = move(plan.rollback)
            finalized = plan.rollback
            seen = start(selected, plan.rollback)
            if seen.outcome != "healthy":
                raise UpdateError("UPDATE_ROLLBACK_HEALTH_UNPROVEN")
            outcome = "rolled_back"
        assert_fences()
        if store.status(finalized) != selected or store.state() != selected.state:
            raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")
        store.advance_update(attempt, "resume-planned", receipt=selected, nonce=seen.challenge.nonce)
        final_check_passed = False

        def verify_before_open():
            nonlocal final_check_passed
            final_check_passed = False
            assert_fences()
            if store.status(finalized) != selected or store.state() != selected.state:
                raise UpdateError("UPDATE_RECONCILIATION_REQUIRED")
            final_check_passed = True
            return True

        # Trusted host must check worker identity and invoke the final proof
        # immediately before opening, in its serialized resume boundary.
        if host.resume(lease, seen.challenge, verify_before_open=verify_before_open) is not True or not final_check_passed:
            raise UpdateError("UPDATE_RESUME_UNCONFIRMED")
        store.advance_update(attempt, "resume-acknowledged", receipt=selected, nonce=seen.challenge.nonce)
        return UpdateResult(outcome, selected.state, plan.backup_name)
    except UpdateError:
        raise
    except Exception:
        # Never release the fence from a finally, overwrite a prior backup,
        # or attempt a compensating pointer write just because something threw.
        raise UpdateError("UPDATE_RECONCILIATION_REQUIRED") from None
