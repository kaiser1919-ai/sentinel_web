"""Transactional pointer storage for a separately protected host writer.

Internal API only; not wired to the installer, launcher or Gateway. The trusted
host must isolate the named directory and release tree from the agent UID,
authorize the exact plan, and hold the appropriate admission/backup fences.
SQLite makes the pointer and receipt indivisible; it does not supply those fences.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from uuid import uuid4

HASH = re.compile(r"[a-f0-9]{64}")
ID = re.compile(r"[a-f0-9]{32}")
VERSION = re.compile(r"v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
BACKUP_NAME = re.compile(r"backup-[a-f0-9]{32}\.zip")
DB_NAME = "release-state.sqlite3"


class WriterError(RuntimeError):
    """Stable error code, no paths or underlying SQLite diagnostics."""


@dataclass(frozen=True)
class State:
    installation: str
    generation: int
    active: str
    previous: str | None


@dataclass(frozen=True)
class Intent:
    operation_id: str
    plan_sha256: str
    expected: State
    target: str
    action: str  # update or rollback


@dataclass(frozen=True)
class Receipt:
    operation_id: str
    intent_sha256: str
    state: State


@dataclass(frozen=True)
class ReleaseTrust:
    fingerprint: str
    version: str
    bundle: str


@dataclass(frozen=True)
class UpdateAttempt:
    switch: Intent
    rollback: Intent
    binding: str  # canonical full plan, including backup identity
    trust: ReleaseTrust | None = None
    target_version: str | None = None
    backup_name: str | None = None
    backup_manifest: str | None = None


@dataclass(frozen=True)
class RecoveryView:
    phase: str
    state: State
    switched: Receipt | None
    reverted: Receipt | None
    launch_nonce: str | None
    failed_nonce: str | None


@dataclass(frozen=True)
class PendingUpdate:
    binding: str
    switch_id: str
    rollback_id: str
    phase: str


@dataclass(frozen=True)
class BackupIdentity:
    name: str
    manifest: str
    directory: tuple
    archive: tuple


@dataclass(frozen=True)
class RemovalPlan:
    binding: str
    selected: Receipt
    launch_nonce: str
    backup: BackupIdentity


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _backup_fields(item):
    if (type(item) is not BackupIdentity or not _matches(BACKUP_NAME, item.name)
            or not _matches(HASH, item.manifest)
            or type(item.directory) is not tuple or len(item.directory) != 2
            or type(item.archive) is not tuple or len(item.archive) != 8
            or not all(type(value) is int for value in item.directory + item.archive)):
        raise WriterError("WRITER_BACKUP_INVALID")
    return (item.name, item.manifest, json.dumps(item.directory), json.dumps(item.archive))


def _validate_trust(trust):
    if (type(trust) is not ReleaseTrust or not _matches(HASH, trust.fingerprint)
            or not _matches(VERSION, trust.version) or not _matches(HASH, trust.bundle)):
        raise WriterError("WRITER_TRUST_INVALID")
    return trust


def _version(value):
    if not _matches(VERSION, value):
        raise WriterError("WRITER_TRUST_INVALID")
    return tuple(map(int, VERSION.fullmatch(value).groups()))


def require_forward_release(trust, version, target):
    _validate_trust(trust)
    proposed, floor = _version(version), _version(trust.version)
    if proposed < floor or (proposed == floor and target != trust.bundle):
        raise WriterError("WRITER_RELEASE_REPLAY_REFUSED")


def _validate_state(state):
    if (type(state) is not State or not _matches(ID, state.installation)
            or type(state.generation) is not int or not 0 <= state.generation < 2**63
            or not _matches(HASH, state.active)
            or (state.previous is not None and
                (not _matches(HASH, state.previous) or state.previous == state.active))):
        raise WriterError("WRITER_STATE_INVALID")
    return state


def _intent_sha(intent):
    if (type(intent) is not Intent or not _matches(ID, intent.operation_id)
            or not _matches(HASH, intent.plan_sha256) or not _matches(HASH, intent.target)
            or type(intent.action) is not str or intent.action not in ("update", "rollback")):
        raise WriterError("WRITER_INTENT_INVALID")
    _validate_state(intent.expected)
    raw = json.dumps(asdict(intent), sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _attempt_fields(attempt):
    if type(attempt) is not UpdateAttempt or not _matches(HASH, attempt.binding):
        raise WriterError("WRITER_ATTEMPT_INVALID")
    switch, undo = attempt.switch, attempt.rollback
    primary, fallback = _intent_sha(switch), _intent_sha(undo)
    before = switch.expected
    if (switch.action != "update" or undo.action != "rollback"
            or switch.operation_id == undo.operation_id or switch.plan_sha256 != undo.plan_sha256
            or switch.target == before.active or undo.target != before.active
            or undo.expected != State(before.installation, before.generation + 1,
                                      switch.target, before.active)):
        raise WriterError("WRITER_ATTEMPT_INVALID")
    if attempt.trust is None:
        if any(value is not None for value in (attempt.target_version,attempt.backup_name,attempt.backup_manifest)):
            raise WriterError("WRITER_TRUST_INVALID")
    else:
        require_forward_release(attempt.trust, attempt.target_version, switch.target)
        if not _matches(BACKUP_NAME, attempt.backup_name) or not _matches(HASH, attempt.backup_manifest):
            raise WriterError("WRITER_BACKUP_INVALID")
    return (attempt.binding, switch.operation_id, primary, undo.operation_id, fallback)


class ProtectedReleaseState:
    def __init__(self, directory, *, allow_unsigned_fixture=False):
        self.directory = Path(directory)
        if not self.directory.is_absolute():
            raise WriterError("WRITER_DIRECTORY_UNSAFE")
        self.path = self.directory / DB_NAME
        self._allow_unsigned_fixture = allow_unsigned_fixture is True
        self._check_directory()

    def _check_directory(self):
        try:
            info = self.directory.lstat()
        except OSError:
            raise WriterError("WRITER_DIRECTORY_UNSAFE") from None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise WriterError("WRITER_DIRECTORY_UNSAFE")

    @contextmanager
    def _connect(self, *, read_only=False):
        # The host, not this sanity check, must protect the path and its
        # ancestors from renames and all SQLite files from external writes.
        self._check_directory()
        try:
            info = self.path.lstat()
        except OSError:
            raise WriterError("WRITER_STORE_UNAVAILABLE") from None
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise WriterError("WRITER_STORE_UNSAFE")
        db = None
        try:
            mode = "ro" if read_only else "rw"
            db = sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True,
                                 timeout=2, isolation_level=None)
            if not read_only:
                db.execute("PRAGMA synchronous=EXTRA")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise WriterError("WRITER_JOURNAL_MODE_UNSUPPORTED")
            yield db
        except sqlite3.Error:
            # Even a failed response at commit cannot justify retrying with
            # a new ID. Query the original receipt through a new connection.
            code = "WRITER_PLAN_UNAVAILABLE" if read_only else "WRITER_OUTCOME_UNKNOWN"
            raise WriterError(code) from None
        finally:
            if db is not None:
                db.close()  # Rolls back an uncommitted transaction, if any.

    def initialize(self, active, *, trust=None, home_identity=None, home_claim=None):
        """One-time trusted provisioning; never import a legacy installation."""
        genesis = _validate_state(State(uuid4().hex, 0, active, None))
        if trust is None and not self._allow_unsigned_fixture:
            raise WriterError("WRITER_TRUST_UNPROVISIONED")
        if trust is not None and _validate_trust(trust).bundle != active:
            raise WriterError("WRITER_TRUST_INVALID")
        if home_identity is not None and (trust is None or type(home_identity) is not tuple
                or len(home_identity) != 2 or any(type(n) is not int or n < 0 for n in home_identity)
                or not _matches(HASH, home_claim)):
            raise WriterError("WRITER_HOME_IDENTITY_INVALID")
        if home_identity is None and home_claim is not None:
            raise WriterError("WRITER_HOME_IDENTITY_INVALID")
        self._check_directory()
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise WriterError("WRITER_ALREADY_INITIALIZED") from None
        except OSError:
            raise WriterError("WRITER_STORE_UNAVAILABLE") from None
        os.close(fd)
        # On interruption leave the unprovisioned file for inspection; do not
        # delete it or silently start a new installation identity.
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE pointer (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                installation TEXT NOT NULL, generation INTEGER NOT NULL,
                active TEXT NOT NULL, previous TEXT,
                trust_required INTEGER NOT NULL CHECK (trust_required IN (0,1)))""")
            db.execute("""CREATE TABLE receipt (
                operation TEXT PRIMARY KEY NOT NULL, intent TEXT NOT NULL,
                installation TEXT NOT NULL, generation INTEGER UNIQUE NOT NULL,
                active TEXT NOT NULL, previous TEXT NOT NULL)""")
            db.execute("""CREATE TABLE update_attempt (
                binding TEXT NOT NULL,
                primary_id TEXT PRIMARY KEY NOT NULL, primary_intent TEXT NOT NULL,
                fallback_id TEXT UNIQUE NOT NULL, fallback_intent TEXT NOT NULL,
                phase TEXT NOT NULL CHECK (phase IN ('pending','rollback-permitted','resume-pending','complete')),
                selected_id TEXT, launch_nonce TEXT, failed_nonce TEXT)""")
            db.execute("""CREATE UNIQUE INDEX one_unfinished_update ON update_attempt ((1))
                WHERE phase != 'complete'""")
            db.execute("""CREATE TABLE release_trust (
                singleton INTEGER PRIMARY KEY CHECK (singleton=1), fingerprint TEXT NOT NULL,
                version TEXT NOT NULL, bundle TEXT NOT NULL)""")
            db.execute("""CREATE TABLE attempt_trust (
                primary_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL,
                old_version TEXT NOT NULL, old_bundle TEXT NOT NULL, new_version TEXT NOT NULL)""")
            db.execute("""CREATE TABLE attempt_backup (
                primary_id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL UNIQUE,
                manifest TEXT NOT NULL, directory TEXT, archive TEXT,
                removal TEXT NOT NULL CHECK (removal IN ('expected','retained','deleting','deleted')),
                CHECK ((removal='expected' AND directory IS NULL AND archive IS NULL) OR
                       (removal!='expected' AND directory IS NOT NULL AND archive IS NOT NULL)))""")
            db.execute("""CREATE TABLE managed_home (
                singleton INTEGER PRIMARY KEY CHECK (singleton=1), identity TEXT NOT NULL, claim TEXT NOT NULL,
                configuration TEXT)""")
            db.execute("INSERT INTO pointer VALUES (1, ?, 0, ?, NULL, ?)",
                       (genesis.installation, active, int(trust is not None)))
            if trust is not None:
                db.execute("INSERT INTO release_trust VALUES (1,?,?,?)",
                           (trust.fingerprint, trust.version, trust.bundle))
            if home_identity is not None:
                db.execute("INSERT INTO managed_home VALUES (1,?,?,NULL)", (json.dumps(home_identity), home_claim))
            db.execute("PRAGMA user_version=6")
            db.commit()
        return genesis

    @staticmethod
    def _state(db):
        if db.execute("PRAGMA user_version").fetchone() != (6,):
            raise WriterError("WRITER_RECOVERY_REQUIRED")
        row = db.execute(
            "SELECT installation,generation,active,previous FROM pointer WHERE singleton=1"
        ).fetchone()
        if row is None:
            raise WriterError("WRITER_RECOVERY_REQUIRED")
        return _validate_state(State(*row))

    def assert_managed_home(self, identity, claim):
        with self._connect(read_only=True) as db:
            db.execute("BEGIN")
            self._state(db)
            if db.execute("SELECT identity,claim FROM managed_home WHERE singleton=1").fetchone() != (json.dumps(identity), claim):
                raise WriterError("WRITER_HOME_IDENTITY_MISMATCH")

    def record_managed_configuration(self, expected, claim, digest):
        if not _matches(HASH, claim) or not _matches(HASH, digest):
            raise WriterError("WRITER_CONFIGURATION_INVALID")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT claim,configuration FROM managed_home WHERE singleton=1").fetchone()
            if (self._state(db) != expected or expected.generation != 0
                    or row is None or row[0] != claim or row[1] not in (None,digest)
                    or db.execute("SELECT 1 FROM update_attempt WHERE phase != 'complete'").fetchone()):
                raise WriterError("WRITER_CONFIGURATION_MISMATCH")
            if row[1] is None:
                db.execute("UPDATE managed_home SET configuration=? WHERE singleton=1", (digest,))
            db.commit()

    def assert_managed_configuration(self, claim, digest):
        with self._connect(read_only=True) as db:
            db.execute("BEGIN")
            self._state(db)
            if (not _matches(HASH, digest) or db.execute(
                    "SELECT claim,configuration FROM managed_home WHERE singleton=1"
            ).fetchone() != (claim,digest)):
                raise WriterError("WRITER_CONFIGURATION_UNPROVEN")

    @staticmethod
    def _trust(db):
        requirement = db.execute("SELECT trust_required FROM pointer WHERE singleton=1").fetchone()
        row = db.execute("SELECT fingerprint,version,bundle FROM release_trust WHERE singleton=1").fetchone()
        if requirement != (int(row is not None),):
            raise WriterError("WRITER_TRUST_INVALID")
        return _validate_trust(ReleaseTrust(*row)) if row is not None else None

    @staticmethod
    def _claim(db, primary):
        return db.execute("""SELECT fingerprint,old_version,old_bundle,new_version
            FROM attempt_trust WHERE primary_id=?""", (primary,)).fetchone()

    def trust_for(self, expected):
        with self._connect(read_only=True) as db:
            db.execute("BEGIN")
            if self._state(db) != expected:
                raise WriterError("WRITER_CAS_CONFLICT")
            trust = self._trust(db)
            if trust is None:
                raise WriterError("WRITER_TRUST_UNPROVISIONED")
            return trust

    @staticmethod
    def _receipt(db, intent, digest, current):
        row = db.execute(
            "SELECT intent,installation,generation,active,previous FROM receipt WHERE operation=?",
            (intent.operation_id,),
        ).fetchone()
        if row is None:
            return None
        if row[0] != digest:
            raise WriterError("WRITER_OPERATION_ID_CONFLICT")
        state = _validate_state(State(*row[1:]))
        if (state.installation, state.generation, state.active, state.previous) != (
            intent.expected.installation, intent.expected.generation + 1,
            intent.target, intent.expected.active,
        ) or state.generation > current.generation or (
            state.generation == current.generation and state != current
        ):
            raise WriterError("WRITER_RECOVERY_REQUIRED")
        return Receipt(intent.operation_id, digest, state)

    def state(self):
        """Privileged writer read, which may perform hot-journal recovery."""
        with self._connect() as db:
            return self._state(db)

    def plan_state(self):
        """A non-mutating snapshot; fail closed if read-only access cannot recover."""
        with self._connect(read_only=True) as db:
            return self._state(db)

    def status(self, intent):
        """A receipt proves a pointer commit, not application health.

        None means no receipt observed; it is not permission to retry a switch.
        The caller must handle an operation still in flight or an unknown outcome.
        """
        digest = _intent_sha(intent)
        with self._connect() as db:
            db.execute("BEGIN")
            current = self._state(db)
            if current.installation != intent.expected.installation:
                raise WriterError("WRITER_WRONG_INSTALLATION")
            return self._receipt(db, intent, digest, current)

    def reserve_update(self, attempt):
        """Claim this exact plan before interacting with host admission."""
        fields = _attempt_fields(attempt)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if self._state(db) != attempt.switch.expected:
                raise WriterError("WRITER_CAS_CONFLICT")
            trust = self._trust(db)
            if trust is None and not self._allow_unsigned_fixture:
                raise WriterError("WRITER_TRUST_UNPROVISIONED")
            if trust != attempt.trust:
                raise WriterError("WRITER_TRUST_STALE")
            if db.execute("SELECT 1 FROM update_attempt WHERE phase != 'complete'").fetchone():
                raise WriterError("WRITER_ATTEMPT_FENCED")
            ids = (fields[1], fields[3])
            if (db.execute("SELECT 1 FROM receipt WHERE operation IN (?,?)", ids).fetchone()
                    or db.execute("""SELECT 1 FROM update_attempt
                        WHERE primary_id IN (?,?) OR fallback_id IN (?,?)""", ids + ids).fetchone()):
                raise WriterError("WRITER_ATTEMPT_FENCED")
            db.execute("INSERT INTO update_attempt VALUES (?,?,?,?,?,'pending',NULL,NULL,NULL)", fields)
            if attempt.trust is not None:
                db.execute("INSERT INTO attempt_trust VALUES (?,?,?,?,?)",
                           (fields[1], attempt.trust.fingerprint, attempt.trust.version,
                            attempt.trust.bundle, attempt.target_version))
                db.execute("INSERT INTO attempt_backup VALUES (?,?,?,NULL,NULL,'expected')",
                           (fields[1], attempt.backup_name, attempt.backup_manifest))
            db.commit()

    def _recovery_view(self, db, attempt, fields):
        row = db.execute("SELECT * FROM update_attempt WHERE primary_id=?", (fields[1],)).fetchone()
        if row is None:
            raise WriterError("WRITER_ATTEMPT_NOT_FOUND")
        if row[:5] != fields:
            raise WriterError("WRITER_ATTEMPT_CONFLICT")
        expected_claim = (attempt.trust.fingerprint, attempt.trust.version, attempt.trust.bundle,
                          attempt.target_version) if attempt.trust is not None else None
        if self._claim(db, fields[1]) != expected_claim:
            raise WriterError("WRITER_ATTEMPT_CONFLICT")
        planned_backup = db.execute("SELECT name,manifest FROM attempt_backup WHERE primary_id=?",
                                    (fields[1],)).fetchone()
        if planned_backup != ((attempt.backup_name, attempt.backup_manifest) if attempt.trust is not None else None):
            raise WriterError("WRITER_ATTEMPT_CONFLICT")
        phase, selected, nonce, failed_nonce = row[5:]
        current = self._state(db)
        switched = self._receipt(db, attempt.switch, fields[2], current)
        reverted = self._receipt(db, attempt.rollback, fields[4], current)
        if attempt.trust is not None and phase != "complete":
            expected_trust = (attempt.trust if switched is None else
                              ReleaseTrust(attempt.trust.fingerprint, attempt.target_version, switched.state.active))
            if self._trust(db) != expected_trust:
                raise WriterError("WRITER_RECOVERY_REQUIRED")
        receipt = reverted or switched
        if ((reverted is not None and switched is None)
                or (phase != "complete" and current != (receipt.state if receipt else attempt.switch.expected))
                or (phase == "pending" and (reverted is not None or failed_nonce is not None))
                or (phase == "rollback-permitted" and (switched is None or not _matches(HASH, failed_nonce)))
                or (phase in ("resume-pending", "complete") and
                    (receipt is None or selected != receipt.operation_id or not _matches(HASH, nonce)
                     or (not _matches(HASH, failed_nonce) if reverted else failed_nonce is not None)))
                or (phase in ("pending", "rollback-permitted") and (selected is not None or nonce is not None))):
            raise WriterError("WRITER_RECOVERY_REQUIRED")
        return RecoveryView(phase, current, switched, reverted, nonce, failed_nonce)

    def inspect_update(self, attempt):
        """Read-only diagnostic snapshot; it never infers health or opens admission."""
        fields = _attempt_fields(attempt)
        with self._connect(read_only=True) as db:
            db.execute("BEGIN")
            return self._recovery_view(db, attempt, fields)

    def retain_backup(self, attempt, item):
        fields = _attempt_fields(attempt)
        backup_fields = _backup_fields(item)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            view = self._recovery_view(db, attempt, fields)
            if (attempt.trust is None or view.phase != "pending" or view.switched is not None
                    or backup_fields[:2] != (attempt.backup_name, attempt.backup_manifest)):
                raise WriterError("WRITER_BACKUP_STATE_INVALID")
            changed = db.execute("""UPDATE attempt_backup SET directory=?,archive=?,removal='retained'
                WHERE primary_id=? AND removal='expected'""", (*backup_fields[2:], fields[1]))
            if changed.rowcount != 1:
                raise WriterError("WRITER_BACKUP_STATE_INVALID")
            db.commit()

    def _removal(self, db, attempt, fields, phase):
        view = self._recovery_view(db, attempt, fields)
        selected = view.reverted or view.switched
        if (attempt.trust is None or view.phase != "complete"
                or selected is None or selected.state != view.state
                or db.execute("SELECT 1 FROM update_attempt WHERE phase != 'complete'").fetchone()):
            raise WriterError("WRITER_BACKUP_REMOVAL_UNPROVEN")
        row = db.execute("""SELECT name,manifest,directory,archive,removal
            FROM attempt_backup WHERE primary_id=?""", (fields[1],)).fetchone()
        if row is None or row[4] != phase:
            raise WriterError("WRITER_BACKUP_REMOVAL_UNPROVEN")
        try:
            item = BackupIdentity(row[0], row[1], tuple(json.loads(row[2])), tuple(json.loads(row[3])))
            if _backup_fields(item) != row[:4]:
                raise ValueError
        except (ValueError, TypeError):
            raise WriterError("WRITER_BACKUP_INVALID") from None
        return RemovalPlan(attempt.binding, selected, view.launch_nonce, item)

    def plan_backup_removal(self, attempt):
        fields = _attempt_fields(attempt)
        with self._connect(read_only=True) as db:
            db.execute("BEGIN")
            return self._removal(db, attempt, fields, "retained")

    def backup_removal_status(self, attempt):
        fields = _attempt_fields(attempt)
        with self._connect(read_only=True) as db:
            db.execute("BEGIN")
            self._recovery_view(db, attempt, fields)
            row = db.execute("SELECT removal FROM attempt_backup WHERE primary_id=?",
                             (fields[1],)).fetchone()
            return row[0] if row is not None else None

    def remove_backup(self, attempt, plan, *, verify_owner, verify_backup, unlink_backup):
        """One execution; callbacks are trusted, non-reentrant and strictly scoped.

        A crash after the durable deleting fence is never permission to retry.
        """
        fields = _attempt_fields(attempt)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if (self._removal(db, attempt, fields, "retained") != plan
                    or verify_owner(plan) is not True or verify_backup(plan.backup) is not True):
                raise WriterError("WRITER_BACKUP_REMOVAL_NOT_AUTHORIZED")
            db.execute("UPDATE attempt_backup SET removal='deleting' WHERE primary_id=?", (fields[1],))
            db.commit()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if (self._removal(db, attempt, fields, "deleting") != plan
                    or verify_backup(plan.backup) is not True):
                raise WriterError("WRITER_BACKUP_REMOVAL_UNKNOWN")
            if unlink_backup(plan.backup) is not True:
                raise WriterError("WRITER_BACKUP_REMOVAL_UNKNOWN")
            db.execute("UPDATE attempt_backup SET removal='deleted' WHERE primary_id=?", (fields[1],))
            db.commit()

    def pending_update(self):
        """Discover an unsettled attempt's identity, never an authorization."""
        with self._connect(read_only=True) as db:
            db.execute("BEGIN")
            self._state(db)
            row = db.execute("""SELECT binding,primary_id,fallback_id,phase
                FROM update_attempt WHERE phase != 'complete'""").fetchone()
            if row is None:
                return None
            binding, switch, rollback, phase = row
            if (not _matches(HASH, binding) or not _matches(ID, switch)
                    or not _matches(ID, rollback) or switch == rollback
                    or phase not in ("pending", "rollback-permitted", "resume-pending")):
                raise WriterError("WRITER_RECOVERY_REQUIRED")
            return PendingUpdate(*row)

    def advance_update(self, attempt, event, *, receipt, nonce):
        """Record trusted supervisor evidence; never invoke supervisor actions."""
        fields = _attempt_fields(attempt)
        if not _matches(HASH, nonce) or type(receipt) is not Receipt:
            raise WriterError("WRITER_ATTEMPT_INVALID")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            view = self._recovery_view(db, attempt, fields)
            if self._trust(db) is None and not self._allow_unsigned_fixture:
                raise WriterError("WRITER_TRUST_UNPROVISIONED")
            if receipt != (view.reverted or view.switched) or view.state != receipt.state:
                raise WriterError("WRITER_ATTEMPT_CONFLICT")
            if event == "failed-stopped" and view.phase == "pending" and receipt == view.switched:
                transition = ("rollback-permitted", None, None, nonce)
            elif event == "resume-planned" and (
                view.phase == "pending" or (view.phase == "rollback-permitted" and view.reverted is not None)
            ):
                transition = ("resume-pending", receipt.operation_id, nonce, view.failed_nonce)
            elif event == "resume-acknowledged" and view.phase == "resume-pending" and view.launch_nonce == nonce:
                transition = ("complete", receipt.operation_id, nonce, view.failed_nonce)
            else:
                raise WriterError("WRITER_ATTEMPT_TRANSITION_INVALID")
            db.execute("""UPDATE update_attempt SET phase=?,selected_id=?,launch_nonce=?,failed_nonce=?
                WHERE primary_id=?""", (*transition, fields[1]))
            db.commit()

    def commit(self, intent, *, verify_cutover):
        """Verify trusted host prerequisites and persist one exact transition.

        The trusted host supplies a non-reentrant verify_cutover(intent) and
        maintains fences through commit; a request's plan hash is not authority.
        No retry, process start, rollback-on-error, or IO on user data here.
        """
        digest = _intent_sha(intent)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = self._state(db)
            if current.installation != intent.expected.installation:
                raise WriterError("WRITER_WRONG_INSTALLATION")
            trust = self._trust(db)
            if trust is None and not self._allow_unsigned_fixture:
                raise WriterError("WRITER_TRUST_UNPROVISIONED")
            receipt = self._receipt(db, intent, digest, current)
            if receipt is not None:
                return receipt
            pending = db.execute("""SELECT primary_id,primary_intent,fallback_id,fallback_intent,phase
                FROM update_attempt WHERE phase != 'complete'""").fetchone()
            claim = self._claim(db, pending[0]) if pending is not None else None
            if (trust is None) != (claim is None) or (trust is not None and pending is None):
                raise WriterError("WRITER_TRUST_REQUIRED")
            if pending is not None:
                allowed = (pending[:2] if pending[4] == "pending" else
                           pending[2:4] if pending[4] == "rollback-permitted" else None)
                if allowed != (intent.operation_id, digest):
                    raise WriterError("WRITER_ATTEMPT_FENCED")
                if trust is not None and db.execute(
                    "SELECT removal FROM attempt_backup WHERE primary_id=?", (pending[0],)
                ).fetchone() != ("retained",):
                    raise WriterError("WRITER_BACKUP_REQUIRED")
            elif db.execute("""SELECT 1 FROM update_attempt
                WHERE primary_id=? OR fallback_id=?""", (intent.operation_id,) * 2).fetchone():
                # Even an unused fallback ID belongs only to its original
                # attempt and cannot be activated after successful resume.
                raise WriterError("WRITER_ATTEMPT_FENCED")
            if current != intent.expected:
                raise WriterError("WRITER_CAS_CONFLICT")
            if intent.target == current.active or (intent.action == "rollback" and
                                                    intent.target != current.previous):
                raise WriterError("WRITER_TRANSITION_INVALID")
            following = _validate_state(
                State(current.installation, current.generation + 1, intent.target, current.active)
            )
            try:
                verified = callable(verify_cutover) and verify_cutover(intent) is True
            except Exception:
                raise WriterError("WRITER_CUTOVER_NOT_VERIFIED") from None
            if not verified:
                raise WriterError("WRITER_CUTOVER_NOT_VERIFIED")
            if claim is not None:
                pinned = _validate_trust(ReleaseTrust(*claim[:3]))
                if intent.action == "update":
                    if pinned != trust:
                        raise WriterError("WRITER_TRUST_STALE")
                    require_forward_release(pinned, claim[3], intent.target)
                    db.execute("UPDATE release_trust SET version=?,bundle=? WHERE singleton=1",
                               (claim[3], intent.target))
                elif trust != ReleaseTrust(pinned.fingerprint, claim[3], intent.expected.active):
                    raise WriterError("WRITER_TRUST_STALE")
            db.execute("UPDATE pointer SET generation=?,active=?,previous=? WHERE singleton=1",
                       (following.generation, following.active, following.previous))
            db.execute("INSERT INTO receipt VALUES (?, ?, ?, ?, ?, ?)",
                       (intent.operation_id, digest, following.installation, following.generation,
                        following.active, following.previous))
            db.commit()
            return Receipt(intent.operation_id, digest, following)
