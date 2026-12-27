"""Host-owned durable admission primitive for the web entry point.

Trusted host API only. No listener, Gateway/CLI endpoint, actual task dispatch,
or production wiring. The host protects this database and its pathname, routes
every web-executing request through begin before dispatch, and obtains evidence
from its own canonical execution journal. Messenger entry points do not use it.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import sqlite3
import stat
from uuid import uuid4

TOKEN = re.compile(r"[a-f0-9]{32}")
DIGEST = re.compile(r"[a-f0-9]{64}")
OP = re.compile(r"[a-zA-Z0-9._:-]{1,200}")
HOST_ID = re.compile(r"[a-zA-Z0-9_-]{1,100}")
TERMINAL = ("completed", "failed", "cancelled")


class AdmissionError(RuntimeError):
    """Fixed diagnostic codes without paths or task payloads."""


@dataclass(frozen=True)
class AdmissionReceipt:
    epoch: str
    id: str
    op_id: str


@dataclass(frozen=True)
class AdmissionLease:
    epoch: str
    token: str
    binding: str


@dataclass(frozen=True)
class ExecutionBinding:
    owner: str
    conversation: str
    request_id: str
    turn_id: str


@dataclass(frozen=True)
class TerminalEvidence:
    receipt: AdmissionReceipt
    status: str
    scope: str
    active: bool
    execution: ExecutionBinding | None = None


@dataclass(frozen=True)
class AdmissionSnapshot:
    epoch: str | None
    phase: str
    binding: str | None
    active_count: int


def _match(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _verified(callback, argument):
    try:
        return callable(callback) and callback(argument) is True
    except Exception:
        return False


def _execution_valid(execution):
    return type(execution) is ExecutionBinding and all(
        _match(HOST_ID, value) for value in (execution.owner, execution.conversation,
                                            execution.request_id, execution.turn_id))


def _validate_receipt(receipt):
    if (type(receipt) is not AdmissionReceipt or not _match(TOKEN, receipt.id)
            or not _match(TOKEN, receipt.epoch) or not _match(OP, receipt.op_id)):
        raise AdmissionError("ADMISSION_RECEIPT_INVALID")


class DurableWebAdmission:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / "web-admission.sqlite3"
        self._identity = self._directory_identity()

    def _directory_identity(self):
        try:
            if not self.directory.is_absolute():
                raise AdmissionError("ADMISSION_DIRECTORY_UNSAFE")
            info = self.directory.lstat()
        except OSError:
            raise AdmissionError("ADMISSION_DIRECTORY_UNSAFE") from None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise AdmissionError("ADMISSION_DIRECTORY_UNSAFE")
        return (info.st_dev, info.st_ino)

    def _check_directory(self):
        # The host must prevent untrusted replacement of all parents and
        # writable aliases. This is a sanity check, not an OS security proof.
        if self._directory_identity() != self._identity:
            raise AdmissionError("ADMISSION_DIRECTORY_CHANGED")

    @contextmanager
    def _db(self, *, write=False, initializing=False):
        self._check_directory()
        try:
            info = self.path.lstat()
        except OSError:
            raise AdmissionError("ADMISSION_STORE_UNAVAILABLE") from None
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise AdmissionError("ADMISSION_STORE_UNSAFE")
        db = None
        try:
            mode = "rw" if write else "ro"
            db = sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True,
                                 timeout=2, isolation_level=None)
            if write:
                db.execute("PRAGMA synchronous=EXTRA")
            if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise AdmissionError("ADMISSION_RECOVERY_REQUIRED")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if not initializing and db.execute("PRAGMA user_version").fetchone() != (2,):
                raise AdmissionError("ADMISSION_RECOVERY_REQUIRED")
            yield db
            if write:
                db.commit()
        except sqlite3.Error:
            # Unknown or unavailable is never equivalent to an admitted job,
            # a cleared job, or an opened fence.
            raise AdmissionError("ADMISSION_OUTCOME_UNKNOWN") from None
        finally:
            if db is not None:
                db.close()

    def initialize(self):
        """Create a closed store once; never repair or replace existing state."""
        self._check_directory()
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise AdmissionError("ADMISSION_ALREADY_INITIALIZED") from None
        except OSError:
            raise AdmissionError("ADMISSION_STORE_UNAVAILABLE") from None
        os.close(fd)
        with self._db(write=True, initializing=True) as db:
            db.execute("""CREATE TABLE control (
                singleton INTEGER PRIMARY KEY CHECK (singleton=1), epoch TEXT,
                phase TEXT NOT NULL CHECK (phase IN ('open','blocked','committing','recovery')),
                token TEXT, binding TEXT)""")
            db.execute("""CREATE TABLE receipt (
                id TEXT PRIMARY KEY NOT NULL, epoch TEXT NOT NULL, op_id TEXT UNIQUE NOT NULL,
                terminal TEXT CHECK (terminal IN ('completed','failed','cancelled')))""")
            db.execute("CREATE INDEX unsettled_receipts ON receipt(id) WHERE terminal IS NULL")
            db.execute("""CREATE TABLE execution (
                id TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL, conversation TEXT NOT NULL,
                request_id TEXT NOT NULL, turn_id TEXT NOT NULL)""")
            db.execute("INSERT INTO control VALUES (1,NULL,'recovery',NULL,NULL)")
            db.execute("PRAGMA user_version=2")

    @staticmethod
    def _control(db):
        row = db.execute("SELECT epoch,phase,token,binding FROM control WHERE singleton=1").fetchone()
        if row is None:
            raise AdmissionError("ADMISSION_RECOVERY_REQUIRED")
        epoch, phase, token, binding = row
        if ((epoch is not None and not _match(TOKEN, epoch))
                or (binding is not None and not _match(DIGEST, binding))
                or (phase in ("blocked", "committing") and
                    (not _match(TOKEN, epoch) or not _match(TOKEN, token) or binding is None))
                or (phase == "open" and (epoch is None or token is not None or binding is not None))
                or (phase == "recovery" and token is not None)
                or phase not in ("open", "blocked", "committing", "recovery")):
            raise AdmissionError("ADMISSION_RECOVERY_REQUIRED")
        return row

    @classmethod
    def _for_epoch(cls, db, epoch):
        control = cls._control(db)
        if not _match(TOKEN, epoch) or control[0] != epoch:
            raise AdmissionError("ADMISSION_EPOCH_STALE")
        return control

    @classmethod
    def _for_lease(cls, db, lease):
        if type(lease) is not AdmissionLease or not _match(TOKEN, lease.token):
            raise AdmissionError("ADMISSION_LEASE_STALE")
        epoch, phase, token, binding = cls._for_epoch(db, lease.epoch)
        if (token, binding) != (lease.token, lease.binding) or phase not in ("blocked", "committing"):
            raise AdmissionError("ADMISSION_LEASE_STALE")
        return phase

    @staticmethod
    def _count(db):
        return db.execute("SELECT count(*) FROM receipt WHERE terminal IS NULL").fetchone()[0]

    def attach(self):
        """Trusted takeover only; always start closed, even after prior open.

        The trusted host ensures one authoritative dispatcher; epochs fence
        stale storage calls, not external execution already in flight.
        """
        epoch = uuid4().hex
        with self._db(write=True) as db:
            self._control(db)
            db.execute("UPDATE control SET epoch=?,phase='recovery',token=NULL WHERE singleton=1", (epoch,))
        return epoch

    def snapshot(self):
        with self._db() as db:
            epoch, phase, _, binding = self._control(db)
            return AdmissionSnapshot(epoch, phase, binding, self._count(db))

    def pending(self, epoch):
        with self._db() as db:
            self._for_epoch(db, epoch)
            rows = db.execute("SELECT epoch,id,op_id FROM receipt WHERE terminal IS NULL ORDER BY id")
            return tuple(AdmissionReceipt(*row) for row in rows)

    def recover_open(self, epoch, *, verify):
        """Require trusted recovery proof, even with no previous plan binding.

        In particular verify must consult real host/worker state and any
        unresolved update journal after a lost resume ACK. Empty rows alone
        are insufficient. Verifiers must be non-reentrant and effect-free.
        """
        with self._db(write=True) as db:
            _, phase, _, binding = self._for_epoch(db, epoch)
            if phase != "recovery" or self._count(db) or not _verified(verify, binding):
                raise AdmissionError("ADMISSION_RECOVERY_REQUIRED")
            db.execute("UPDATE control SET phase='open',binding=NULL WHERE singleton=1")

    def begin(self, epoch, op_id):
        """Commit the admission before external dispatch; never replay an ID."""
        if not _match(OP, op_id):
            raise AdmissionError("ADMISSION_OP_INVALID")
        receipt = AdmissionReceipt(epoch, uuid4().hex, op_id)
        with self._db(write=True) as db:
            if self._for_epoch(db, epoch)[1] != "open":
                raise AdmissionError("ADMISSION_BLOCKED")
            if db.execute("SELECT 1 FROM receipt WHERE op_id=?", (op_id,)).fetchone():
                raise AdmissionError("ADMISSION_OP_USED")
            db.execute("INSERT INTO receipt VALUES (?,?,?,NULL)", (receipt.id, epoch, op_id))
        return receipt

    @staticmethod
    def _active(db, receipt):
        return db.execute("SELECT epoch,op_id,terminal FROM receipt WHERE id=?", (receipt.id,)).fetchone() == (
            receipt.epoch, receipt.op_id, None)

    @staticmethod
    def _execution(db, receipt):
        row = db.execute("SELECT owner,conversation,request_id,turn_id FROM execution WHERE id=?",
                         (receipt.id,)).fetchone()
        if row is None:
            return None
        binding = ExecutionBinding(*row)
        if not _execution_valid(binding):
            raise AdmissionError("ADMISSION_RECOVERY_REQUIRED")
        return binding

    def bind_execution(self, epoch, receipt, binding):
        """Record trusted, exact correlation once; never reconstruct from a retry."""
        _validate_receipt(receipt)
        if not _execution_valid(binding):
            raise AdmissionError("ADMISSION_EXECUTION_INVALID")
        with self._db(write=True) as db:
            self._for_epoch(db, epoch)
            if receipt.epoch != epoch or not self._active(db, receipt):
                raise AdmissionError("ADMISSION_RECEIPT_STALE")
            existing = self._execution(db, receipt)
            if existing is not None:
                if existing != binding:
                    raise AdmissionError("ADMISSION_EXECUTION_CONFLICT")
                return
            db.execute("INSERT INTO execution VALUES (?,?,?,?,?)",
                       (receipt.id, binding.owner, binding.conversation, binding.request_id, binding.turn_id))

    def binding_for(self, epoch, receipt):
        _validate_receipt(receipt)
        with self._db() as db:
            self._for_epoch(db, epoch)
            if not self._active(db, receipt):
                return None
            return self._execution(db, receipt)

    def reconcile(self, epoch, receipt, *, canonical):
        """Check exact canonical evidence; no blind caller-supplied status.

        The host owns the receipt-to-canonical-task correlation; a route
        response, missing row, or proof with active execution is insufficient.
        """
        _validate_receipt(receipt)
        with self._db(write=True) as db:
            self._for_epoch(db, epoch)
            if not self._active(db, receipt):
                return False
            try:
                proof = canonical(receipt)
            except Exception:
                return False
            if (type(proof) is not TerminalEvidence or proof.receipt != receipt
                    or proof.scope != "workspace" or proof.active is not False
                    or type(proof.status) is not str or proof.status not in TERMINAL
                    or proof.execution != self._execution(db, receipt)):
                return False
            db.execute("UPDATE receipt SET terminal=? WHERE id=?", (proof.status, receipt.id))
            return True

    def block(self, epoch, binding):
        if not _match(DIGEST, binding):
            raise AdmissionError("ADMISSION_BINDING_INVALID")
        lease = AdmissionLease(epoch, uuid4().hex, binding)
        with self._db(write=True) as db:
            if self._for_epoch(db, epoch)[1] != "open":
                raise AdmissionError("ADMISSION_BLOCK_CONFLICT")
            db.execute("UPDATE control SET phase='blocked',token=?,binding=? WHERE singleton=1",
                       (lease.token, binding))
        return lease

    def try_drained(self, lease):
        with self._db(write=True) as db:
            self._for_lease(db, lease)
            if self._count(db):
                return False
            db.execute("UPDATE control SET phase='committing' WHERE singleton=1")
            return True

    def held(self, lease):
        """Check exact, current committing lease and no unsettled receipts."""
        with self._db() as db:
            try:
                return self._for_lease(db, lease) == "committing" and self._count(db) == 0
            except AdmissionError as exc:
                if str(exc) in ("ADMISSION_EPOCH_STALE", "ADMISSION_LEASE_STALE"):
                    return False
                raise

    def uncertain(self, lease):
        with self._db(write=True) as db:
            self._for_lease(db, lease)
            db.execute("UPDATE control SET phase='recovery',token=NULL WHERE singleton=1")

    def resume(self, lease, *, verify):
        with self._db(write=True) as db:
            if (self._for_lease(db, lease) != "committing" or self._count(db)
                    or not _verified(verify, lease)):
                raise AdmissionError("ADMISSION_RESUME_UNVERIFIED")
            db.execute("UPDATE control SET phase='open',token=NULL,binding=NULL WHERE singleton=1")
