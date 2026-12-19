"""Single-owner SQLite grants and crash-conservative message outbox.

The trusted runtime thread owns this store and serializes grant changes with
dispatch. This is not an authentication boundary. The owner lock is a separate
SQLite write transaction, released by the OS on process exit. A crashed
dispatch is ambiguous and is never automatically retried.
"""
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path
import hashlib
import os
import re
import sqlite3
import stat
import time
from uuid import uuid4

from connection_manager import ConnectionRef, DeliveryRef
from msnp_roster import address
from msnp_wire import ProtocolError, text_payload


def actor_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:email|telegram):[A-Za-z0-9._@-]{1,128}", value):
        raise ValueError("Invalid authenticated actor identifier")
    return value


def request_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value):
        raise ValueError("Invalid request identifier")
    return value


def job_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value):
        raise ValueError("Invalid job identifier")
    return value


def route(provider, account, peer):
    if provider not in ("crosstalk", "selfhost"):
        raise ValueError("Invalid MSN provider")
    account, peer = address(account), address(peer)
    if account == peer:
        raise ValueError("Cannot address own account")
    return provider, account, peer


@dataclass(frozen=True)
class JobView:
    id: str
    actor: str
    provider: str
    account: str
    peer: str
    request_id: str
    status: str
    created_at: int
    updated_at: int


def _private_file(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    if not path.is_file():
        raise ValueError("Outbox must be a regular local file")
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise PermissionError("Outbox file must be private (0600)")


_SCHEMA = (
    """CREATE TABLE grants (
        actor TEXT NOT NULL, provider TEXT NOT NULL, account TEXT NOT NULL, peer TEXT NOT NULL,
        epoch INTEGER NOT NULL CHECK(epoch>0), enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
        PRIMARY KEY(actor,provider,account,peer))""",
    """CREATE TABLE jobs (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, provider TEXT NOT NULL, account TEXT NOT NULL,
        peer TEXT NOT NULL, request_id TEXT NOT NULL, grant_epoch INTEGER NOT NULL,
        body TEXT, body_digest TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending','dispatching','awaiting_ack','sent','unknown','cancelled')),
        connection_generation TEXT, delivery_generation TEXT,
        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
        UNIQUE(actor,request_id), UNIQUE(delivery_generation),
        CHECK((status='pending' AND body IS NOT NULL) OR (status!='pending' AND body IS NULL)))""",
    "CREATE INDEX jobs_actor_time ON jobs(actor,created_at,id)",
    "CREATE INDEX jobs_route_state ON jobs(provider,account,status)",
)


class DurableOutbox:
    """Owned by one thread/process. Close explicitly; no external DB writers."""

    def __init__(self, path):
        path = Path(path).expanduser().resolve()
        lock_path = path.with_name(path.name + ".owner.sqlite")
        self._lock = self._db = None
        try:
            _private_file(lock_path)
            self._lock = sqlite3.connect(lock_path, timeout=0, isolation_level=None)
            # No second owner may recover in-flight jobs or send from this DB.
            try:
                self._lock.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                raise RuntimeError("Outbox already owned or unavailable") from None
            _private_file(path)
            self._db = sqlite3.connect(path, timeout=3, isolation_level=None)
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA journal_mode=DELETE")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA secure_delete=ON")
            with self._tx() as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone():
                        raise ValueError("Unrecognized outbox schema")
                    for statement in _SCHEMA:
                        db.execute(statement)
                    db.execute("PRAGMA user_version=1")
                elif version != 1:
                    raise ValueError("Unsupported outbox schema")
                self._recover(db)
        except BaseException:
            self._release()
            raise

    @contextmanager
    def _tx(self):
        if self._db is None:
            raise RuntimeError("Outbox closed")
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield self._db
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    @staticmethod
    def _recover(db):
        db.execute("""UPDATE jobs SET status='unknown', body=NULL, updated_at=?
                      WHERE status IN ('dispatching','awaiting_ack')""", (int(time.time()),))

    def _release(self):
        try:
            if self._db is not None:
                self._db.close()
                self._db = None
        finally:
            if self._lock is not None:
                self._lock.close()
                self._lock = None

    def close(self):
        try:
            if self._db is not None:
                with self._tx() as db:
                    self._recover(db)
        finally:
            self._release()

    @staticmethod
    def _view(row):
        return JobView(*(row[k] for k in ("id","actor","provider","account","peer","request_id",
                                          "status","created_at","updated_at")))

    @staticmethod
    def _owned(db, actor, job_id):
        row = db.execute("SELECT * FROM jobs WHERE id=? AND actor=?", (job_id, actor)).fetchone()
        if row is None:
            raise PermissionError("Job unavailable")
        return row

    @staticmethod
    def _grant(db, actor, destination):
        return db.execute("""SELECT epoch,enabled FROM grants
                             WHERE actor=? AND provider=? AND account=? AND peer=?""",
                          (actor, *destination)).fetchone()

    def grant(self, actor, provider, account, peer):
        actor, destination = actor_id(actor), route(provider, account, peer)
        with self._tx() as db:
            db.execute("""INSERT INTO grants VALUES(?,?,?,?,1,1)
                          ON CONFLICT(actor,provider,account,peer) DO UPDATE
                          SET epoch=epoch+CASE WHEN enabled=0 THEN 1 ELSE 0 END,enabled=1""",
                       (actor, *destination))

    def granted(self, actor, provider, account, peer):
        actor, destination = actor_id(actor), route(provider, account, peer)
        with self._tx() as db:
            grant = self._grant(db, actor, destination)
            return grant is not None and bool(grant["enabled"])

    def pending_jobs(self, actor, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid job list limit")
        with self._tx() as db:
            return tuple(self._view(row) for row in db.execute(
                "SELECT * FROM jobs WHERE actor=? AND status='pending' ORDER BY created_at,id LIMIT ?",
                (actor_id(actor), limit)))

    def revoke(self, actor, provider, account, peer):
        actor, destination = actor_id(actor), route(provider, account, peer)
        with self._tx() as db:
            db.execute("""UPDATE grants SET epoch=epoch+1,enabled=0
                          WHERE actor=? AND provider=? AND account=? AND peer=? AND enabled=1""",
                       (actor, *destination))
            return db.execute("""UPDATE jobs SET status='cancelled',body=NULL,updated_at=?
                         WHERE actor=? AND provider=? AND account=? AND peer=? AND status='pending'""",
                       (int(time.time()), actor, *destination)).rowcount

    def enqueue(self, actor, provider, account, peer, request_id, text):
        actor, destination = actor_id(actor), route(provider, account, peer)
        request_id = request_key(request_id)
        if not isinstance(text, str) or len(text) > 1200:
            raise ValueError("Invalid or oversized message")
        payload = text_payload(text)
        digest = hashlib.sha256(payload).hexdigest()
        with self._tx() as db:
            existing = db.execute("SELECT * FROM jobs WHERE actor=? AND request_id=?",
                                  (actor, request_id)).fetchone()
            if existing is not None:
                if (*destination, digest) != tuple(existing[k] for k in
                                                    ("provider","account","peer","body_digest")):
                    raise ProtocolError("Request identifier already used for different content or route")
                # Repeated webhook/request is a read, never another send.
                return self._view(existing)
            grant = self._grant(db, actor, destination)
            if grant is None or not grant["enabled"]:
                raise PermissionError("No independent MSN send grant")
            if db.execute("SELECT count(*) FROM jobs WHERE status='pending'").fetchone()[0] >= 10000:
                raise ProtocolError("Outbox pending capacity reached")
            if db.execute("SELECT count(*) FROM jobs WHERE actor=? AND status='pending'", (actor,)).fetchone()[0] >= 1000:
                raise ProtocolError("Actor pending capacity reached")
            ident, now = uuid4().hex, int(time.time())
            db.execute("""INSERT INTO jobs(id,actor,provider,account,peer,request_id,grant_epoch,body,
                         body_digest,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?)""",
                       (ident, actor, *destination, request_id, grant["epoch"], text, digest, now, now))
            return self._view(self._owned(db, actor, ident))

    def status(self, actor, job_id):
        with self._tx() as db:
            return self._view(self._owned(db, actor_id(actor), job_key(job_id)))

    def list_jobs(self, actor, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid job list limit")
        with self._tx() as db:
            return tuple(self._view(row) for row in db.execute(
                "SELECT * FROM jobs WHERE actor=? ORDER BY created_at DESC,id DESC LIMIT ?",
                (actor_id(actor), limit)))

    def cancel(self, actor, job_id):
        actor, job_id = actor_id(actor), job_key(job_id)
        with self._tx() as db:
            self._owned(db, actor, job_id)
            db.execute("UPDATE jobs SET status='cancelled',body=NULL,updated_at=? WHERE id=? AND status='pending'",
                       (int(time.time()), job_id))
            return self._view(self._owned(db, actor, job_id))

    def reserve(self, actor, job_id, ref):
        """Commit a one-shot dispatch marker BEFORE touching a network socket.

        Caller must already have checked chat readiness on the owner thread.
        Never return a terminal job to pending. Source grant is rechecked here.
        """
        actor, job_id = actor_id(actor), job_key(job_id)
        if not isinstance(ref, ConnectionRef):
            raise ValueError("Connection reference required")
        with self._tx() as db:
            row = self._owned(db, actor, job_id)
            if (row["provider"], row["account"]) != (ref.provider, ref.account):
                raise PermissionError("Job belongs to a different MSN service/account")
            if row["status"] != "pending":
                return None
            grant = self._grant(db, actor, (row["provider"], row["account"], row["peer"]))
            if grant is None or not grant["enabled"] or grant["epoch"] != row["grant_epoch"]:
                db.execute("UPDATE jobs SET status='cancelled',body=NULL,updated_at=? WHERE id=?",
                           (int(time.time()), job_id))
                return None
            db.execute("""UPDATE jobs SET status='dispatching',body=NULL,connection_generation=?,updated_at=?
                          WHERE id=?""", (ref.generation, int(time.time()), job_id))
            return row["peer"], row["body"]

    def submitted(self, actor, job_id, delivery):
        actor, job_id = actor_id(actor), job_key(job_id)
        if not isinstance(delivery, DeliveryRef):
            raise ValueError("Delivery reference required")
        with self._tx() as db:
            row = self._owned(db, actor, job_id)
            if (row["status"] != "dispatching" or
                (row["provider"],row["account"],row["peer"],row["connection_generation"]) !=
                (delivery.connection.provider,delivery.connection.account,delivery.peer,delivery.connection.generation)):
                raise RuntimeError("Delivery and durable job do not match")
            db.execute("""UPDATE jobs SET status='awaiting_ack',delivery_generation=?,updated_at=?
                          WHERE id=?""", (delivery.generation, int(time.time()), job_id))
            return self._view(self._owned(db, actor, job_id))

    def ambiguous(self, actor, job_id):
        actor, job_id = actor_id(actor), job_key(job_id)
        with self._tx() as db:
            self._owned(db, actor, job_id)
            db.execute("""UPDATE jobs SET status='unknown',body=NULL,updated_at=?
                          WHERE id=? AND status IN ('dispatching','awaiting_ack')""",
                       (int(time.time()), job_id))

    def record_event(self, event):
        ref = event.connection
        if event.kind in ("sent", "unknown") and event.delivery is not None:
            d = event.delivery
            if d.connection != ref:
                raise RuntimeError("Inconsistent delivery event")
            with self._tx() as db:
                db.execute("""UPDATE jobs SET status=?,updated_at=? WHERE status='awaiting_ack'
                              AND provider=? AND account=? AND peer=? AND connection_generation=? AND delivery_generation=?""",
                           (event.kind,int(time.time()),ref.provider,ref.account,d.peer,ref.generation,d.generation))
        elif event.kind == "disconnected":
            with self._tx() as db:
                db.execute("""UPDATE jobs SET status='unknown',updated_at=? WHERE status IN ('dispatching','awaiting_ack')
                              AND provider=? AND account=? AND connection_generation=?""",
                           (int(time.time()),ref.provider,ref.account,ref.generation))
