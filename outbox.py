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
from outbound_policy import DEFAULT_POLICY, OutboundPolicy, PolicyRejected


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
    rejection: str | None = None


@dataclass(frozen=True)
class InboxView:
    id: str
    actor: str
    provider: str
    account: str
    peer: str
    status: str
    created_at: int
    updated_at: int


@dataclass(frozen=True)
class TelegramRouteStats:
    granted: bool
    outgoing_pending: int = 0
    outgoing_in_flight: int = 0
    incoming_pending: int = 0
    incoming_in_flight: int = 0
    outgoing: tuple[JobView,...] = ()
    incoming: tuple[InboxView,...] = ()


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


MAX_PENDING_JOBS = 10000
MAX_PENDING_PER_ACTOR = 1000
MAX_INBOX_PENDING = 10000
MAX_INBOX_PER_ACTOR = 1000
TELEGRAM_OUTBOUND_TTL = 24*60*60
INBOX_TTL = 24*60*60
INBOX_HISTORY_TTL = 7*24*60*60
MAX_INBOX_HISTORY = 10000


class OutboxCapacity(ProtocolError):
    """Known rejection before a job was created; never a fatal adapter error."""


class RevisionConflict(ProtocolError):
    """A stale grant or conflicting idempotency key; never retry blindly."""


_EMAIL_SCHEMA = (
    "CREATE TABLE grant_revision (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL)",
    "INSERT INTO grant_revision VALUES(1,0)",
    "CREATE TABLE actor_versions (actor TEXT PRIMARY KEY, version INTEGER NOT NULL)",
    "CREATE TABLE email_routes (provider TEXT NOT NULL, account TEXT NOT NULL, peer TEXT NOT NULL, PRIMARY KEY(provider,account,peer))",
    "CREATE INDEX jobs_actor_route ON jobs(actor,provider,account,peer,created_at,id)",
)


class DurableOutbox:
    """Owned by one thread/process. Close explicitly; no external DB writers."""

    def __init__(self, path, *, outbound_policy=DEFAULT_POLICY):
        if not isinstance(outbound_policy,OutboundPolicy):
            raise ValueError("Invalid outbound policy")
        self._policy=outbound_policy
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
                if version in (0, 1):
                    for statement in _EMAIL_SCHEMA:
                        db.execute(statement)
                    db.execute("PRAGMA user_version=2")
                if version in (0,1,2):
                    db.execute("ALTER TABLE jobs ADD COLUMN rejection TEXT CHECK(rejection IS NULL OR rejection IN ('policy_blocked','rate_limited'))")
                    db.execute("PRAGMA user_version=3")
                elif version not in (3,4,5,6):
                    raise ValueError("Unsupported outbox schema")
                if version in (0,1,2,3):
                    db.execute("""CREATE TABLE auto_contacts (
                        provider TEXT NOT NULL,account TEXT NOT NULL,peer TEXT NOT NULL,
                        contact TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),
                        actor TEXT UNIQUE,PRIMARY KEY(provider,account,peer))""")
                    db.execute("PRAGMA user_version=4")
                if version in (0,1,2,3,4):
                    db.execute("""CREATE TABLE telegram_inbox (
                        id TEXT PRIMARY KEY, actor TEXT NOT NULL, provider TEXT NOT NULL,
                        account TEXT NOT NULL, peer TEXT NOT NULL, grant_version INTEGER NOT NULL,
                        body TEXT, status TEXT NOT NULL CHECK(status IN
                        ('pending','dispatching','sent','unknown','rejected','cancelled','expired')),
                        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                        CHECK((status='pending' AND body IS NOT NULL) OR (status!='pending' AND body IS NULL)))""")
                    db.execute("CREATE INDEX inbox_scope ON telegram_inbox(provider,account,status)")
                    db.execute("CREATE INDEX inbox_actor ON telegram_inbox(actor,status)")
                    db.execute("PRAGMA user_version=5")
                if version in (0,1,2,3,4,5):
                    # Preserve existing status constraints and request IDs;
                    # expiry is a distinct terminal reason for cancellation.
                    db.execute("""ALTER TABLE jobs ADD COLUMN expired_at INTEGER
                        CHECK(expired_at IS NULL OR status='cancelled')""")
                    db.execute("CREATE INDEX jobs_pending_created ON jobs(status,created_at)")
                    db.execute("PRAGMA user_version=6")
                self._recover(db)
                self._maintain_inbox(db)
                self._expire_telegram_jobs(db)
                # A former version/config may have queued content now blocked.
                # Cancel without network access, before starting any adapter.
                for row in db.execute("SELECT id,body FROM jobs WHERE status='pending'").fetchall():
                    try:
                        self._check_queued(row["body"])
                    except PolicyRejected as exc:
                        self._reject_pending(db,row["id"],exc.code)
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

    def _check_queued(self, body):
        try:
            text_payload(body)
        except ProtocolError:
            raise PolicyRejected() from None
        self._policy.check(body)

    @staticmethod
    def _recover(db):
        db.execute("""UPDATE jobs SET status='unknown', body=NULL, updated_at=?
                      WHERE status IN ('dispatching','awaiting_ack')""", (int(time.time()),))
        db.execute("""UPDATE telegram_inbox SET status='unknown',body=NULL,updated_at=?
                      WHERE status='dispatching'""",(int(time.time()),))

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
                                          "status","created_at","updated_at")),
                       rejection="expired" if row["expired_at"] is not None else row["rejection"])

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

    @staticmethod
    def _revision(db):
        return db.execute("SELECT revision FROM grant_revision WHERE id=1").fetchone()[0]

    @staticmethod
    def _version(db, actor):
        row = db.execute("SELECT version FROM actor_versions WHERE actor=?", (actor,)).fetchone()
        return row[0] if row else 0

    @staticmethod
    def _bump(db, actor):
        db.execute("UPDATE grant_revision SET revision=revision+1 WHERE id=1")
        db.execute("""UPDATE telegram_inbox SET status='cancelled',body=NULL,updated_at=?
                    WHERE actor=? AND status='pending'""",(int(time.time()),actor))
        db.execute("""INSERT INTO actor_versions VALUES(?,1)
                      ON CONFLICT(actor) DO UPDATE SET version=version+1""", (actor,))

    @staticmethod
    def _grant_write(db, actor, destination):
        db.execute("""INSERT INTO grants VALUES(?,?,?,?,1,1)
                      ON CONFLICT(actor,provider,account,peer) DO UPDATE
                      SET epoch=epoch+CASE WHEN enabled=0 THEN 1 ELSE 0 END,enabled=1""",
                   (actor, *destination))

    @staticmethod
    def _revoke_write(db, actor, destination):
        # Revoking a dynamic bridge grant must not cause it to be restored
        # from the persistent automatic-contact catalog after reconnect.
        db.execute("UPDATE auto_contacts SET actor=NULL WHERE actor=? AND provider=? AND account=? AND peer=?",(actor,*destination))
        db.execute("""UPDATE grants SET epoch=epoch+1,enabled=0
                      WHERE actor=? AND provider=? AND account=? AND peer=? AND enabled=1""",
                   (actor, *destination))
        return db.execute("""UPDATE jobs SET status='cancelled',body=NULL,updated_at=?
                     WHERE actor=? AND provider=? AND account=? AND peer=? AND status='pending'""",
                   (int(time.time()), actor, *destination)).rowcount

    def grant(self, actor, provider, account, peer):
        actor, destination = actor_id(actor), route(provider, account, peer)
        with self._tx() as db:
            self._grant_write(db, actor, destination)
            self._bump(db, actor)

    def auto_contacts(self):
        with self._tx() as db:
            return tuple(tuple(r) for r in db.execute(
                "SELECT provider,account,peer,contact,revision,actor FROM auto_contacts ORDER BY provider,account,peer"))

    def activate_auto_contact(self, provider, account, peer, contact, revision, actor=None):
        destination=route(provider,account,peer)
        if (not isinstance(contact,str) or not re.fullmatch(r"[a-f0-9]{32}",contact)
                or type(revision) is not int or revision<1):
            raise ValueError("Invalid verified contact")
        if actor is not None and (not isinstance(actor,str) or not re.fullmatch(r"telegram:[1-9][0-9]*\.[1-9][0-9]*",actor)):
            raise ValueError("Invalid automatic Telegram actor")
        if actor is not None:
            actor_id(actor)
        with self._tx() as db:
            old=db.execute("SELECT actor FROM auto_contacts WHERE provider=? AND account=? AND peer=?",destination).fetchone()
            if old is None and db.execute("SELECT count(*) FROM auto_contacts").fetchone()[0]>=200:
                raise PermissionError("Automatic contact limit")
            if actor is not None and db.execute("SELECT 1 FROM auto_contacts WHERE actor=? AND NOT(provider=? AND account=? AND peer=?)",
                                                (actor,*destination)).fetchone():
                raise PermissionError("Ambiguous automatic Telegram binding")
            if old is not None and old[0] is not None:
                self._revoke_write(db,old[0],destination)
                self._bump(db,old[0])
            db.execute("""INSERT INTO auto_contacts VALUES(?,?,?,?,?,?)
                ON CONFLICT(provider,account,peer) DO UPDATE SET contact=excluded.contact,
                revision=excluded.revision,actor=excluded.actor""",(*destination,contact,revision,actor))
            if actor is not None:
                # New verified proof, new authorization epoch; old queued
                # messages may not be revived by a re-verification.
                self._revoke_write(db,actor,destination)
                db.execute("UPDATE auto_contacts SET actor=? WHERE provider=? AND account=? AND peer=?",(actor,*destination))
                self._grant_write(db,actor,destination)
                self._bump(db,actor)

    def drop_auto_contact(self, provider, account, peer):
        destination=route(provider,account,peer)
        with self._tx() as db:
            old=db.execute("SELECT actor FROM auto_contacts WHERE provider=? AND account=? AND peer=?",destination).fetchone()
            if old is not None:
                if old[0] is not None:
                    self._revoke_write(db,old[0],destination)
                    self._bump(db,old[0])
                db.execute("DELETE FROM auto_contacts WHERE provider=? AND account=? AND peer=?",destination)

    def configure_email_routes(self, destinations):
        """Persist the owner's config catalog, invalidate stale pages and revoke
        removed routes. Never re-enable a grant when a route is re-added."""
        destinations = {route(*d) for d in destinations}
        with self._tx() as db:
            previous = {tuple(row) for row in db.execute("SELECT * FROM email_routes")}
            if previous != destinations:
                db.execute("DELETE FROM email_routes")
                db.executemany("INSERT INTO email_routes VALUES(?,?,?)", sorted(destinations))
                db.execute("UPDATE grant_revision SET revision=revision+1 WHERE id=1")
            rows = db.execute("""SELECT actor,provider,account,peer FROM grants
                                 WHERE actor LIKE 'email:%' AND enabled=1""").fetchall()
            for row in rows:
                actor, *destination = row
                if tuple(destination) not in destinations:
                    self._revoke_write(db, actor, destination)
                    self._bump(db, actor)

    def configure_telegram_bindings(self, bindings):
        """One configured bot per unified host. Revoke removed/moved bindings
        before starting its worker. Disabled adapter leaves grants unchanged."""
        allowed = set()
        for actor,provider,account,peer in bindings:
            actor = actor_id(actor)
            if not re.fullmatch(r"telegram:[1-9][0-9]*\.[1-9][0-9]*",actor):
                raise ValueError("Invalid Telegram binding actor")
            allowed.add((actor,*route(provider,account,peer)))
        with self._tx() as db:
            allowed.update(tuple(row) for row in db.execute("SELECT actor,provider,account,peer FROM auto_contacts WHERE actor IS NOT NULL"))
            rows = db.execute("""SELECT actor,provider,account,peer FROM grants
                                 WHERE actor LIKE 'telegram:%' AND enabled=1""").fetchall()
            for row in rows:
                actor,*destination = row
                if tuple(row) not in allowed:
                    self._revoke_write(db,actor,destination)
                    self._bump(db,actor)

    def telegram_grant(self, actor, provider, account, peer, allowed, version):
        actor,destination = actor_id(actor),route(provider,account,peer)
        if (not re.fullmatch(r"telegram:[1-9][0-9]*\.[1-9][0-9]*",actor) or
                type(allowed) is not bool or type(version) is not int or not 0<=version<=2**53-1):
            raise ValueError("Invalid Telegram grant")
        with self._tx() as db:
            if self._version(db,actor)!=version:
                raise RevisionConflict("Authorization state changed")
            if allowed:
                self._grant_write(db,actor,destination)
            else:
                self._revoke_write(db,actor,destination)
            self._bump(db,actor)

    def telegram_grant_view(self, actor, provider, account, peer):
        actor,destination = actor_id(actor),route(provider,account,peer)
        with self._tx() as db:
            row = self._grant(db,actor,destination)
            return self._version(db,actor), bool(row and row["enabled"])

    def telegram_route_stats(self,actor,provider,account,peer):
        """One route-specific snapshot; no bodies, addresses from other routes,
        or history for an actor without an enabled grant."""
        actor,destination=actor_id(actor),route(provider,account,peer)
        if not re.fullmatch(r"telegram:[1-9][0-9]*\.[1-9][0-9]*",actor):
            raise ValueError("Invalid Telegram actor")
        scope=(actor,*destination)
        where="actor=? AND provider=? AND account=? AND peer=?"
        with self._tx() as db:
            grant=self._grant(db,actor,destination)
            if grant is None or not grant["enabled"]:
                return TelegramRouteStats(False)
            self._expire_telegram_jobs(db)
            self._maintain_inbox(db)
            out_counts=dict(db.execute(f"""SELECT status,count(*) FROM jobs WHERE {where}
                AND status IN ('pending','dispatching','awaiting_ack') GROUP BY status""",scope))
            in_counts=dict(db.execute(f"""SELECT status,count(*) FROM telegram_inbox WHERE {where}
                AND status IN ('pending','dispatching') GROUP BY status""",scope))
            outgoing=tuple(self._view(r) for r in db.execute(
                f"SELECT * FROM jobs WHERE {where} ORDER BY rowid DESC LIMIT 5",scope))
            incoming=tuple(self._inbox_view(r) for r in db.execute(
                f"SELECT * FROM telegram_inbox WHERE {where} ORDER BY rowid DESC LIMIT 5",scope))
            return TelegramRouteStats(True,out_counts.get("pending",0),
                out_counts.get("dispatching",0)+out_counts.get("awaiting_ack",0),
                in_counts.get("pending",0),in_counts.get("dispatching",0),outgoing,incoming)

    def telegram_receive_grants(self, provider, account, peer):
        """Capture active grant versions for this incoming route, not text."""
        destination = route(provider, account, peer)
        with self._tx() as db:
            return tuple(tuple(row) for row in db.execute(
                """SELECT g.actor,coalesce(v.version,0) FROM grants g LEFT JOIN actor_versions v USING(actor)
                   WHERE g.actor LIKE 'telegram:%' AND g.enabled=1
                   AND g.provider=? AND g.account=? AND g.peer=?""", destination))

    @staticmethod
    def _expire_telegram_jobs(db, now=None):
        """Never send stale TG text; keep request IDs for crash deduplication."""
        now=int(time.time()) if now is None else now
        db.execute("""UPDATE jobs SET status='cancelled',body=NULL,expired_at=?,updated_at=?
                      WHERE status='pending' AND actor LIKE 'telegram:%'
                      AND (created_at<=? OR created_at>?)""",
                   (now,now,now-TELEGRAM_OUTBOUND_TTL,now))

    @staticmethod
    def _maintain_inbox(db):
        now=int(time.time())
        # A backwards clock jump must not extend the lifetime of private text.
        db.execute("""UPDATE telegram_inbox SET status='expired',body=NULL,updated_at=?
                    WHERE status='pending' AND (created_at<=? OR created_at>?)""",
                   (now,now-INBOX_TTL,now))
        db.execute("""DELETE FROM telegram_inbox WHERE status NOT IN ('pending','dispatching')
                    AND updated_at<=?""",(now-INBOX_HISTORY_TTL,))
        db.execute("""DELETE FROM telegram_inbox WHERE rowid IN
                    (SELECT rowid FROM telegram_inbox WHERE status NOT IN ('pending','dispatching')
                    ORDER BY rowid DESC LIMIT -1 OFFSET ?)""",(MAX_INBOX_HISTORY,))

    @staticmethod
    def _inbox_view(row):
        return InboxView(*(row[k] for k in ("id","actor","provider","account","peer","status",
                                            "created_at","updated_at")))

    @staticmethod
    def _inbox_owned(db, ident):
        row=db.execute("SELECT * FROM telegram_inbox WHERE id=?",(job_key(ident),)).fetchone()
        if row is None:
            raise PermissionError("Inbox item unavailable")
        return row

    @staticmethod
    def _cancel_inbox(db,ident):
        db.execute("""UPDATE telegram_inbox SET status='cancelled',body=NULL,updated_at=?
                      WHERE id=? AND status='pending'""",(int(time.time()),ident))

    def maintain_inbox(self):
        with self._tx() as db:
            self._maintain_inbox(db)

    def maintain_queues(self):
        with self._tx() as db:
            self._maintain_inbox(db)
            self._expire_telegram_jobs(db)

    def reconcile_inbox(self, routes):
        """Cancel pending text for removed/disabled receive routes."""
        allowed=set(routes)
        with self._tx() as db:
            self._maintain_inbox(db)
            for row in db.execute("SELECT id,actor,provider,account,peer FROM telegram_inbox WHERE status='pending'").fetchall():
                if tuple(row)[1:] not in allowed:
                    self._cancel_inbox(db,row["id"])

    def cancel_inbox_route(self,provider,account,peer):
        with self._tx() as db:
            db.execute("""UPDATE telegram_inbox SET status='cancelled',body=NULL,updated_at=?
                          WHERE provider=? AND account=? AND peer=? AND status='pending'""",
                       (int(time.time()),*route(provider,account,peer)))

    def capture_inbox(self,actor,provider,account,peer,body):
        """Persist accepted private text before any outbound Telegram attempt."""
        actor,destination=actor_id(actor),route(provider,account,peer)
        from telegram_bot import valid_message
        if not re.fullmatch(r"telegram:[1-9][0-9]*\.[1-9][0-9]*",actor) or not valid_message(body):
            raise ValueError("Invalid Telegram inbox message")
        with self._tx() as db:
            self._maintain_inbox(db)
            grant=self._grant(db,actor,destination)
            if grant is None or not grant["enabled"]:
                return None
            if (db.execute("SELECT count(*) FROM telegram_inbox WHERE status='pending'").fetchone()[0]>=MAX_INBOX_PENDING or
                db.execute("SELECT count(*) FROM telegram_inbox WHERE actor=? AND status='pending'",(actor,)).fetchone()[0]>=MAX_INBOX_PER_ACTOR):
                raise OutboxCapacity("Telegram inbox full")
            ident,now=uuid4().hex,int(time.time())
            db.execute("INSERT INTO telegram_inbox VALUES(?,?,?,?,?,?,?,'pending',?,?)",
                       (ident,actor,*destination,self._version(db,actor),body,now,now))
            return ident

    def pending_inbox(self,provider,account,bot_id,limit):
        with self._tx() as db:
            self._maintain_inbox(db)
            return tuple(self._inbox_view(r) for r in db.execute(
                """SELECT * FROM telegram_inbox WHERE provider=? AND account=?
                AND actor LIKE ? AND status='pending' ORDER BY rowid LIMIT ?""",
                (provider,account,f"telegram:{bot_id}.%",limit)))

    def claim_inbox(self,ident,provider,account,bot_id,allowed_routes):
        """Atomically claim once, clear text from storage, then return to adapter."""
        with self._tx() as db:
            self._maintain_inbox(db)
            # A previously listed pending item may expire, be revoked, or
            # get pruned before this separate owner command runs.
            row=db.execute("SELECT * FROM telegram_inbox WHERE id=?",(job_key(ident),)).fetchone()
            if row is None:
                return None
            actor=row["actor"]
            destination=tuple(row[k] for k in ("provider","account","peer"))
            if (row["status"]!="pending" or destination[:2]!=(provider,account)
                    or not actor.startswith(f"telegram:{bot_id}.")):
                return None
            grant=self._grant(db,actor,destination)
            if ((actor,*destination) not in allowed_routes or grant is None or not grant["enabled"]
                    or row["grant_version"]!=self._version(db,actor)):
                self._cancel_inbox(db,ident)
                return None
            db.execute("UPDATE telegram_inbox SET status='dispatching',body=NULL,updated_at=? WHERE id=?",
                       (int(time.time()),ident))
            return actor,row["body"]

    def finish_inbox(self,ident,status):
        if status not in ("sent","unknown","rejected","cancelled"):
            raise ValueError("Invalid receive delivery result")
        with self._tx() as db:
            row=self._inbox_owned(db,ident)
            if row["status"]=="dispatching":
                db.execute("UPDATE telegram_inbox SET status=?,updated_at=? WHERE id=?",
                           (status,int(time.time()),ident))
            self._maintain_inbox(db)

    def inbox_history(self,actor,provider,account,peer,limit):
        with self._tx() as db:
            self._maintain_inbox(db)
            return tuple(self._inbox_view(r) for r in db.execute(
                """SELECT * FROM telegram_inbox WHERE actor=? AND provider=? AND account=? AND peer=?
                   ORDER BY rowid DESC LIMIT ?""",(actor_id(actor),*route(provider,account,peer),limit)))

    def email_snapshot(self):
        with self._tx() as db:
            return self._revision(db), tuple(tuple(row) for row in db.execute(
                "SELECT * FROM email_routes ORDER BY provider,account,peer"))

    def grant_version(self, actor):
        with self._tx() as db:
            return self._version(db, actor_id(actor))

    def email_grant(self, actor, provider, account, peer, allowed, version, revision):
        actor, destination = actor_id(actor), route(provider, account, peer)
        if (not actor.startswith("email:") or type(allowed) is not bool or
                any(type(n) is not int or not 0 <= n <= 2**53-1 for n in (version, revision))):
            raise ValueError("Invalid Email grant")
        with self._tx() as db:
            if version != self._version(db, actor) or revision != self._revision(db):
                raise RevisionConflict("Authorization state changed")
            if db.execute("SELECT 1 FROM email_routes WHERE provider=? AND account=? AND peer=?",
                          destination).fetchone() is None:
                raise PermissionError("Contact is not registered")
            if allowed:
                self._grant_write(db, actor, destination)
            else:
                self._revoke_write(db, actor, destination)
            self._bump(db, actor)

    def revoke_telegram_outside_peers(self,provider,account,peers):
        """Explicit local allow-list removal also revokes send-only bindings."""
        if provider not in ("crosstalk","selfhost"):
            raise ValueError("Invalid MSN provider")
        account=address(account)
        allowed={address(peer) for peer in peers}
        with self._tx() as db:
            rows=db.execute("""SELECT actor,peer FROM grants WHERE provider=? AND account=?
                AND actor LIKE 'telegram:%' AND enabled=1""",(provider,account)).fetchall()
            for actor,peer in rows:
                if peer not in allowed:
                    self._revoke_write(db,actor,(provider,account,peer))
                    self._bump(db,actor)

    def revoke_destination(self,provider,account,peer):
        """Revoke all independent grants for a deleted/blocked MSN contact."""
        destination=route(provider,account,peer)
        with self._tx() as db:
            actors=[row[0] for row in db.execute(
                "SELECT actor FROM grants WHERE provider=? AND account=? AND peer=? AND enabled=1",destination)]
            for actor in actors:
                self._revoke_write(db,actor,destination)
                self._bump(db,actor)
            db.execute("""UPDATE jobs SET status='cancelled',body=NULL,updated_at=?
                          WHERE provider=? AND account=? AND peer=? AND status='pending'""",
                       (int(time.time()),*destination))
            db.execute("""UPDATE telegram_inbox SET status='cancelled',body=NULL,updated_at=?
                       WHERE provider=? AND account=? AND peer=? AND status='pending'""",
                       (int(time.time()),*destination))
            db.execute("DELETE FROM auto_contacts WHERE provider=? AND account=? AND peer=?",destination)

    def revoke_all(self, actor):
        actor = actor_id(actor)
        with self._tx() as db:
            db.execute("UPDATE auto_contacts SET actor=NULL WHERE actor=?",(actor,))
            revoked = db.execute("UPDATE grants SET enabled=0,epoch=epoch+1 WHERE actor=? AND enabled=1",
                                 (actor,)).rowcount
            cancelled = db.execute("""UPDATE jobs SET status='cancelled',body=NULL,updated_at=?
                                      WHERE actor=? AND status='pending'""",
                                   (int(time.time()), actor)).rowcount
            # Even when there were no grants, invalidate outstanding authorization pages.
            self._bump(db, actor)
            return {"revoked":revoked,"cancelled":cancelled}

    def email_contacts(self, actor):
        with self._tx() as db:
            return tuple(tuple(row) for row in db.execute("""SELECT g.provider,g.account,g.peer
                FROM grants g JOIN email_routes r USING(provider,account,peer)
                WHERE g.actor=? AND g.enabled=1 ORDER BY g.provider,g.peer""", (actor_id(actor),)))

    def email_history(self, actor, provider, account, peer, limit):
        actor, destination = actor_id(actor), route(provider, account, peer)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Invalid history limit")
        with self._tx() as db:
            grant = self._grant(db, actor, destination)
            if (grant is None or not grant["enabled"] or
                not db.execute("SELECT 1 FROM email_routes WHERE provider=? AND account=? AND peer=?",
                               destination).fetchone()):
                raise PermissionError("No independent MSN grant")
            return tuple(self._view(row) for row in db.execute("""SELECT * FROM jobs
                WHERE actor=? AND provider=? AND account=? AND peer=?
                ORDER BY rowid DESC LIMIT ?""", (actor, *destination, limit)))

    def pending_email(self, ref):
        if not isinstance(ref, ConnectionRef):
            raise ValueError("Invalid connection")
        with self._tx() as db:
            # Select one oldest job per peer, avoiding head-of-line blocking
            # behind an unavailable contact or another service's jobs.
            return tuple(self._view(row) for row in db.execute("""SELECT * FROM (
              SELECT j.*,j.rowid AS insertion_order,row_number() OVER(PARTITION BY j.peer ORDER BY j.rowid) AS n
              FROM jobs j JOIN email_routes r USING(provider,account,peer)
              WHERE j.actor LIKE 'email:%' AND j.status='pending' AND j.provider=? AND j.account=?
            ) WHERE n=1 ORDER BY insertion_order""", (ref.provider,ref.account)))

    def granted(self, actor, provider, account, peer):
        actor, destination = actor_id(actor), route(provider, account, peer)
        with self._tx() as db:
            grant = self._grant(db, actor, destination)
            return grant is not None and bool(grant["enabled"])

    def pending_telegram_jobs(self, ref, bot_id):
        """Oldest authorized pending job per bot/actor/route, all on one read."""
        if not isinstance(ref, ConnectionRef) or type(bot_id) is not int or not 0 < bot_id < 2**53:
            raise ValueError("Invalid Telegram connection or bot")
        with self._tx() as db:
            self._expire_telegram_jobs(db)
            return tuple(self._view(row) for row in db.execute("""SELECT * FROM (
              SELECT j.*,j.rowid AS insertion_order,
                     row_number() OVER(PARTITION BY j.actor,j.peer ORDER BY j.rowid) AS n
              FROM jobs j JOIN grants g USING(actor,provider,account,peer)
              WHERE j.actor LIKE ? AND j.status='pending' AND j.provider=? AND j.account=?
                    AND g.enabled=1 AND g.epoch=j.grant_epoch
            ) WHERE n=1 ORDER BY insertion_order""", (f"telegram:{bot_id}.%",ref.provider,ref.account)))

    def pending_jobs(self, actor, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid job list limit")
        with self._tx() as db:
            self._expire_telegram_jobs(db)
            return tuple(self._view(row) for row in db.execute(
                "SELECT * FROM jobs WHERE actor=? AND status='pending' ORDER BY rowid LIMIT ?",
                (actor_id(actor), limit)))

    def revoke(self, actor, provider, account, peer):
        actor, destination = actor_id(actor), route(provider, account, peer)
        with self._tx() as db:
            cancelled = self._revoke_write(db, actor, destination)
            self._bump(db, actor)
            return cancelled

    def enqueue(self, actor, provider, account, peer, request_id, text, *, email_only=False):
        actor, destination = actor_id(actor), route(provider, account, peer)
        request_id = request_key(request_id)
        if not isinstance(text, str) or len(text) > 1200:
            raise ValueError("Invalid or oversized message")
        payload = text_payload(text)
        digest = hashlib.sha256(payload).hexdigest()
        with self._tx() as db:
            now=int(time.time())
            self._expire_telegram_jobs(db,now)
            if email_only:
                grant = self._grant(db, actor, destination)
                if (not actor.startswith("email:") or grant is None or not grant["enabled"] or
                    not db.execute("SELECT 1 FROM email_routes WHERE provider=? AND account=? AND peer=?",
                                   destination).fetchone()):
                    raise PermissionError("No independent MSN grant")
            existing = db.execute("SELECT * FROM jobs WHERE actor=? AND request_id=?",
                                  (actor, request_id)).fetchone()
            if existing is not None:
                if (*destination, digest) != tuple(existing[k] for k in
                                                    ("provider","account","peer","body_digest")):
                    raise RevisionConflict("Request identifier already used for different content or route")
                # Repeated webhook/request is a read, never another send.
                return self._view(existing)
            grant = self._grant(db, actor, destination)
            if grant is None or not grant["enabled"]:
                raise PermissionError("No independent MSN send grant")
            self._policy.check(text)
            if db.execute("SELECT count(*) FROM jobs WHERE status='pending'").fetchone()[0] >= MAX_PENDING_JOBS:
                raise OutboxCapacity("Outbox pending capacity reached")
            if db.execute("SELECT count(*) FROM jobs WHERE actor=? AND status='pending'", (actor,)).fetchone()[0] >= MAX_PENDING_PER_ACTOR:
                raise OutboxCapacity("Actor pending capacity reached")
            ident = uuid4().hex
            db.execute("""INSERT INTO jobs(id,actor,provider,account,peer,request_id,grant_epoch,body,
                         body_digest,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?)""",
                       (ident, actor, *destination, request_id, grant["epoch"], text, digest, now, now))
            return self._view(self._owned(db, actor, ident))

    def email_enqueue(self, actor, provider, account, peer, request_id, text):
        return self.enqueue(actor, provider, account, peer, request_id, text, email_only=True)

    def status(self, actor, job_id):
        with self._tx() as db:
            self._expire_telegram_jobs(db)
            return self._view(self._owned(db, actor_id(actor), job_key(job_id)))

    def list_jobs(self, actor, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid job list limit")
        with self._tx() as db:
            self._expire_telegram_jobs(db)
            return tuple(self._view(row) for row in db.execute(
                "SELECT * FROM jobs WHERE actor=? ORDER BY rowid DESC LIMIT ?",
                (actor_id(actor), limit)))

    def cancel(self, actor, job_id):
        actor, job_id = actor_id(actor), job_key(job_id)
        with self._tx() as db:
            self._owned(db, actor, job_id)
            db.execute("UPDATE jobs SET status='cancelled',body=NULL,updated_at=? WHERE id=? AND status='pending'",
                       (int(time.time()), job_id))
            return self._view(self._owned(db, actor, job_id))

    @staticmethod
    def _reject_pending(db,job_id,code):
        db.execute("""UPDATE jobs SET status='cancelled',body=NULL,rejection=?,updated_at=?
                      WHERE id=? AND status='pending'""",(code,int(time.time()),job_id))

    def reject(self,actor,job_id,code):
        if code not in ("policy_blocked","rate_limited"):
            raise ValueError("Invalid rejection")
        with self._tx() as db:
            self._owned(db,actor_id(actor),job_key(job_id))
            self._reject_pending(db,job_id,code)
            return self._view(self._owned(db,actor,job_id))

    def pending_body(self,actor,job_id):
        """Trusted owner-thread preflight; never expose through a user API."""
        with self._tx() as db:
            self._expire_telegram_jobs(db)
            row=self._owned(db,actor_id(actor),job_key(job_id))
            if row["status"]!="pending":
                return None
            try:
                self._check_queued(row["body"])
            except PolicyRejected as exc:
                self._reject_pending(db,job_id,exc.code)
                return None
            return row["body"]

    def reserve(self, actor, job_id, ref):
        """Commit a one-shot dispatch marker BEFORE touching a network socket.

        Caller must already have checked chat readiness on the owner thread.
        Never return a terminal job to pending. Source grant is rechecked here.
        """
        actor, job_id = actor_id(actor), job_key(job_id)
        if not isinstance(ref, ConnectionRef):
            raise ValueError("Connection reference required")
        with self._tx() as db:
            now=int(time.time())
            self._expire_telegram_jobs(db,now)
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
            try:
                self._check_queued(row["body"])
            except PolicyRejected as exc:
                self._reject_pending(db,job_id,exc.code)
                return None
            db.execute("""UPDATE jobs SET status='dispatching',body=NULL,connection_generation=?,updated_at=?
                          WHERE id=?""", (ref.generation, now, job_id))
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
