"""Transactional room router. No network or service login takes place here."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import re
import secrets
import sqlite3
from pathlib import Path
from threading import RLock
import time
import unicodedata

ROOM_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
MSN_RE = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+", re.ASCII)
MAX_MESSAGE = 16384
MAX_PENDING = 10000
MAX_LOG = 200
IDENTITY_COMMANDS = frozenset(("/identity", "/bind", "/unbind"))
BINDING_TTL = 300


def is_identity_command(text):
    return isinstance(text,str) and bool(text.strip()) and text.strip().split(None,1)[0].lower() in IDENTITY_COMMANDS


class RuleError(ValueError):
    """Safe, fixed rule rejection. Never include untrusted message text."""


def address(value):
    if not isinstance(value, str) or len(value) > 254:
        raise RuleError("invalid_msn_address")
    value = value.strip().lower()
    if not MSN_RE.fullmatch(value):
        raise RuleError("invalid_msn_address")
    return value


def room_key(value):
    if not isinstance(value, str) or not ROOM_RE.fullmatch(value):
        raise RuleError("invalid_room_id")
    return value


def label(value):
    if not isinstance(value, str):
        return "Unknown"
    result = "".join(ch for ch in value if unicodedata.category(ch) not in
                     ("Cc", "Cf", "Cs", "Zl", "Zp")).strip()
    return result[:90] or "Unknown"


def body_text(value):
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_MESSAGE:
        raise RuleError("invalid_text")
    try:
        raw = value.encode("utf-8")
    except UnicodeError:
        raise RuleError("invalid_text") from None
    if len(raw) > MAX_MESSAGE or any(unicodedata.category(c) in ("Cc", "Cs")
                                    and c not in "\t\n\r" for c in value):
        raise RuleError("invalid_text")
    return value.replace("\r\n", "\n").replace("\r", "\n")


def _positive(value):
    return type(value) is int and 0 < value < 2**53


def _group(value):
    return type(value) is int and -2**53 < value < 0


def _code_digest(code, salt):
    return hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), salt, 150_000)


def _chunks(text, size=850):
    """Preserve UTF-8 code points; each piece fits the conservative MSN limit."""
    parts, current, length = [], [], 0
    for ch in text:
        n = len(ch.encode("utf-8"))
        if length + n > size:
            parts.append("".join(current))
            current, length = [], 0
        current.append(ch)
        length += n
    if current:
        parts.append("".join(current))
    if len(parts) == 1:
        return parts
    return [f"[{i}/{len(parts)}] {part}" for i, part in enumerate(parts, 1)]


@dataclass(frozen=True)
class Dispatch:
    id: int
    platform: str
    target: str
    body: str


class Router:
    """One private state database; all routing and membership changes atomic."""

    def __init__(self, path, *, clock=time.time, minecraft_binding_enabled=False):
        self.clock = clock
        # Only an independently authenticated Minecraft server adapter may enable this.
        self.minecraft_binding_enabled = minecraft_binding_enabled is True
        self.lock = RLock()
        self.path = Path(path).resolve()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Do not store state in a shared directory on Unix.
        import os
        if os.name != "nt" and self.path.parent.stat().st_mode & 0o077:
            raise PermissionError("state_directory_not_private")
        # Hold a process-level SQLite write lock in a separate file so a
        # second worker cannot recover another worker's in-flight messages.
        self.owner = sqlite3.connect(self.path.with_suffix(".owner.sqlite"), timeout=0,
                                     isolation_level=None, check_same_thread=False)
        self.db = None
        try:
            self.owner.execute("BEGIN IMMEDIATE")
            self.db = sqlite3.connect(self.path, timeout=5, isolation_level=None,
                                      check_same_thread=False)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            if self.db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1, 2, 3, 4):
                raise RuleError("unsupported_schema")
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS rooms(
              id TEXT PRIMARY KEY, name TEXT NOT NULL, chat INTEGER UNIQUE NOT NULL,
              enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
              mode TEXT NOT NULL CHECK(mode IN ('public','protected','hidden')),
              salt BLOB, codehash BLOB,
              replay_seconds INTEGER NOT NULL DEFAULT 0,
              replay_limit INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS contacts(
              address TEXT PRIMARY KEY, name TEXT NOT NULL,
              eligible INTEGER NOT NULL, online INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS contact_meta(
              address TEXT PRIMARY KEY REFERENCES contacts(address),
              flags INTEGER NOT NULL DEFAULT 0,
              server_online INTEGER NOT NULL DEFAULT 0,
              policy TEXT NOT NULL CHECK(policy IN ('normal','pending','blocked','deleted')));
            CREATE TABLE IF NOT EXISTS contact_actions(
              id INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL REFERENCES contacts(address),
              operation TEXT NOT NULL CHECK(operation IN ('add','delete','block','unblock')),
              source TEXT NOT NULL CHECK(source IN ('admin','verified')),
              state TEXT NOT NULL CHECK(state IN ('pending','working','unknown','succeeded','rejected','review')),
              created INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT '', recovery_attempts INTEGER NOT NULL DEFAULT 0);
            CREATE UNIQUE INDEX IF NOT EXISTS one_contact_action
              ON contact_actions(peer) WHERE state IN ('pending','working','unknown');
            CREATE TABLE IF NOT EXISTS memberships(
              id INTEGER PRIMARY KEY, account TEXT NOT NULL REFERENCES contacts(address),
              room TEXT NOT NULL REFERENCES rooms(id), after_id INTEGER NOT NULL,
              through_id INTEGER);
            CREATE UNIQUE INDEX IF NOT EXISTS active_member
              ON memberships(account) WHERE through_id IS NULL;
            CREATE INDEX IF NOT EXISTS member_room ON memberships(room,through_id);
            CREATE TABLE IF NOT EXISTS messages(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              channel TEXT NOT NULL CHECK(channel IN ('room','private')),
              room TEXT REFERENCES rooms(id), peer TEXT,
              source TEXT NOT NULL, actor TEXT NOT NULL, name TEXT NOT NULL,
              body TEXT NOT NULL, created INTEGER NOT NULL,
              CHECK((channel='room' AND room IS NOT NULL AND peer IS NULL)
                OR (channel='private' AND room IS NULL AND peer IS NOT NULL)));
            CREATE INDEX IF NOT EXISTS history_room ON messages(room,id);
            CREATE INDEX IF NOT EXISTS history_private ON messages(peer,id);
            CREATE TABLE IF NOT EXISTS seen(
              source TEXT NOT NULL, event TEXT NOT NULL, PRIMARY KEY(source,event));
            CREATE TABLE IF NOT EXISTS outbox(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              message INTEGER REFERENCES messages(id), room TEXT REFERENCES rooms(id),
              membership INTEGER REFERENCES memberships(id),
              platform TEXT NOT NULL CHECK(platform IN ('msn','telegram')),
              target TEXT NOT NULL, body TEXT, created INTEGER NOT NULL,
              state TEXT NOT NULL CHECK(state IN ('pending','sending','sent','unknown','rejected','cancelled','expired')),
              retry_at INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS pending_delivery ON outbox(platform,state,id);
            CREATE INDEX IF NOT EXISTS outbox_member ON outbox(membership,state,id);
            CREATE INDEX IF NOT EXISTS outbox_order ON outbox(platform,target,state,id);
            CREATE TABLE IF NOT EXISTS held_identity(
              platform TEXT NOT NULL CHECK(platform IN ('msn','telegram','minecraft')),
              identity TEXT NOT NULL, name TEXT NOT NULL, person TEXT NOT NULL,
              PRIMARY KEY(platform,identity), UNIQUE(person,platform));
            CREATE TABLE IF NOT EXISTS identity_requests(
              digest TEXT PRIMARY KEY, p1 TEXT NOT NULL, i1 TEXT NOT NULL,
              p2 TEXT NOT NULL, i2 TEXT NOT NULL, created INTEGER NOT NULL,
              expires INTEGER NOT NULL, UNIQUE(p1,i1));
            CREATE INDEX IF NOT EXISTS identity_request_target ON identity_requests(p2,i2);
            CREATE TABLE IF NOT EXISTS identity_attempts(
              platform TEXT NOT NULL, identity TEXT NOT NULL, window INTEGER NOT NULL,
              count INTEGER NOT NULL, PRIMARY KEY(platform,identity));
            CREATE TABLE IF NOT EXISTS attempts(account TEXT PRIMARY KEY, window INTEGER NOT NULL, count INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS cursor(bot INTEGER PRIMARY KEY, offset INTEGER NOT NULL, observed INTEGER);
            CREATE TABLE IF NOT EXISTS faults(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, created INTEGER NOT NULL);
            """)
            with self.tx() as db:
                if "retry_at" not in {col["name"] for col in db.execute("PRAGMA table_info(outbox)")}:
                    db.execute("ALTER TABLE outbox ADD COLUMN retry_at INTEGER NOT NULL DEFAULT 0")
                if "recovery_attempts" not in {col["name"] for col in db.execute("PRAGMA table_info(contact_actions)")} :
                    db.execute("ALTER TABLE contact_actions ADD COLUMN recovery_attempts INTEGER NOT NULL DEFAULT 0")
                # Retire unexposed experimental two-code challenges; preserve identity groups/history.
                db.execute("DROP TABLE IF EXISTS binding_proof")
                db.execute("PRAGMA user_version=4")
                db.execute("UPDATE contact_actions SET state='unknown',reason='interrupted' WHERE state='working'")
                db.execute("UPDATE contact_meta SET server_online=0")
                db.execute("UPDATE outbox SET state='unknown',body=NULL WHERE state='sending'")
                db.execute("UPDATE contacts SET online=0")
        except BaseException:
            self.close()
            raise

    @contextmanager
    def tx(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def close(self):
        with self.lock:
            if self.db is not None:
                self.db.close()
                self.db = None
            if self.owner is not None:
                self.owner.close()
                self.owner = None

    def now(self):
        return int(self.clock())

    def save_room(self, key, name, chat, mode="public", code=None, *,
                  enabled=True, replay_seconds=0, replay_limit=0):
        key = room_key(key)
        if not isinstance(name, str) or not name.strip() or len(name) > 90 or not _group(chat):
            raise RuleError("invalid_room")
        if mode not in ("public", "protected", "hidden") or type(enabled) is not bool:
            raise RuleError("invalid_room")
        if (type(replay_seconds) is not int or type(replay_limit) is not int
            or not 0 <= replay_seconds <= 604800 or not 0 <= replay_limit <= 1000
            or bool(replay_seconds) != bool(replay_limit)):
            raise RuleError("invalid_replay_policy")
        with self.tx() as db:
            prev = db.execute("SELECT * FROM rooms WHERE id=?", (key,)).fetchone()
            if prev is not None and prev["chat"] != chat:
                # Never attach past history or queued messages to a new group.
                raise RuleError("room_group_immutable_create_new_room")
            if mode == "public":
                if code is not None:
                    raise RuleError("public_room_has_no_code")
                salt = digest = None
            elif code is None:
                if prev is None or prev["codehash"] is None:
                    raise RuleError("join_code_required")
                salt, digest = prev["salt"], prev["codehash"]
            else:
                if (not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", code)):
                    raise RuleError("invalid_join_code")
                salt = secrets.token_bytes(16)
                digest = _code_digest(code, salt)
            try:
                db.execute("""INSERT INTO rooms VALUES(?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name,enabled=excluded.enabled,
                 mode=excluded.mode,salt=excluded.salt,codehash=excluded.codehash,
                 replay_seconds=excluded.replay_seconds,replay_limit=excluded.replay_limit""",
                 (key,label(name),chat,int(enabled),mode,salt,digest,replay_seconds,replay_limit))
            except sqlite3.IntegrityError:
                raise RuleError("group_already_mapped") from None
            if not enabled:
                self._cancel(db, "room=?", (key,))
            self._maintain(db)

    def _set_contact(self,db,peer,name,eligible,online):
        db.execute("""INSERT INTO contacts VALUES(?,?,?,?)
          ON CONFLICT(address) DO UPDATE SET name=excluded.name,
          eligible=excluded.eligible,online=excluded.online""",
          (peer,label(name),int(eligible),int(eligible and online)))
        if eligible:
            self._observed_name(db,"msn",peer,name)
        else:
            self._leave(db,peer)
            self._cancel(db,"platform='msn' AND target=?",(peer,))
            self._cancel_identity_requests(db,"msn",peer)

    def _roster_contact(self,db,peer,name,eligible,online,flags=None):
        if flags is not None:
            if type(flags) is not int or not 0<=flags<=31:
                raise RuleError("invalid_contact_flags")
            prior=db.execute("SELECT policy FROM contact_meta WHERE address=?",(peer,)).fetchone()
            # Previously accepted server FL contacts stay usable; a newly
            # discovered reverse-only contact must prove control first.
            policy=prior["policy"] if prior else "normal"
            if policy=="normal" and flags & 8 and not flags & 1:
                policy="pending"
            self._set_contact(db,peer,name,eligible and policy=="normal",online)
            db.execute("""INSERT INTO contact_meta(address,flags,server_online,policy) VALUES(?,?,?,?)
                ON CONFLICT(address) DO UPDATE SET flags=excluded.flags,server_online=excluded.server_online,policy=excluded.policy""",
                (peer,flags,int(online),policy))
        else:
            meta=db.execute("SELECT policy FROM contact_meta WHERE address=?",(peer,)).fetchone()
            self._set_contact(db,peer,name,eligible and (not meta or meta["policy"]=="normal"),online)

    def register_contact(self, peer, name, *, eligible, online, flags=None):
        """Only a trusted authenticated MSN roster adapter may call this."""
        peer=address(peer)
        if type(eligible) is not bool or type(online) is not bool:
            raise RuleError("invalid_contact")
        with self.tx() as db:
            self._maintain(db)
            self._roster_contact(db,peer,name,eligible,online,flags)
            self._maintain(db)

    def replace_roster(self,rows):
        """Authenticated complete roster; preserve local restrictions and history."""
        snapshot={}
        for row in rows:
            if len(row) not in (4,5):
                raise RuleError("invalid_roster_snapshot")
            peer,name,eligible,online,*raw=row
            peer=address(peer)
            if peer in snapshot or len(snapshot)>=5000 or type(eligible) is not bool or type(online) is not bool:
                raise RuleError("invalid_roster_snapshot")
            snapshot[peer]=(name,eligible,online,raw[0] if raw else None)
        with self.tx() as db:
            self._maintain(db)
            for old in db.execute("SELECT address,name FROM contacts").fetchall():
                if old["address"] not in snapshot:
                    self._roster_contact(db,old["address"],old["name"],False,False,0)
            for peer,values in snapshot.items():
                self._roster_contact(db,peer,*values)
            self._maintain(db)

    def can_relay_contact(self,peer):
        peer=address(peer)
        with self.lock:
            return bool(self.db.execute("SELECT 1 FROM contacts WHERE address=? AND eligible=1",(peer,)).fetchone())

    def _can_verify(self,db,peer):
        row=db.execute("SELECT flags,policy FROM contact_meta WHERE address=?",(peer,)).fetchone()
        return bool(row and row["flags"] & 8 and not row["flags"] & 4
            and row["policy"] not in ("blocked","deleted")
            and not db.execute("SELECT 1 FROM contacts WHERE address=? AND eligible=1",(peer,)).fetchone()
            and not db.execute("SELECT 1 FROM contact_actions WHERE peer=? AND state IN ('pending','working','unknown')",(peer,)).fetchone())

    def can_verify_contact(self,peer):
        peer=address(peer)
        with self.lock:
            return self._can_verify(self.db,peer)

    def _contact_policy(self,db,peer,policy):
        old=db.execute("SELECT name,eligible,online FROM contacts WHERE address=?",(peer,)).fetchone()
        if old is None:
            self._set_contact(db,peer,peer,False,False)
            old=db.execute("SELECT name,eligible,online FROM contacts WHERE address=?",(peer,)).fetchone()
        db.execute("""INSERT INTO contact_meta(address,flags,server_online,policy) VALUES(?,?,?,?)
          ON CONFLICT(address) DO UPDATE SET policy=excluded.policy""",
          (peer,1 if old["eligible"] else 0,old["online"],policy))
        meta=db.execute("SELECT flags,server_online FROM contact_meta WHERE address=?",(peer,)).fetchone()
        self._set_contact(db,peer,old["name"],bool(policy=="normal" and meta["flags"]&1 and not meta["flags"]&4),
                          bool(meta["server_online"]))

    def queue_contact_action(self,peer,operation,*,verified=False):
        peer=address(peer)
        if operation not in ("add","delete","block","unblock") or type(verified) is not bool:
            raise RuleError("invalid_contact_action")
        with self.tx() as db:
            if verified and (operation!="add" or not self._can_verify(db,peer)):
                raise RuleError("verification_not_allowed")
            if db.execute("SELECT 1 FROM contact_actions WHERE peer=? AND state IN ('pending','working','unknown')",(peer,)).fetchone():
                raise RuleError("contact_action_pending")
            if db.execute("SELECT count(*) FROM contact_actions WHERE state IN ('pending','working','unknown')").fetchone()[0]>=100:
                raise RuleError("contact_action_capacity")
            meta=db.execute("SELECT flags,policy FROM contact_meta WHERE address=?",(peer,)).fetchone()
            current=meta["policy"] if meta else "normal"
            if operation=="add" and (current=="blocked" or meta and meta["flags"]&4):
                raise RuleError("unblock_before_add")
            if operation in ("delete","block"):
                self._contact_policy(db,peer,"deleted" if operation=="delete" else "blocked")
            elif operation=="add" and not db.execute("SELECT 1 FROM contacts WHERE address=? AND eligible=1",(peer,)).fetchone():
                self._contact_policy(db,peer,"pending")
            elif not db.execute("SELECT 1 FROM contacts WHERE address=?",(peer,)).fetchone():
                raise RuleError("unknown_contact")
            ident=db.execute("INSERT INTO contact_actions(peer,operation,source,state,created) VALUES(?,?,?,'pending',?)",
                (peer,operation,"verified" if verified else "admin",self.now())).lastrowid
            return ident

    def claim_contact_action(self):
        with self.tx() as db:
            row=db.execute("SELECT * FROM contact_actions WHERE state='pending' ORDER BY id LIMIT 1").fetchone()
            if row is None:
                return None
            db.execute("UPDATE contact_actions SET state='working' WHERE id=?",(row["id"],))
            return dict(row)

    def _action_matches(self,operation,flags):
        if operation=="add":
            return flags & 3==3 and not flags&4
        if operation=="delete":
            return not flags&3
        if operation=="block":
            return bool(flags&4 and not flags&2)
        return not flags&4 and (not flags&1 or bool(flags&2))

    def _finish_contact_action(self,db,ident,state,reason):
        row=db.execute("SELECT * FROM contact_actions WHERE id=? AND state IN ('working','unknown')",(ident,)).fetchone()
        if not row:
            raise RuleError("contact_action_not_claimed")
        if state=="succeeded":
            meta=db.execute("SELECT flags,policy FROM contact_meta WHERE address=?",(row["peer"],)).fetchone()
            if not meta or not self._action_matches(row["operation"],meta["flags"]):
                state,reason="review","roster_mismatch"
            elif row["operation"]=="add" or row["operation"]=="unblock" and meta["policy"]!="deleted":
                self._contact_policy(db,row["peer"],"normal")
        db.execute("UPDATE contact_actions SET state=?,reason=? WHERE id=?",(state,reason,ident))

    def finish_contact_action(self,ident,state,reason=""):
        if state not in ("succeeded","unknown","rejected","review") or not re.fullmatch(r"[a-z0-9_]{0,80}",reason):
            raise RuleError("invalid_contact_action_state")
        with self.tx() as db:
            self._finish_contact_action(db,ident,state,reason)

    def reconcile_contact_actions(self):
        """Only after a complete authenticated roster; never replay unknown writes."""
        with self.tx() as db:
            for row in db.execute("SELECT * FROM contact_actions WHERE state='unknown'").fetchall():
                meta=db.execute("SELECT flags FROM contact_meta WHERE address=?",(row["peer"],)).fetchone()
                ok=meta and self._action_matches(row["operation"],meta["flags"])
                # A correlated 216 can mean the requested list mutation was
                # persisted. After a full server snapshot, continue only if
                # that exact step is now proven applied; never resend it.
                match=re.fullmatch(r"server_216_(add|rem)_(fl|al|bl)",row["reason"])
                bits={"fl":1,"al":2,"bl":4}
                if not ok and meta and match and row["recovery_attempts"]==0:
                    applied=bool(meta["flags"]&bits[match[2]])==(match[1]=="add")
                    if applied:
                        db.execute("UPDATE contact_actions SET state='pending',reason='verified_partial_resume',recovery_attempts=1 WHERE id=?",(row["id"],))
                        continue
                self._finish_contact_action(db,row["id"],"succeeded" if ok else "review",
                                            "" if ok else "roster_mismatch_after_reconnect")

    def contact_actions(self):
        with self.lock:
            return [dict(row) for row in self.db.execute("SELECT * FROM contact_actions ORDER BY id DESC LIMIT 100")]

    def transport_fault(self,kind):
        if not isinstance(kind,str) or not re.fullmatch(r"[a-z0-9_]{1,80}",kind):
            raise RuleError("invalid_fault")
        with self.tx() as db:
            self._fault(db,kind)

    def disconnect_contacts(self):
        with self.tx() as db:
            db.execute("UPDATE contacts SET online=0")
            db.execute("UPDATE contact_meta SET server_online=0")
            self._maintain(db)

    def _allowed(self,db,peer):
        row=db.execute("SELECT * FROM contacts WHERE address=? AND eligible=1",(peer,)).fetchone()
        if row is None:
            raise RuleError("contact_not_eligible")
        return row

    def _active(self,db,peer):
        return db.execute("""SELECT m.*,r.name,r.chat,r.enabled,r.replay_seconds,r.replay_limit
             FROM memberships m JOIN rooms r ON m.room=r.id
             WHERE account=? AND through_id IS NULL""",(peer,)).fetchone()

    def _last(self,db):
        return db.execute("SELECT coalesce(max(id),0) FROM messages").fetchone()[0]

    def _cancel(self,db,where,params):
        db.execute("UPDATE outbox SET state='cancelled',body=NULL WHERE state='pending' AND "+where,params)

    def _leave(self,db,peer):
        old=self._active(db,peer)
        if old:
            db.execute("UPDATE memberships SET through_id=? WHERE id=?",
                      (self._last(db),old["id"]))
            self._cancel(db,"membership=?",(old["id"],))
            return old["room"]
        return None

    def _join(self,db,peer,key,code,*,switch=False):
        self._allowed(db,peer)
        try:
            room_key(key)
        except RuleError:
            return "Room unavailable."
        row=db.execute("SELECT * FROM rooms WHERE id=? AND enabled=1",(key,)).fetchone()
        if row is None or row["mode"] != "public":
            now=self.now()
            prev=db.execute("SELECT * FROM attempts WHERE account=?",(peer,)).fetchone()
            if prev is None or now < prev["window"] or now-prev["window"]>=60:
                count,window=1,now
            else:
                count,window=prev["count"]+1,prev["window"]
            db.execute("INSERT INTO attempts VALUES(?,?,?) ON CONFLICT(account) DO UPDATE SET window=excluded.window,count=excluded.count",
                       (peer,window,min(count,100)))
            if count>5:
                return "Too many attempts. Try again later."
            if (row is None or not isinstance(code,str) or len(code)>64
                or not hmac.compare_digest(row["codehash"],_code_digest(code,row["salt"]))):
                return "Room unavailable or invalid join code."
        elif code is not None:
            return "Public rooms do not need a join code."
        old=self._active(db,peer)
        if old and old["room"]==key:
            return f"Already joined {key}."
        if old and not switch:
            return "Already in another room. Use /switch."
        if old:
            self._leave(db,peer)
        db.execute("INSERT INTO memberships(account,room,after_id) VALUES(?,?,?)",
                   (peer,key,self._last(db)))
        return f"Joined {key}. Messages sent in this room are recorded and relayed."

    def _new_message(self,db,channel,room,peer,source,actor,name,text):
        return db.execute("""INSERT INTO messages(channel,room,peer,source,actor,name,body,created)
                           VALUES(?,?,?,?,?,?,?,?)""",
                          (channel,room,peer,source,actor,label(name),text,self.now())).lastrowid

    def _fault(self,db,kind):
        db.execute("INSERT INTO faults(kind,created) VALUES(?,?)",(kind,self.now()))
        db.execute("DELETE FROM faults WHERE id NOT IN (SELECT id FROM faults ORDER BY id DESC LIMIT ?)",(MAX_LOG,))

    def _enqueue(self,db,platform,target,text,*,message=None,room=None,membership=None):
        pieces=_chunks(text,850 if platform=="msn" else 3500)
        n=db.execute("SELECT count(*) FROM outbox WHERE state IN ('pending','sending')").fetchone()[0]
        if n+len(pieces)>MAX_PENDING:
            self._fault(db,"queue_capacity")
            return False
        for piece in pieces:
            db.execute("""INSERT INTO outbox(message,room,membership,platform,target,body,created,state)
                       VALUES(?,?,?,?,?,?,?,'pending')""",
                       (message,room,membership,platform,str(target),piece,self.now()))
        return True

    def _to_msn(self,db,msg,key,rendered,exclude=None):
        for m in db.execute("""SELECT m.id,m.account,c.online,r.replay_limit FROM memberships m
                   JOIN contacts c ON m.account=c.address JOIN rooms r ON m.room=r.id
                   WHERE m.room=? AND through_id IS NULL AND c.eligible=1""",(key,)).fetchall():
            if m["account"]==exclude or not (m["online"] or m["replay_limit"]):
                continue
            self._enqueue(db,"msn",m["account"],rendered,message=msg,room=key,membership=m["id"])
        self._maintain(db)

    def _project(self,db,msg,room,source,actor,name,text):
        rendered=f"[{source.upper()}] {label(name)}: {text}"
        if source=="msn":
            self._enqueue(db,"telegram",room["chat"],rendered,message=msg,room=room["room"])
        self._to_msn(db,msg,room["room"],rendered,exclude=actor if source=="msn" else None)

    def _seen(self,db,source,event):
        if not isinstance(event,str) or not event or len(event)>180:
            raise RuleError("invalid_event_id")
        return not db.execute("INSERT OR IGNORE INTO seen VALUES(?,?)",(source,event)).rowcount

    def _private(self,db,peer,name,text):
        self._new_message(db,"private",None,peer,"msn",peer,name,text)

    def _history(self,db,peer,key,limit):
        if key=="private":
            rows=db.execute("SELECT * FROM messages WHERE channel='private' AND peer=? ORDER BY id DESC LIMIT ?",
                            (peer,limit)).fetchall()
        else:
            rows=db.execute("""SELECT x.* FROM messages x WHERE x.channel='room' AND x.room=? AND
              EXISTS(SELECT 1 FROM memberships m WHERE m.account=? AND m.room=x.room
               AND x.id>m.after_id AND (m.through_id IS NULL OR x.id<=m.through_id))
              ORDER BY x.id DESC LIMIT ?""",(key,peer,limit)).fetchall()
        return list(reversed(rows))

    def _command(self,db,peer,name,text):
        command, _, rest=text.partition(" ")
        command=command.lower()
        if command=="/private":
            if not rest.strip():
                return "Usage: /private <message>"
            self._private(db,peer,name,rest)
            return "Private message saved for the administrator; not relayed."
        if command=="/rooms":
            rows=db.execute("SELECT id,name,mode FROM rooms WHERE enabled=1 AND mode!='hidden' ORDER BY id LIMIT 100").fetchall()
            return "Rooms:\n"+"\n".join(f"{r['id']} — {r['name']}"+(" [code required]" if r["mode"]=="protected" else "") for r in rows)
        if command in ("/join","/switch"):
            args=rest.split()
            if len(args) not in (1,2):
                return f"Usage: {command} <room> [code]"
            return self._join(db,peer,args[0],args[1] if len(args)==2 else None,switch=command=="/switch")
        if command=="/leave" and not rest.strip():
            room=self._leave(db,peer)
            return f"Left {room}." if room else "Not in a room."
        if command=="/status" and not rest.strip():
            active=self._active(db,peer)
            return f"Room: {active['room']}"+("" if active["enabled"] else " (paused)") if active else "Not in a room."
        if command=="/history":
            args=rest.split()
            active=self._active(db,peer)
            if len(args)>2:
                return "Usage: /history [room|private] [1-10]"
            key=args[0] if args else active["room"] if active else "private"
            try:
                n=int(args[1]) if len(args)==2 else 5
                if not 1<=n<=10 or (key!="private" and not ROOM_RE.fullmatch(key)):
                    raise ValueError()
            except ValueError:
                return "Usage: /history [room|private] [1-10]"
            rows=self._history(db,peer,key,n)
            # A hidden room name is not echoed to someone with no participation.
            if not rows:
                return "No accessible messages."
            return "\n".join(f"[{r['source'].upper()}] {r['name']}: {r['body']}" for r in rows)
        if is_identity_command(text):
            # Secrets are returned directly on the authenticated private
            # transport, never placed in the durable chat/outbox.
            return "Use identity commands in a live private conversation with the robot."
        return ("/rooms, /join <room> [code], /switch <room> [code], /leave, "
                "/status, /history [room|private] [1-10], /private <message>, /identity, /bind, /unbind, /help. "
                "Room and private messages are recorded. Unneeded credentials must not be sent to the bot.")

    def receive_msn(self,event,peer,text):
        peer=address(peer)
        text=body_text(text)
        with self.tx() as db:
            contact=self._allowed(db,peer)
            if self._seen(db,"msn",event):
                return "duplicate"
            name=self._observed_name(db,"msn",peer,contact["name"])
            if text.lstrip().startswith("/"):
                reply=self._command(db,peer,name,text.strip())
                self._enqueue(db,"msn",peer,reply)
                return "control"
            room=self._active(db,peer)
            if room is None:
                self._private(db,peer,name,text)
                return "private"
            if not room["enabled"]:
                self._private(db,peer,name,text)
                self._enqueue(db,"msn",peer,"Room paused. Message recorded privately, not relayed.")
                return "paused"
            msg=self._new_message(db,"room",room["room"],None,"msn",peer,name,text)
            self._project(db,msg,room,"msn",peer,name,text)
            return "room"

    def receive_msn_identity(self,event,peer,text):
        """Private live MSN driver only. Return control reply in memory."""
        peer=address(peer)
        with self.tx() as db:
            contact=self._allowed(db,peer)
            if self._seen(db,"msn",event):
                return None
            self._observed_name(db,"msn",peer,contact["name"])
            return self._identity_command(db,"msn",peer,text)

    def receive_telegram_identity(self,*,bot,update,actor,name,text):
        """Authenticated direct Telegram user->bot private controls only.
        The adapter validates chat type, sender and chat ID; no private relay.
        """
        if not _positive(bot) or not _positive(actor) or actor==bot or type(update) is not int or not 0<=update<2**53-1:
            raise RuleError("invalid_update")
        with self.tx() as db:
            cursor=db.execute("SELECT offset FROM cursor WHERE bot=?",(bot,)).fetchone()
            if cursor is not None and update<cursor["offset"]:
                return None
            self._observed_name(db,"telegram",str(actor),name)
            result=self._identity_command(db,"telegram",str(actor),text)
            db.execute("""INSERT INTO cursor VALUES(?,?,?) ON CONFLICT(bot) DO UPDATE SET
                          offset=max(offset,excluded.offset),observed=excluded.observed""",(bot,update+1,self.now()))
            return result

    def minecraft_identity_control(self,uuid,name,text):
        """Trusted server-side adapter contract (not an HTTP/player claim).
        Disabled until an authenticated online-mode UUID adapter is integrated.
        """
        if not self.minecraft_binding_enabled:
            raise RuleError("minecraft_identity_not_enabled")
        p,i=self._identity("minecraft",uuid)
        with self.tx() as db:
            self._observed_name(db,p,i,name)
            return self._identity_command(db,p,i,text)

    def receive_telegram(self,*,bot,update,chat=None,message=None,actor=None,
                         name="",text=None,trusted_bridge=False):
        """Adapter passes only authenticated normal group messages; cursor and
        event/delivery changes commit in one transaction, even on ignored input."""
        if not _positive(bot) or type(update) is not int or not 0<=update<2**53-1:
            raise RuleError("invalid_update")
        with self.tx() as db:
            cursor=db.execute("SELECT offset FROM cursor WHERE bot=?",(bot,)).fetchone()
            if cursor is not None and update<cursor["offset"]:
                return "duplicate"
            result="ignored"
            room=db.execute("SELECT id AS room,* FROM rooms WHERE chat=? AND enabled=1",(chat,)).fetchone() if _group(chat) else None
            if room is not None and _positive(message) and _positive(actor) and actor!=bot:
                try:
                    text=body_text(text)
                except RuleError:
                    text=None
                if text and not text.lstrip().startswith("/") and not self._seen(db,f"telegram:{bot}",f"{chat}:{message}"):
                    # Trusted TGBridge bot is a relay, not proof of any MC player's identity.
                    source="minecraft-relay" if trusted_bridge else "telegram"
                    if not trusted_bridge:
                        name=self._observed_name(db,"telegram",str(actor),name)
                    msg=self._new_message(db,"room",room["room"],None,source,str(actor),name,text)
                    self._project(db,msg,room,source,str(actor),name,text)
                    result="room"
            db.execute("""INSERT INTO cursor VALUES(?,?,?) ON CONFLICT(bot) DO UPDATE SET
                          offset=max(offset,excluded.offset),observed=excluded.observed""",(bot,update+1,self.now()))
            return result

    def cursor_plan(self,bot):
        with self.lock:
            row=self.db.execute("SELECT * FROM cursor WHERE bot=?",(bot,)).fetchone()
            if row is None or row["observed"] is None:
                return 0
            # Stop before acknowledgement with a stale positive offset. A
            # random new update ID may be below the old offset after long idle.
            if self.now()<row["observed"] or self.now()-row["observed"]>=48*3600:
                raise RuleError("telegram_cursor_review")
            return row["offset"]

    def rotate_empty_cursor(self,bot):
        """After a confirmed non-destructive empty probe past retention."""
        with self.tx() as db:
            row=db.execute("SELECT * FROM cursor WHERE bot=?",(bot,)).fetchone()
            if row is None or row["observed"] is None or self.now()-row["observed"]<48*3600:
                raise RuleError("cursor_not_expired")
            db.execute("UPDATE cursor SET offset=0,observed=NULL WHERE bot=?",(bot,))

    def admin_reply(self,peer,text):
        peer=address(peer)
        text=body_text(text)
        with self.tx() as db:
            self._allowed(db,peer)
            # Persist actual admin text independently of room membership.
            msg=self._new_message(db,"private",None,peer,"admin","admin","Administrator",text)
            if not self._enqueue(db,"msn",peer,text,message=msg):
                raise RuleError("queue_capacity")
            return msg

    def _maintain(self,db):
        now=self.now()
        db.execute("""UPDATE outbox SET state='expired',body=NULL
          WHERE state='pending' AND membership IS NOT NULL AND
           (created>? OR created+(SELECT replay_seconds FROM rooms WHERE id=outbox.room)<=?)
          AND EXISTS(SELECT 1 FROM memberships m JOIN contacts c ON c.address=m.account
                     WHERE m.id=outbox.membership AND c.online=0)""",(now,now))
        # Cap offline queue by *messages*, retaining all chunks of the most
        # recent configured messages and dropping complete older messages.
        db.execute("""UPDATE outbox SET state='expired',body=NULL WHERE state='pending'
              AND membership IS NOT NULL AND EXISTS(
                SELECT 1 FROM memberships m JOIN contacts c ON c.address=m.account
                  JOIN rooms r ON r.id=m.room WHERE m.id=outbox.membership AND c.online=0
                  AND (SELECT count(DISTINCT o.message) FROM outbox o
                    WHERE o.membership=m.id AND o.state='pending' AND o.message>outbox.message)>=r.replay_limit)""")
        # Never preserve a pending room recipient after leave/block/disable.
        self._cancel(db,"membership IS NOT NULL AND NOT EXISTS(SELECT 1 FROM memberships m JOIN contacts c ON c.address=m.account WHERE m.id=outbox.membership AND m.through_id IS NULL AND c.eligible=1)",())
        self._cancel(db,"room IS NOT NULL AND room IN (SELECT id FROM rooms WHERE enabled=0)",())

    def claim(self,platform):
        if platform not in ("telegram","msn"):
            raise RuleError("invalid_transport")
        with self.tx() as db:
            self._maintain(db)
            if platform=="msn":
                where="""AND EXISTS(SELECT 1 FROM contacts c WHERE c.address=outbox.target AND c.eligible=1 AND c.online=1)"""
            else:
                where="""AND EXISTS(SELECT 1 FROM rooms r WHERE r.id=outbox.room AND r.enabled=1 AND cast(r.chat AS TEXT)=outbox.target)"""
            row=db.execute("""SELECT * FROM outbox WHERE platform=? AND state='pending'
                AND retry_at<=? AND NOT EXISTS(
                    SELECT 1 FROM outbox older WHERE older.platform=outbox.platform
                    AND older.target=outbox.target AND older.id<outbox.id
                    AND older.state IN ('pending','sending')) """+where+" ORDER BY id LIMIT 1",
                (platform,self.now())).fetchone()
            if not row:
                return None
            db.execute("UPDATE outbox SET state='sending',body=NULL WHERE id=?",(row["id"],))
            return Dispatch(row["id"],platform,row["target"],row["body"])

    def defer(self,delivery,*,delay_seconds=0):
        """Only a transport proving a send was never attempted may call this."""
        if not isinstance(delivery,Dispatch) or type(delay_seconds) is not int or not 0<=delay_seconds<=86400:
            raise RuleError("invalid_delivery")
        with self.tx() as db:
            changed=db.execute("""UPDATE outbox SET state='pending',body=?,retry_at=?
                WHERE id=? AND state='sending' AND platform=? AND target=?""",
                (delivery.body,self.now()+delay_seconds,delivery.id,delivery.platform,delivery.target)).rowcount
            if changed!=1:
                raise RuleError("delivery_not_claimed")
            self._maintain(db)
            row=db.execute("SELECT platform,target FROM outbox WHERE id=?",(delivery.id,)).fetchone()
            if row["platform"]=="msn" and not db.execute(
                "SELECT 1 FROM contacts WHERE address=? AND eligible=1",(row["target"],)).fetchone():
                self._cancel(db,"id=?",(delivery.id,))

    def finish(self,ident,state):
        if state not in ("sent","unknown","rejected"):
            raise RuleError("invalid_delivery_result")
        with self.tx() as db:
            db.execute("UPDATE outbox SET state=? WHERE id=? AND state='sending'",(state,ident))

    def _identity(self,platform,identity):
        if platform=="msn":
            return platform,address(identity)
        if platform=="telegram":
            if not isinstance(identity,str) or not 1<=len(identity)<=16 or not identity.isascii() or not identity.isdigit() or not _positive(int(identity)):
                raise RuleError("invalid_identity")
            return platform,str(int(identity))
        if platform=="minecraft":
            # Minecraft UUID, never an unverified player-name string.
            if not isinstance(identity,str) or len(identity)>36:
                raise RuleError("invalid_identity")
            import uuid
            try:
                value=str(uuid.UUID(identity))
            except (ValueError,TypeError,AttributeError):
                raise RuleError("invalid_identity") from None
            return platform,value
        raise RuleError("invalid_identity")

    def _observed_name(self,db,platform,identity,name):
        platform,identity=self._identity(platform,identity)
        db.execute("""INSERT INTO held_identity VALUES(?,?,?,?)
           ON CONFLICT(platform,identity) DO UPDATE SET name=excluded.name""",
           (platform,identity,label(name),secrets.token_hex(16)))
        return db.execute("""SELECT h.name FROM held_identity h WHERE h.person=
           (SELECT person FROM held_identity WHERE platform=? AND identity=?)
           ORDER BY CASE h.platform WHEN 'minecraft' THEN 0 WHEN 'telegram' THEN 1 ELSE 2 END LIMIT 1""",
            (platform,identity)).fetchone()[0]

    def observe_identity(self,platform,identity,name):
        """Trusted adapter API only; names never authenticate identities."""
        with self.tx() as db:
            return self._observed_name(db,platform,identity,name)

    def _person(self,db,p,i):
        row=db.execute("SELECT person FROM held_identity WHERE platform=? AND identity=?",(p,i)).fetchone()
        return row["person"] if row else None

    def _cancel_identity_requests(self,db,p,i):
        db.execute("DELETE FROM identity_requests WHERE (p1=? AND i1=?) OR (p2=? AND i2=?)",(p,i,p,i))

    def _cancel_person_requests(self,db,person):
        for row in db.execute("SELECT platform,identity FROM held_identity WHERE person=?",(person,)).fetchall():
            self._cancel_identity_requests(db,row["platform"],row["identity"])

    def _identity_eligible(self,db,p,i):
        if p=="msn":
            return bool(db.execute("SELECT 1 FROM contacts WHERE address=? AND eligible=1",(i,)).fetchone())
        return p=="telegram" or p=="minecraft" and self.minecraft_binding_enabled

    def _identity_rate(self,db,p,i):
        now=self.now()
        db.execute("DELETE FROM identity_attempts WHERE window>? OR window<=?",(now,now-60))
        row=db.execute("SELECT count FROM identity_attempts WHERE platform=? AND identity=?",(p,i)).fetchone()
        if row and row["count"]>=8:
            return False
        if not row and db.execute("SELECT count(*) FROM identity_attempts").fetchone()[0]>=5000:
            return False
        db.execute("""INSERT INTO identity_attempts VALUES(?,?,?,1)
            ON CONFLICT(platform,identity) DO UPDATE SET count=count+1""",(p,i,now))
        return True

    def _identity_command(self,db,p,i,text):
        if not is_identity_command(text):
            return None
        if len(text)>500 or not self._identity_rate(db,p,i):
            return "Too many identity requests or invalid command. Try again later."
        args=text.strip().split()
        cmd=args.pop(0).lower()
        now=self.now()
        db.execute("DELETE FROM identity_requests WHERE expires<=? OR created>?",(now,now))
        if cmd=="/identity" and not args:
            person=self._person(db,p,i)
            rows=db.execute("SELECT platform,identity,name FROM held_identity WHERE person=? ORDER BY CASE platform WHEN 'minecraft' THEN 0 WHEN 'telegram' THEN 1 ELSE 2 END",(person,)).fetchall()
            return f"Your {p} ID: {i}\nDisplay name: {rows[0]['name']}\nIdentities: "+", ".join(r["platform"] for r in rows)
        if cmd=="/unbind" and not args:
            return "Identity unlinked." if self._unlink_identity(db,p,i) else "No linked identities."
        if cmd!="/bind":
            return "Usage: /identity or /unbind"
        if len(args)==1 and args[0]=="cancel":
            db.execute("DELETE FROM identity_requests WHERE p1=? AND i1=?",(p,i))
            return "Pending binding cancelled."
        if len(args)==2 and args[0]=="accept":
            return self._accept_identity(db,p,i,args[1],now)
        if len(args)!=2:
            return "Use /identity on both platforms. Send /bind <msn|telegram|minecraft> <exact ID>, then /bind accept <code> privately on that target account. /bind cancel cancels a request."
        try:
            target=self._identity(args[0].lower(),args[1])
        except RuleError:
            return "Invalid target identity."
        p2,i2=target
        if p2==p:
            return "Choose a different platform."
        if p2=="minecraft" and not self.minecraft_binding_enabled:
            return "Minecraft identity adapter is not enabled."
        if not self._identity_eligible(db,p,i):
            return "Identity unavailable."
        a,b=self._person(db,p,i),self._person(db,p2,i2)
        if a and a==b:
            return "Already linked."
        # A source explicitly names the exact target, and the target must
        # independently return the private one-time code from that ID.
        # A pending request is not a relation and grants no permission.
        db.execute("DELETE FROM identity_requests WHERE p1=? AND i1=?",(p,i))
        if db.execute("SELECT count(*) FROM identity_requests").fetchone()[0]>=100:
            return "Binding capacity reached. Try again later."
        code=secrets.token_urlsafe(24)
        digest=hashlib.sha256(code.encode("ascii")).hexdigest()
        db.execute("INSERT INTO identity_requests VALUES(?,?,?,?,?,?,?)",
                   (digest,p,i,p2,i2,now,now+BINDING_TTL))
        return f"Target: {p2} {i2}. On that exact account, privately send /bind accept {code} within 5 minutes. Do not post this code to a group or give it to anyone else."

    def _accept_identity(self,db,p,i,code,now):
        if not re.fullmatch(r"[A-Za-z0-9_-]{32}",code):
            return "Invalid or expired binding code."
        digest=hashlib.sha256(code.encode("ascii")).hexdigest()
        row=db.execute("SELECT * FROM identity_requests WHERE digest=? AND p2=? AND i2=? AND created<=? AND expires>?",(digest,p,i,now,now)).fetchone()
        if not row:
            return "Invalid or expired binding code."
        a,b=self._person(db,row["p1"],row["i1"]),self._person(db,p,i)
        if not a or not b or not self._identity_eligible(db,row["p1"],row["i1"]) or not self._identity_eligible(db,p,i):
            db.execute("DELETE FROM identity_requests WHERE digest=?",(digest,))
            return "Binding no longer available."
        if a==b:
            db.execute("DELETE FROM identity_requests WHERE digest=?",(digest,))
            return "Already linked."
        overlap=db.execute("""SELECT 1 FROM held_identity a JOIN held_identity b ON a.platform=b.platform
                             WHERE a.person=? AND b.person=?""",(a,b)).fetchone()
        if overlap:
            db.execute("DELETE FROM identity_requests WHERE digest=?",(digest,))
            return "Binding conflict. Unlink the existing identity first."
        # Invalidate stale requests issued by/to either group, so a request
        # cannot silently acquire a different set of identities later.
        self._cancel_person_requests(db,a)
        self._cancel_person_requests(db,b)
        db.execute("UPDATE held_identity SET person=? WHERE person=?",(a,b))
        return "Identity bound. Use /identity to check the linked platforms."

    def _unlink_identity(self,db,p,i):
        person=self._person(db,p,i)
        if not person:
            return False
        self._cancel_person_requests(db,person)
        if db.execute("SELECT count(*) FROM held_identity WHERE person=?",(person,)).fetchone()[0]<=1:
            return False
        db.execute("UPDATE held_identity SET person=? WHERE platform=? AND identity=?",(secrets.token_hex(16),p,i))
        return True

    def unlink_identity(self,platform,identity):
        """Authenticated administrator may revoke; never create a link."""
        p,i=self._identity(platform,identity)
        with self.tx() as db:
            if not self._person(db,p,i):
                raise RuleError("unknown_identity")
            return self._unlink_identity(db,p,i)

    def identities(self):
        with self.lock:
            return [dict(x) for x in self.db.execute("SELECT platform,identity,name,person FROM held_identity ORDER BY person,platform")]

    def rooms(self):
        with self.lock:
            return [dict(x) for x in self.db.execute("""SELECT id,name,chat,enabled,mode,replay_seconds,replay_limit,
             (SELECT count(*) FROM memberships WHERE room=rooms.id AND through_id IS NULL) AS members
             FROM rooms ORDER BY id""")]

    def contacts(self):
        with self.lock:
            return [dict(x) for x in self.db.execute("""SELECT c.*,m.room,coalesce(cm.flags,0) AS flags,coalesce(cm.policy,'normal') AS policy,
              coalesce(cm.server_online,c.online) AS server_online FROM contacts c
              LEFT JOIN contact_meta cm ON cm.address=c.address
              LEFT JOIN memberships m ON m.account=c.address AND m.through_id IS NULL ORDER BY c.address""")]

    def participant_history(self,peer,key,limit=20):
        # Only the authenticated MSN adapter should call the participant API.
        peer=address(peer)
        if type(limit) is not int or not 1<=limit<=100:
            raise RuleError("invalid_history_limit")
        with self.lock:
            self._allowed(self.db,peer)
            return [dict(x) for x in self._history(self.db,peer,key,limit)]

    def admin_history(self,kind,key,limit=50):
        if type(limit) is not int or not 1<=limit<=100:
            raise RuleError("invalid_history_limit")
        if kind not in ("room","private"):
            raise RuleError("invalid_history_type")
        field="room" if kind=="room" else "peer"
        with self.lock:
            return [dict(r) for r in reversed(self.db.execute(
              f"SELECT * FROM messages WHERE channel=? AND {field}=? ORDER BY id DESC LIMIT ?",
              (kind,key,limit)).fetchall())]

    def status(self):
        with self.lock:
            counts={r["state"]:r["total"] for r in self.db.execute("SELECT state,count(*) AS total FROM outbox GROUP BY state")}
            return {"rooms":self.db.execute("SELECT count(*) FROM rooms").fetchone()[0],
                    "contacts":self.db.execute("SELECT count(*) FROM contacts").fetchone()[0],
                    "deliveries":counts,
                    "faults":[dict(r) for r in self.db.execute("SELECT kind,created FROM faults ORDER BY id DESC LIMIT 20")]}
