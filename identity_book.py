"""Durable identity metadata, separate from MSN roster and message grants.

Trusted authenticated adapters only. Neither an Identity object nor a display
name authenticates anyone; do not expose register/issue/redeem as public APIs.
A targeted challenge proves association, not permission to send messages.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
import hashlib
import re
import secrets
import sqlite3
import time
import unicodedata
from uuid import UUID, uuid4

from msnp_roster import address
from outbox import _private_file
from msnp_wire import ProtocolError

PLATFORMS = ("mc", "telegram", "msn", "email")
PRIORITY = PLATFORMS[:3]
UNNAMED = "未命名联系人"
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
SCOPE_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
MAX_CONTACTS = 10000
MAX_CHALLENGES = 1000
CHALLENGE_TTL = 600
_APP_ID = 0x534B4944


def _number(value, maximum):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value) or int(value) > maximum:
        raise ValueError("Invalid identity number")
    return value


@dataclass(frozen=True)
class Identity:
    platform: str
    issuer: str
    subject: str

    def __post_init__(self):
        p, i, s = self.platform, self.issuer, self.subject
        if not all(isinstance(v, str) for v in (p, i, s)):
            raise ValueError("Identity fields must be strings")
        if p == "msn":
            provider, sep, owner = i.partition(":")
            if not sep or provider not in ("crosstalk", "selfhost"):
                raise ValueError("Invalid MSN scope")
            owner, peer = address(owner), address(s)
            if owner == peer or "%" in owner or "%" in peer:
                raise ValueError("Invalid MSN peer")
            i, s = provider + ":" + owner, peer
        elif p == "telegram":
            _number(i, 2**53-1)
            _number(s, 2**53-1)
            if i == s:
                raise ValueError("Bot cannot be a contact")
        elif p == "email":
            if not SCOPE_PATTERN.fullmatch(i):
                raise ValueError("Invalid Email issuer")
            # Domain is case insensitive; keep the local part intact.
            address(s)
            local, domain = s.rsplit("@", 1)
            s = local + "@" + domain.lower()
        elif p == "mc":
            if i == "bedrock":
                _number(s, 2**64-1)
            elif i == "java" or (i.startswith("yggdrasil:") and SCOPE_PATTERN.fullmatch(i[10:])):
                # UUID validity is not proof of authentication.
                if not re.fullmatch(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})", s):
                    raise ValueError("Invalid Minecraft profile UUID")
                u = UUID(s)
                if u.int == 0:
                    raise ValueError("Nil UUID")
                s = str(u)
            else:
                raise ValueError("Unknown Minecraft authentication issuer")
        else:
            raise ValueError("Unknown identity platform")
        object.__setattr__(self, "issuer", i)
        object.__setattr__(self, "subject", s)

    def key(self):
        return self.platform, self.issuer, self.subject

    @classmethod
    def msn(cls, provider, account, peer):
        return cls("msn", provider + ":" + account, peer)

    @classmethod
    def telegram(cls, bot, user):
        if type(bot) is not int or type(user) is not int:
            raise ValueError("Invalid Telegram IDs")
        return cls("telegram", str(bot), str(user))


def usable_name(value):
    """Reject dangerous controls, blank or oversized external names."""
    if not isinstance(value, str) or len(value) > 128:
        return None
    if any(unicodedata.category(c) in ("Cc", "Cs", "Zl", "Zp") or
           (unicodedata.category(c) == "Cf" and c not in ("\u200c","\u200d")) or
           unicodedata.bidirectional(c) in ("RLE", "LRE", "RLO", "LRO", "PDF", "RLI", "LRI", "FSI", "PDI")
           for c in value):
        return None
    value = value.strip()
    if not value or not any(unicodedata.category(c)[0] not in ("C", "M", "Z") for c in value):
        return None
    # Do not use an address substituted by an upstream roster as a name.
    try:
        address(value)
    except ProtocolError:
        pass
    else:
        return None
    return value


def _name(identity, value):
    return None if identity.platform == "email" else usable_name(value)


@dataclass(frozen=True)
class IdentityView:
    identity: Identity
    name: str | None


@dataclass(frozen=True)
class ContactView:
    id: str
    revision: int
    display_name: str
    display_source: str | None
    identities: tuple[IdentityView, ...]


@dataclass(frozen=True)
class BindingResult:
    status: str
    contact: ContactView
    auto_add: bool = False
    auto_telegram: bool = False


class BindingDenied(PermissionError):
    """Generic rejection, no disclosure of which target or token exists."""


def binding_token(body):
    """Return (reserved, token); malformed reserved messages must not forward."""
    if not isinstance(body, str):
        return False, None
    stripped = body.strip()
    if not stripped.startswith("绑定"):
        return False, None
    rest = stripped[2:]
    if rest and not rest[0].isspace():
        return False, None
    token = rest.strip()
    return True, token if TOKEN_PATTERN.fullmatch(token) else None


class IdentityBook:
    """Private SQLite registry with serialized transactions and one process owner.

    One slot per platform per contact. An existing independent contact never
    merges implicitly even if names or claimed account identifiers match.
    """
    def __init__(self, path, *, _clock=time.monotonic):
        self._mutex = RLock()
        self._clock = _clock
        self._db = self._owner = None
        path = Path(path).expanduser().resolve()
        owner_path = path.with_name(path.name + ".owner.sqlite")
        try:
            _private_file(owner_path)
            self._owner = sqlite3.connect(owner_path, timeout=0, isolation_level=None, check_same_thread=False)
            try:
                self._owner.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                raise BindingDenied("Identity book already owned or unavailable") from None
            _private_file(path)
            self._db = sqlite3.connect(path, timeout=3, isolation_level=None, check_same_thread=False)
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA secure_delete=ON")
            with self._tx() as db:
                app = db.execute("PRAGMA application_id").fetchone()[0]
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if app == 0 and version == 0:
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchone():
                        raise ValueError("Unrecognized identity database")
                    db.execute("""CREATE TABLE contacts (
                        id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0))""")
                    db.execute("""CREATE TABLE identities (
                        platform TEXT NOT NULL CHECK(platform IN ('mc','telegram','msn','email')),
                        issuer TEXT NOT NULL, subject TEXT NOT NULL, name TEXT,
                        contact TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
                        PRIMARY KEY(platform,issuer,subject), UNIQUE(contact,platform))""")
                    db.execute("""CREATE TABLE challenges (
                        digest TEXT PRIMARY KEY, contact TEXT REFERENCES contacts(id) ON DELETE CASCADE,
                        revision INTEGER, platform TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
                        source_platform TEXT, source_issuer TEXT, source_subject TEXT,
                        approved INTEGER NOT NULL CHECK(approved IN (0,1)), issued INTEGER NOT NULL,
                        expires INTEGER NOT NULL, UNIQUE(contact,platform), UNIQUE(platform,issuer,subject))""")
                    db.execute("PRAGMA application_id="+str(_APP_ID))
                    db.execute("PRAGMA user_version=1")
                elif app != _APP_ID or version not in (1,2):
                    raise ValueError("Unrecognized identity database")
                if version in (0,1):
                    db.execute("ALTER TABLE challenges ADD COLUMN auto_add INTEGER NOT NULL DEFAULT 0 CHECK(auto_add IN (0,1))")
                    db.execute("PRAGMA user_version=2")
                # Restart revokes all outstanding proofs, including after clock changes.
                db.execute("DELETE FROM challenges")
        except BaseException:
            self.close()
            raise

    @contextmanager
    def _tx(self):
        with self._mutex:
            db = self._db
            if db is None:
                raise RuntimeError("Identity book closed")
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def _identity(value):
        if not isinstance(value, Identity):
            raise ValueError("Validated identity required")
        return value

    @staticmethod
    def _row(db, identity):
        return db.execute("""SELECT contact,name FROM identities
                        WHERE platform=? AND issuer=? AND subject=?""", identity.key()).fetchone()

    @staticmethod
    def _view(db, ident):
        c = db.execute("SELECT revision FROM contacts WHERE id=?", (ident,)).fetchone()
        if c is None:
            return None
        rows = db.execute("SELECT platform,issuer,subject,name FROM identities WHERE contact=? ORDER BY platform", (ident,))
        items = tuple(IdentityView(Identity(r["platform"], r["issuer"], r["subject"]), r["name"]) for r in rows)
        names = {r.identity.platform: _name(r.identity, r.name) for r in items}
        source = next((p for p in PRIORITY if names.get(p)), None)
        return ContactView(ident, c["revision"], names[source] if source else UNNAMED, source, items)

    def register(self, authenticated, name=None):
        """Authenticated source plus trusted owner approval for new contacts."""
        identity = self._identity(authenticated)
        name = _name(identity, name)
        with self._tx() as db:
            row = self._row(db, identity)
            if row is not None:
                ident = row["contact"]
                db.execute("UPDATE identities SET name=? WHERE platform=? AND issuer=? AND subject=?", (name, *identity.key()))
            else:
                if db.execute("SELECT count(*) FROM contacts").fetchone()[0] >= MAX_CONTACTS:
                    raise BindingDenied("Contact limit")
                ident = uuid4().hex
                db.execute("INSERT INTO contacts VALUES(?,1)", (ident,))
                db.execute("INSERT INTO identities VALUES(?,?,?,?,?)", (*identity.key(), name, ident))
            return self._view(db, ident)

    def update_name(self, authenticated, name):
        """Only update an already-associated verified identity, never create it."""
        identity = self._identity(authenticated)
        with self._tx() as db:
            row = self._row(db, identity)
            if row is None:
                return None
            db.execute("UPDATE identities SET name=? WHERE platform=? AND issuer=? AND subject=?",
                       (_name(identity, name), *identity.key()))
            return self._view(db, row["contact"])

    def find(self, identity):
        identity = self._identity(identity)
        with self._tx() as db:
            row = self._row(db, identity)
            return self._view(db, row["contact"]) if row else None

    def get(self, ident):
        if not isinstance(ident,str) or not re.fullmatch(r"[a-f0-9]{32}",ident):
            raise ValueError("Invalid contact ID")
        with self._tx() as db:
            return self._view(db,ident)

    def contacts(self, *, after="", limit=100):
        if not isinstance(after, str) or (after and not re.fullmatch(r"[a-f0-9]{32}", after)) or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Invalid contact page")
        with self._tx() as db:
            rows = db.execute("SELECT id FROM contacts WHERE id>? ORDER BY id LIMIT ?", (after, limit)).fetchall()
            return tuple(self._view(db, r[0]) for r in rows)

    def _challenge(self, db, target, view, source, approved, now, auto_add=False):
        row=self._row(db,target)
        ident, revision = (view.id, view.revision) if view else (None, None)
        # The explicit auto-add flow may reverify a known MSN identity after
        # an interrupted membership change. It cannot attach it elsewhere.
        reverify=bool(auto_add and row is not None and row["contact"]==ident)
        if row is not None and not reverify:
            raise BindingDenied("Binding unavailable")
        if view and any(x.identity.platform == target.platform for x in view.identities) and not reverify:
            raise BindingDenied("Binding unavailable")
        db.execute("DELETE FROM challenges WHERE expires<=? OR issued>?", (now, now))
        # Replace a proof for this contact/slot, but do not hijack pending
        # proofs for the same target issued to a different contact.
        db.execute("DELETE FROM challenges WHERE contact IS ? AND platform=? AND (contact IS NOT NULL OR (issuer=? AND subject=?))",
                   (ident, *target.key()))
        if (db.execute("SELECT count(*) FROM challenges").fetchone()[0] >= MAX_CHALLENGES or
                db.execute("SELECT 1 FROM challenges WHERE platform=? AND issuer=? AND subject=?",
                           target.key()).fetchone()):
            raise BindingDenied("Binding unavailable")
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        db.execute("INSERT INTO challenges VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (digest, ident, revision, *target.key(), *(source.key() if source else (None,None,None)),
                    int(approved), now, now+CHALLENGE_TTL,int(auto_add)))
        return token

    def issue(self, authenticated_source, expected_target):
        """Trusted authenticated source and explicit owner approval, privately."""
        source, target = self._identity(authenticated_source), self._identity(expected_target)
        with self._tx() as db:
            row = self._row(db, source)
            if row is None:
                raise BindingDenied("Binding unavailable")
            return self._challenge(db, target, self._view(db, row["contact"]), source, True, int(self._clock()))

    def prepare(self, target, *, contact_id=None, revision=None, source_platform=None, auto_add=False):
        """Owner-only issuance. Existing associations need fresh source proof.

        No identity is created until an authenticated target submits the code.
        For an existing contact the chosen verified source must submit it first.
        """
        target = self._identity(target)
        if type(auto_add) is not bool or (auto_add and target.platform!="msn"):
            raise ValueError("Automatic contact verification requires MSN")
        with self._tx() as db:
            if contact_id is None:
                if revision is not None or source_platform is not None:
                    raise ValueError("Invalid source")
                row=self._row(db,target) if auto_add else None
                view, source = (self._view(db,row["contact"]) if row else None), None
            else:
                if (not isinstance(contact_id, str) or not re.fullmatch(r"[a-f0-9]{32}", contact_id)
                        or type(revision) is not int or revision < 1 or source_platform not in PLATFORMS):
                    raise ValueError("Invalid source")
                view = self._view(db, contact_id)
                if view is None or view.revision != revision:
                    raise BindingDenied("Binding unavailable")
                source = next((x.identity for x in view.identities if x.identity.platform == source_platform), None)
                if source is None:
                    raise BindingDenied("Binding unavailable")
            return self._challenge(db, target, view, source, source is None, int(self._clock()),auto_add)

    def pending_msn_offer(self, provider, account, peer):
        """Opaque offer identifier for an exact, approved, unexpired target."""
        target=Identity.msn(provider,account,peer)
        with self._tx() as db:
            row=db.execute("SELECT * FROM challenges WHERE platform=? AND issuer=? AND subject=?",target.key()).fetchone()
            now=int(self._clock())
            if row is None or not row["auto_add"] or not row["approved"] or not row["issued"]<=now<row["expires"]:
                return None
            if row["contact"]:
                view=self._view(db,row["contact"])
                if view is None or view.revision!=row["revision"]:
                    return None
            return row["digest"]

    def cancel_msn_offers(self, provider, account, peer):
        target=Identity.msn(provider,account,peer)
        with self._tx() as db:
            db.execute("""DELETE FROM challenges WHERE (platform=? AND issuer=? AND subject=?)
                OR (source_platform=? AND source_issuer=? AND source_subject=?)""",(*target.key(),*target.key()))

    def redeem(self, authenticated_target, token, name=None, *, expected_offer=None):
        target = self._identity(authenticated_target)
        if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
            raise BindingDenied("Binding unavailable")
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._tx() as db:
            now = int(self._clock())
            row = db.execute("SELECT * FROM challenges WHERE digest=?", (digest,)).fetchone()
            if row is None or not row["issued"] <= now < row["expires"]:
                raise BindingDenied("Binding unavailable")
            if expected_offer is not None and (digest!=expected_offer or not row["auto_add"] or not row["approved"]):
                raise BindingDenied("Binding unavailable")
            ident = row["contact"]
            view = self._view(db, ident) if ident else None
            if ident and (view is None or view.revision != row["revision"]):
                raise BindingDenied("Binding unavailable")
            source = tuple(row[k] for k in ("source_platform","source_issuer","source_subject"))
            if not row["approved"] and source == target.key():
                source_row = self._row(db,target)
                if view is None or source_row is None or source_row["contact"] != ident:
                    raise BindingDenied("Binding unavailable")
                db.execute("UPDATE challenges SET approved=1 WHERE digest=?", (digest,))
                db.execute("UPDATE identities SET name=? WHERE platform=? AND issuer=? AND subject=?",
                           (_name(target,name),*target.key()))
                return BindingResult("source_verified",self._view(db,ident))
            existing=self._row(db,target)
            reverify=bool(row["auto_add"] and existing is not None and existing["contact"]==ident)
            if (not row["approved"] or tuple(row[k] for k in ("platform","issuer","subject")) != target.key()
                    or (existing is not None and not reverify) or
                    (view is not None and any(x.identity.platform == target.platform for x in view.identities) and not reverify)):
                raise BindingDenied("Binding unavailable")
            if reverify:
                db.execute("DELETE FROM challenges WHERE contact=?",(ident,))
                db.execute("UPDATE identities SET name=? WHERE platform=? AND issuer=? AND subject=?",(_name(target,name),*target.key()))
                return BindingResult("reverified",self._view(db,ident),True,source[0]=="telegram")
            if ident is None:
                if db.execute("SELECT count(*) FROM contacts").fetchone()[0] >= MAX_CONTACTS:
                    raise BindingDenied("Contact limit")
                ident = uuid4().hex
                db.execute("INSERT INTO contacts VALUES(?,1)", (ident,))
                db.execute("DELETE FROM challenges WHERE digest=?", (digest,))
                status = "enrolled"
            else:
                db.execute("UPDATE contacts SET revision=revision+1 WHERE id=?", (ident,))
                db.execute("DELETE FROM challenges WHERE contact=?", (ident,))
                status = "linked"
            db.execute("INSERT INTO identities VALUES(?,?,?,?,?)", (*target.key(), _name(target,name), ident))
            return BindingResult(status,self._view(db,ident),bool(row["auto_add"]),bool(row["auto_add"]) and source[0]=="telegram")

    def unlink(self, authenticated, *, expected_revision):
        """Trusted adapter/owner with current revision; not a chat grant API."""
        identity = self._identity(authenticated)
        if type(expected_revision) is not int or expected_revision < 1:
            raise ValueError("Invalid contact revision")
        with self._tx() as db:
            row = self._row(db, identity)
            if row is None:
                raise BindingDenied("Binding unavailable")
            ident = row["contact"]
            view = self._view(db, ident)
            if view.revision != expected_revision:
                raise BindingDenied("Binding unavailable")
            db.execute("DELETE FROM challenges WHERE contact=?", (ident,))
            db.execute("DELETE FROM identities WHERE platform=? AND issuer=? AND subject=?", identity.key())
            if len(view.identities) == 1:
                db.execute("DELETE FROM contacts WHERE id=?", (ident,))
                return None
            db.execute("UPDATE contacts SET revision=revision+1 WHERE id=?", (ident,))
            return self._view(db, ident)

    def msn_displays(self, provider, account, peers):
        """Resolve one roster snapshot in a transaction, not N SQL queries."""
        if provider not in ("crosstalk","selfhost"):
            raise ValueError("Invalid provider")
        issuer=provider+":"+address(account)
        with self._tx() as db:
            rows=db.execute("""SELECT m.subject,p.platform,p.name FROM identities m
                JOIN identities p ON m.contact=p.contact
                WHERE m.platform='msn' AND m.issuer=? AND p.platform IN ('mc','telegram','msn')""",(issuer,))
            names={}
            for peer,platform,name in rows:
                names.setdefault(peer,{})[platform]=usable_name(name)
            result=[]
            for peer,live_name in peers:
                peer=address(peer)
                name=usable_name(live_name)
                if peer==address(account):
                    result.append((name,"msn") if name else (UNNAMED,None))
                    continue
                key=Identity.msn(provider,account,peer)
                linked=names.get(key.subject,{})
                # A synchronized roster can refresh the nickname of an
                # existing verified MSN identity. It never creates an identity.
                if "msn" in linked and linked["msn"] != name:
                    db.execute("UPDATE identities SET name=? WHERE platform=? AND issuer=? AND subject=?",
                               (name,*key.key()))
                if linked.get("mc"):
                    result.append((linked["mc"],"mc"))
                elif linked.get("telegram"):
                    result.append((linked["telegram"],"telegram"))
                else:
                    result.append((name,"msn") if name else (UNNAMED,None))
            return tuple(result)

    def msn_display(self, provider, account, peer, live_name):
        return self.msn_displays(provider,account,((peer,live_name),))[0]

    def close(self):
        with self._mutex:
            try:
                if self._db is not None:
                    self._db.close()
                    self._db = None
            finally:
                if self._owner is not None:
                    self._owner.close()
                    self._owner = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
