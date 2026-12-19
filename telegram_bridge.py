"""Explicit private-chat bridge. No bot or MSN connection starts implicitly."""
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import time

from client_runtime import EventGap, RuntimeOperationError
from msnp_wire import text_payload, ProtocolError
from outbox import _private_file, route
from telegram_bot import positive_id, valid_message
from identity_book import Identity, IdentityBook, BindingDenied, binding_token


@dataclass(frozen=True)
class Binding:
    user_id: int
    provider: str
    account: str
    peer: str
    receive: bool = False

    def __post_init__(self):
        if not positive_id(self.user_id) or type(self.receive) is not bool:
            raise ValueError("Explicit private Telegram user and receive permission required")
        provider, account, peer = route(self.provider, self.account, self.peer)
        object.__setattr__(self, "account", account)
        object.__setattr__(self, "peer", peer)

    @property
    def destination(self):
        return self.provider, self.account, self.peer

    def actor(self, bot_id):
        return f"telegram:{bot_id}.{self.user_id}"


class TelegramLedger:
    """A separate private SQLite DB; one active worker per canonical path."""
    def __init__(self, path, bot_id):
        if not positive_id(bot_id):
            raise ValueError("Invalid bot ID")
        path = Path(path).expanduser().resolve()
        owner = path.with_name(path.name+".owner.sqlite")
        self._lock = self.db = None
        try:
            _private_file(owner)
            self._lock = sqlite3.connect(owner, timeout=0, isolation_level=None)
            self._lock.execute("BEGIN IMMEDIATE")
            _private_file(path)
            self.db = sqlite3.connect(path, timeout=3)
            self.db.execute("PRAGMA synchronous=FULL")
            with self.db:
                version = self.db.execute("PRAGMA application_id").fetchone()[0]
                if version == 0:
                    if self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone():
                        raise ValueError("Unrecognized Telegram ledger")
                    self.db.execute("PRAGMA application_id=1397575252")
                elif version != 1397575252:
                    raise ValueError("Unrecognized Telegram ledger")
                self.db.execute("CREATE TABLE IF NOT EXISTS bot_state(bot INTEGER PRIMARY KEY, offset INTEGER NOT NULL)")
                row = self.db.execute("SELECT bot FROM bot_state").fetchone()
                if row is not None and row[0] != bot_id:
                    raise ValueError("Telegram ledger belongs to a different bot")
                self.db.execute("INSERT OR IGNORE INTO bot_state VALUES(?,0)", (bot_id,))
                self.db.execute("""CREATE TABLE IF NOT EXISTS forwards (
                    generation TEXT NOT NULL, sequence INTEGER NOT NULL, user_id INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('dispatching','sent','unknown')),
                    PRIMARY KEY(generation,sequence))""")
                self.db.execute("UPDATE forwards SET status='unknown' WHERE status='dispatching'")
            self.bot_id = bot_id
        except BaseException:
            self.close()
            raise

    def offset(self):
        return self.db.execute("SELECT offset FROM bot_state WHERE bot=?", (self.bot_id,)).fetchone()[0]

    def advance(self, offset):
        with self.db:
            self.db.execute("UPDATE bot_state SET offset=max(offset,?) WHERE bot=?", (offset,self.bot_id))

    def reserve(self, generation, sequence, user_id):
        with self.db:
            return self.db.execute("INSERT OR IGNORE INTO forwards VALUES(?,?,?,'dispatching')",
                                   (generation,sequence,user_id)).rowcount == 1

    def finish(self, generation, sequence, status):
        if status not in ("sent","unknown"):
            raise ValueError("Invalid forwarding result")
        with self.db:
            self.db.execute("UPDATE forwards SET status=? WHERE generation=? AND sequence=? AND status='dispatching'",
                            (status,generation,sequence))

    def close(self):
        try:
            if self.db is not None:
                self.db.close()
                self.db = None
        finally:
            if self._lock is not None:
                self._lock.close()
                self._lock = None


class TelegramBridge:
    """Trusted adapter, one owner thread. No webhooks, group chats, or bot-to-bot."""
    def __init__(self, runtime, bot, ledger_path, bindings, *, identity_book=None):
        if identity_book is not None and not isinstance(identity_book, IdentityBook):
            raise ValueError("Invalid identity book")
        self.identity_book = identity_book
        self.runtime, self.bot = runtime, bot
        self.bot_id = bot.expected_bot_id
        bindings = tuple(bindings)
        if len(bindings) > 100 or any(not isinstance(x, Binding) or x.user_id == self.bot_id for x in bindings):
            raise ValueError("Invalid binding list")
        self._static_bindings=bindings
        self.by_user = {b.user_id:b for b in bindings}
        self.by_route = {b.destination:b for b in bindings}
        if len(self.by_user) != len(bindings) or len(self.by_route) != len(bindings):
            raise ValueError("One private chat per MSN route; ambiguous bindings rejected")
        self.ledger = TelegramLedger(ledger_path, self.bot_id)
        self.started = False
        self.cursor = 0
        self._open_at = {}

    def _refresh_dynamic(self):
        if self.identity_book is None:
            return
        bindings=list(self._static_bindings)
        users={b.user_id for b in bindings}
        routes={b.destination for b in bindings}
        for actor,provider,account,peer in self.runtime.automatic_bindings().result():
            prefix=f"telegram:{self.bot_id}."
            if not actor.startswith(prefix):
                continue
            user=int(actor[len(prefix):])
            dest=provider,account,peer
            if user in users or dest in routes:
                continue
            bindings.append(Binding(user,*dest,receive=True))
            users.add(user);routes.add(dest)
        self.by_user={b.user_id:b for b in bindings}
        self.by_route={b.destination:b for b in bindings}
        self._open_at={d:t for d,t in self._open_at.items() if d in routes}

    def start(self):
        if self.started:
            raise RuntimeError("Bridge already started")
        for binding in self.by_user.values():
            # Validate runtime configuration and persistent authorization
            # store before contacting Telegram. A missing grant is allowed
            # but will deny that binding until an administrator grants it.
            self.runtime.actor_granted(binding.actor(self.bot_id), *binding.destination).result()
        self.bot.identify()
        # New adapter never forwards old history without explicit consent.
        try:
            self.cursor = self.runtime.events(0, limit=1).latest
        except EventGap as gap:
            self.cursor = gap.latest
        self.started = True
        self._refresh_dynamic()
        return self

    def _require(self):
        if not self.started:
            raise RuntimeError("Bridge not started")

    @staticmethod
    def _private_text(update):
        m = update.get("message")
        if not isinstance(m, dict) or "sender_chat" in m:
            return None
        sender, chat, body = m.get("from"), m.get("chat"), m.get("text")
        if (not isinstance(sender, dict) or not isinstance(chat, dict) or
            sender.get("is_bot") is not False or not positive_id(sender.get("id")) or
            chat.get("type") != "private" or type(chat.get("id")) is not int or
            chat["id"] != sender["id"] or not isinstance(body, str) or
            not body.strip() or body.lstrip().startswith("/") or len(body)>1200):
            return None
        try:
            text_payload(body)
        except (ValueError, UnicodeError):
            return None
        return sender["id"], body

    def _identity_message(self, update, msg):
        # The validated private chat/from ID came from this bot's HTTPS
        # getUpdates, never from a user-supplied address or display name.
        reserved, token = binding_token(msg[1])
        status = None
        if self.identity_book is not None:
            identity = Identity.telegram(self.bot_id, msg[0])
            sender = update["message"]["from"]
            first, last = sender.get("first_name"), sender.get("last_name", "")
            name = (" ".join((first,last)).strip()
                    if isinstance(first,str) and isinstance(last,str) else None)
            if reserved:
                if token is not None:
                    try:
                        status=self.identity_book.redeem(identity, token, name).status
                    except BindingDenied:
                        pass  # No contact/permission change, no token echo.
            elif isinstance(first,str) and isinstance(last,str):
                self.identity_book.update_name(identity,name)
        return reserved,status

    def poll_updates(self,stop=None):
        self._require()
        offset = self.ledger.offset()
        updates = self.bot.get_updates(offset)
        self._refresh_dynamic()
        accepted = 0
        for update in updates:
            if stop is not None and stop.is_set():
                break
            ident = update["update_id"]
            if ident < offset:
                continue
            msg = self._private_text(update)
            # Binding commands are private control data, never forwarded
            # into MSN, even if a challenge is invalid or support disabled.
            reserved,binding_status = (self._identity_message(update,msg) if msg and msg[0]!=self.bot_id else (False,None))
            if msg and not reserved and msg[0] not in self.by_user:
                self._refresh_dynamic()
            binding = self.by_user.get(msg[0]) if msg and not reserved else None
            if binding is not None and binding.user_id != self.bot_id:
                try:
                    self.runtime.enqueue_job(binding.actor(self.bot_id), *binding.destination,
                                             f"tg:{self.bot_id}:{ident}", msg[1]).result()
                except RuntimeOperationError as exc:
                    # Denied actor messages are intentionally rejected, not
                    # retried later after a grant is created.
                    if exc.code not in ("not_allowed","policy_blocked","rate_limited"):
                        raise
                else:
                    accepted += 1
            # Only advance after durable enqueue (or intentional rejection).
            offset = ident+1
            self.ledger.advance(offset)
            if binding_status is not None:
                # Confirmation is not a bridge message. Commit/advance first,
                # so a lost HTTP response never replays the proof or reply.
                notice = ("源身份已确认，请使用目标账户发送原绑定语句。"
                          if binding_status=="source_verified" else
                          "身份已验证。身份关联不代表聊天权限已启用。")
                self.bot.send_text(msg[0],notice)
        return accepted

    def dispatch_pending(self,stop=None):
        self._require()
        self._refresh_dynamic()
        snap = self.runtime.snapshot()
        if snap.state != "online" or snap.connection is None:
            return 0
        ref = snap.connection
        count = 0
        for b in self.by_user.values():
            if stop is not None and stop.is_set():
                break
            if (b.provider,b.account) != (ref.provider,ref.account):
                continue
            actor = b.actor(self.bot_id)
            jobs = self.runtime.pending_jobs(actor, limit=1000).result()
            job = next((j for j in jobs if (j.provider,j.account,j.peer)==b.destination), None)
            if job is None:
                continue
            try:
                state = self.runtime.chat_state(ref,b.peer).result()
            except RuntimeOperationError as exc:
                # A normal disconnect/provider switch can invalidate ref
                # while this independent worker is between commands.
                if exc.code == "not_allowed" and self.runtime.snapshot().connection != ref:
                    return count
                raise
            if state == "idle":
                # A rejected invitation cannot create a hot retry loop.
                key = b.destination
                now = time.monotonic()
                if now >= self._open_at.get(key,0):
                    self._open_at[key] = now+30
                    try:
                        self.runtime.open_job_chat(ref,actor,job.id).result()
                    except RuntimeOperationError as exc:
                        if exc.code not in ("protocol_error","not_allowed"):
                            raise
            elif state == "ready":
                try:
                    outcome = self.runtime.dispatch_job(ref,actor,job.id).result()
                except RuntimeOperationError as exc:
                    if exc.code not in ("protocol_error","not_allowed"):
                        raise
                else:
                    count += int(outcome.status in ("awaiting_ack","sent","unknown"))
        return count

    def forward_messages(self,stop=None):
        self._require()
        # EventGap is deliberate: stop, not silent message loss/replay.
        self._refresh_dynamic()
        batch = self.runtime.events(self.cursor,limit=100)
        count = 0
        for record in batch.records:
            if stop is not None and stop.is_set():
                break
            if record.kind == "message" and record.connection is not None:
                ref = record.connection
                peer, _, body = record.data
                b = self.by_route.get((ref.provider,ref.account,peer))
                if b is None and record.telegram_grants:
                    self._refresh_dynamic()
                    b=self.by_route.get((ref.provider,ref.account,peer))
                if (b is not None and b.receive and valid_message(body)
                        and self.runtime.snapshot().connection == ref):
                    actor = b.actor(self.bot_id)
                    # A grant created after the message arrived cannot expose
                    # earlier messages. Revoke/regrant changes the version.
                    version = dict(record.telegram_grants).get(actor)
                    if version is not None:
                        try:
                            contacts = self.runtime.contacts(ref).result()
                        except RuntimeOperationError as exc:
                            if exc.code != "not_allowed" or self.runtime.snapshot().connection == ref:
                                raise
                            contacts = ()
                        current,allowed = self.runtime.telegram_grant_view(actor,*b.destination).result()
                        if (allowed and current==version and self.runtime.snapshot().connection==ref
                                and any(c.account == peer and c.allowed and c.eligible for c in contacts)
                                and (stop is None or not stop.is_set())):
                            if self.ledger.reserve(ref.generation,record.sequence,b.user_id):
                                # A durable one-shot marker precedes Telegram
                                # HTTP; an ambiguous response is never retried.
                                try:
                                    self.bot.send_text(b.user_id,body)
                                except BaseException:
                                    self.ledger.finish(ref.generation,record.sequence,"unknown")
                                    self.cursor = record.sequence
                                    raise
                                self.ledger.finish(ref.generation,record.sequence,"sent")
                                count += 1
            self.cursor = record.sequence
        return count

    def cycle(self,stop=None):
        self._require()
        for phase in (self.dispatch_pending,self.forward_messages,self.poll_updates,
                      self.dispatch_pending,self.forward_messages):
            if stop is not None and stop.is_set():
                return
            phase(stop)

    def run(self, stop):
        """Explicit foreground worker; caller handles failures/shutdown."""
        self._require()
        while not stop.is_set():
            self.cycle(stop)
            if stop.wait(0.25):
                break

    def close(self):
        self.started = False
        self.ledger.close()

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()
