"""Explicit private-chat bridge. No bot or MSN connection starts implicitly."""
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import time
from collections import OrderedDict, deque

from client_runtime import RuntimeOperationError
from msnp_wire import text_payload, ProtocolError
from outbox import _private_file, route
from telegram_bot import TelegramError, positive_id, valid_message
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
            self.db.execute("BEGIN IMMEDIATE")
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
                schema=self.db.execute("PRAGMA user_version").fetchone()[0]
                if schema not in (0,1):
                    raise ValueError("Unsupported Telegram ledger schema")
                migrate=schema==0 and self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='forwards'").fetchone()
                if migrate:
                    self.db.execute("ALTER TABLE forwards RENAME TO forwards_v0")
                self.db.execute("""CREATE TABLE IF NOT EXISTS forwards (
                    generation TEXT NOT NULL, sequence INTEGER NOT NULL, user_id INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('dispatching','sent','unknown','rejected')),
                    PRIMARY KEY(generation,sequence))""")
                if migrate:
                    self.db.execute("INSERT INTO forwards SELECT * FROM forwards_v0")
                    self.db.execute("DROP TABLE forwards_v0")
                self.db.execute("PRAGMA user_version=1")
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
        if status not in ("sent","unknown","rejected"):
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
        self._open_at = {}
        self._control_users = OrderedDict()
        self._control_times = deque()

    def _refresh_dynamic(self):
        if self.identity_book is None:
            return
        bindings=list(self._static_bindings)
        users={b.user_id for b in bindings}
        routes={b.destination for b in bindings}
        for actor,provider,account,peer in self.runtime.verified_telegram_bindings().result():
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
        # Enable only explicitly opted-in routes. The unified host already
        # enabled capture before login; standalone adapters begin here, not
        # by replaying any old memory events.
        self.runtime.configure_telegram_receivers(
            self.bot_id,tuple((b.actor(self.bot_id),*b.destination)
                              for b in self._static_bindings if b.receive)).result()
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
            not body.strip() or not valid_message(body)):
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

    def _control_reply(self,user,text):
        # A blocked/deactivated private chat must not stop delivery for
        # everyone. Never retry a send with an ambiguous response.
        now=time.monotonic()
        while self._control_times and now-self._control_times[0]>=60:
            self._control_times.popleft()
        last=self._control_users.get(user)
        if len(self._control_times)>=20 or (last is not None and now-last<2):
            return
        self._control_times.append(now)
        self._control_users[user]=now
        self._control_users.move_to_end(user)
        while len(self._control_users)>256:
            self._control_users.popitem(last=False)
        try:
            self.bot.send_text(user,text)
        except TelegramError as exc:
            if exc.code!=403:
                raise

    def _command(self,user,body):
        # Exact private slash commands only; never route slash commands
        # into MSN, including unsupported commands with parameters.
        command=body.strip().lower()
        if command in ("/start","/help","/id"):
            return ("你的 Telegram 用户 ID：" + str(user) +
                    "\n请将该 ID 私下提供给管理员以签发定向绑定码。"
                    "\n/status 查看绑定及最近投递状态；/stop 撤销自己的聊天授权。")
        binding=self.by_user.get(user)
        if command not in ("/status","/stop"):
            return None
        if binding is None:
            return "未启用聊天绑定。请联系管理员。"
        actor=binding.actor(self.bot_id)
        version,granted=self.runtime.telegram_grant_view(actor,*binding.destination).result()
        if command=="/stop":
            if granted:
                try:
                    self.runtime.telegram_grant(actor,*binding.destination,False,version).result()
                except RuntimeOperationError as exc:
                    if exc.code!="conflict":
                        raise
                    return "授权状态刚刚发生变化，请重新发送 /stop 确认撤权。"
            return "聊天授权已撤销，未派发的消息已取消。已开始的发送无法撤回。重新启用需管理员确认。"
        snap=self.runtime.snapshot()
        connected=(snap.state=="online" and snap.connection is not None and
                   (snap.connection.provider,snap.connection.account)==binding.destination[:2])
        if not granted:
            return "聊天授权未启用。请联系管理员。"
        names={"pending":"待发送","dispatching":"发送中","awaiting_ack":"待服务器确认",
               "sent":"服务器已确认（非已读）","unknown":"结果未知，请勿盲目重发",
               "cancelled":"已取消/拒绝"}
        rows=[j for j in self.runtime.list_jobs(actor,limit=50).result()
              if (j.provider,j.account,j.peer)==binding.destination][:5]
        # Avoid exposing addresses, message contents, other users or routes.
        lines=["聊天授权已启用；"+("MSN 已连接" if connected else "MSN 未连接，等待同步"),
               "最近投递："]
        lines.extend(f"{j.request_id.rsplit(':',1)[-1]}：{names[j.status]}" for j in rows)
        if not rows:
            lines.append("暂无消息")
        incoming=self.runtime.telegram_inbox_history(actor,*binding.destination).result()
        lines.append("最近 MSN → TG：")
        inbox_names={**names,"sent":"Telegram 已接受（非已读）","rejected":"Telegram 拒绝",
                     "expired":"待发送已过期"}
        lines.extend(inbox_names[j.status] for j in incoming)
        if not incoming:
            lines.append("暂无消息")
        return "\n".join(lines)

    def _get_updates(self,offset,stop):
        # Only retry a read/long-poll; the committed offset is unchanged.
        # Direct/manual polls have a bounded short retry budget. The
        # supervised worker instead uses one attempt and exposes recovery
        # state during its interruptible backoff.
        for attempt in range(3):
            try:
                return self.bot.get_updates(offset)
            except TelegramError as exc:
                if attempt==2 or not exc.retryable or exc.retry_after>60:
                    raise
                delay=max(2**attempt,exc.retry_after)
                if stop is not None:
                    if stop.wait(delay):
                        return []
                else:
                    time.sleep(delay)

    def poll_updates(self,stop=None,*,retry_reads=True):
        self._require()
        if stop is not None and stop.is_set():
            return 0
        offset = self.ledger.offset()
        updates = self._get_updates(offset,stop) if retry_reads else self.bot.get_updates(offset)
        self._refresh_dynamic()
        accepted = 0
        for update in updates:
            if stop is not None and stop.is_set():
                break
            ident = update["update_id"]
            if ident < offset:
                continue
            msg = self._private_text(update)
            if msg and msg[0]!=self.bot_id:
                try:
                    text_payload(msg[1])
                except (ValueError, UnicodeError):
                    # A private, authenticated sender with a configured
                    # route gets a bounded local rejection, not a silent drop.
                    offset=ident+1
                    self.ledger.advance(offset)
                    if msg[0] in self.by_user:
                        self._control_reply(msg[0],"文字超出旧版 MSN 长度限制或包含不支持的字符，消息未发送。")
                    continue
            if msg and msg[0]!=self.bot_id and msg[1].lstrip().startswith("/"):
                # Perform revocation before acknowledging the update. A
                # duplicate revoke is fail-closed; the reply is one-shot.
                notice=self._command(*msg)
                offset=ident+1
                self.ledger.advance(offset)
                if notice is not None:
                    self._control_reply(msg[0],notice)
                continue
            # Binding commands are private control data, never forwarded
            # into MSN, even if a challenge is invalid or support disabled.
            reserved,binding_status = (self._identity_message(update,msg) if msg and msg[0]!=self.bot_id else (False,None))
            if msg and not reserved and msg[0] not in self.by_user:
                self._refresh_dynamic()
            binding = self.by_user.get(msg[0]) if msg and not reserved else None
            rejection=None
            if binding is not None and binding.user_id != self.bot_id:
                try:
                    self.runtime.enqueue_job(binding.actor(self.bot_id), *binding.destination,
                                             f"tg:{self.bot_id}:{ident}", msg[1]).result()
                except RuntimeOperationError as exc:
                    # Denied actor messages are intentionally rejected, not
                    # retried later after a grant is created.
                    if exc.code not in ("not_allowed","policy_blocked","rate_limited","queue_full"):
                        raise
                    rejection={"not_allowed":"聊天授权未启用，消息未发送。",
                               "policy_blocked":"消息被本地内容规则阻止，未发送。",
                               "rate_limited":"触发发送限额，消息未发送。",
                               "queue_full":"待发送队列已满，本条消息未入队。"}[exc.code]
                else:
                    accepted += 1
            # Only advance after durable enqueue (or intentional rejection).
            offset = ident+1
            self.ledger.advance(offset)
            if rejection is not None:
                self._control_reply(msg[0],rejection)
            if binding_status is not None:
                # Confirmation is not a bridge message. Commit/advance first,
                # so a lost HTTP response never replays the proof or reply.
                notice = ("源身份已确认，请使用目标账户发送原绑定语句。"
                          if binding_status=="source_verified" else
                          "身份已验证。身份关联不代表聊天权限已启用。")
                try:
                    self.bot.send_text(msg[0],notice)
                except TelegramError as exc:
                    if exc.code!=403:
                        raise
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
        snap=self.runtime.snapshot()
        if snap.state!="online" or snap.connection is None:
            return 0
        ref=snap.connection
        count=0
        # Bound each batch so a large inbox cannot indefinitely delay
        # reading Telegram revocations and new control commands.
        for item in self.runtime.pending_telegram_inbox(ref,limit=10).result():
            if stop is not None and stop.is_set():
                break
            claimed=self.runtime.claim_telegram_inbox(ref,item.id).result()
            if claimed is None:
                continue
            actor,body=claimed
            # Claim commit is the irreversible dispatch boundary. Never
            # reattempt a claimed message, even after a missing HTTP response.
            if stop is not None and stop.is_set():
                self.runtime.finish_telegram_inbox(item.id,"cancelled").result()
                break
            try:
                self.bot.send_text(int(actor.rsplit(".",1)[-1]),body)
            except TelegramError as exc:
                status="rejected" if exc.code==403 else "unknown"
                self.runtime.finish_telegram_inbox(item.id,status).result()
                if exc.code==403:
                    continue
                raise
            except BaseException:
                self.runtime.finish_telegram_inbox(item.id,"unknown").result()
                raise
            self.runtime.finish_telegram_inbox(item.id,"sent").result()
            count+=1
        return count

    def cycle(self,stop=None,*,retry_reads=True):
        self._require()
        if stop is not None and stop.is_set():
            return
        # Read controls (especially /stop) before claiming pending messages.
        # This respects revocations in the fetched batch, not updates that
        # have not yet reached this worker.
        self.poll_updates(stop,retry_reads=retry_reads)
        for phase in (self.dispatch_pending,self.forward_messages):
            if stop is not None and stop.is_set():
                return
            phase(stop)

    def run(self, stop, *, on_state=None):
        """Explicit worker; recover transient Telegram faults only.

        Keep the same ledger and runtime for the whole recovery. A failed
        send has already been ended as unknown (or its control offset
        committed); never repeat it. Permanent API/TLS or local errors
        propagate to the host rather than being retried.
        """
        delay=1
        recovering=False
        def state(value):
            if on_state is not None:
                on_state(value)
        while not stop.is_set():
            try:
                if not self.started:
                    self.start()
                    if not recovering and not stop.is_set():
                        state("running")
                elif recovering:
                    # Prove that the configured bot is still the one
                    # authenticated by Telegram, before resuming its work.
                    self.bot.identify()
                if stop.is_set():
                    break
                self.cycle(stop,retry_reads=False)
            except TelegramError as exc:
                if not exc.retryable:
                    raise
                if stop.is_set():
                    break
                recovering=True
                state("recovering")
                if stop.wait(max(delay,exc.retry_after)):
                    break
                delay=min(delay*2,60)
            else:
                if stop.is_set():
                    break
                if recovering:
                    state("running")
                recovering=False
                delay=1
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
