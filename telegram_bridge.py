"""Explicit private-chat bridge. No bot or MSN connection starts implicitly."""
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import time
from collections import OrderedDict, deque
from bisect import bisect_right

MAX_ROUTE_CHECKS_PER_CYCLE = 32

from client_runtime import RuntimeOperationError
from msnp_wire import text_payload, ProtocolError
from outbox import _private_file, route
from telegram_bot import TelegramError, positive_id, valid_message
from identity_book import Identity, IdentityBook, BindingDenied, binding_token


class TelegramCursorReview(RuntimeError):
    """A stale/legacy cursor cannot safely distinguish old and new updates."""
    def __init__(self):
        super().__init__("Telegram update cursor needs administrator review")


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
    # Telegram retains updates for at most 24 hours and may assign a random
    # update_id after a week without updates. Stop using a positive offset
    # well before that boundary, even if the worker has been offline.
    CURSOR_TTL=48*60*60

    def __init__(self, path, bot_id, *, _clock=time.time):
        if not positive_id(bot_id):
            raise ValueError("Invalid bot ID")
        path = Path(path).expanduser().resolve()
        owner = path.with_name(path.name+".owner.sqlite")
        self._lock = self.db = None
        self._clock=_clock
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
                self.db.execute("INSERT OR IGNORE INTO bot_state(bot,offset) VALUES(?,0)", (bot_id,))
                schema=self.db.execute("PRAGMA user_version").fetchone()[0]
                if schema not in (0,1,2):
                    raise ValueError("Unsupported Telegram ledger schema")
                if schema<2:
                    # No invented timestamp for a pre-upgrade cursor. The
                    # first poll probes without acknowledging any updates.
                    self.db.execute("ALTER TABLE bot_state ADD COLUMN observed_at INTEGER")
                    self.db.execute("ALTER TABLE bot_state ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0")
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
                self.db.execute("PRAGMA user_version=2")
                self.db.execute("UPDATE forwards SET status='unknown' WHERE status='dispatching'")
            self.bot_id = bot_id
        except BaseException:
            self.close()
            raise

    def offset(self):
        return self.db.execute("SELECT offset FROM bot_state WHERE bot=?", (self.bot_id,)).fetchone()[0]

    def _cursor(self):
        return self.db.execute("SELECT offset,observed_at,epoch FROM bot_state WHERE bot=?",
                               (self.bot_id,)).fetchone()

    def poll_cursor(self):
        """Read plan only: never acknowledge a possibly obsolete offset."""
        offset,seen,_=self._cursor()
        now=int(self._clock())
        if seen is None:
            return (0,"legacy") if offset else (0,"current")
        if now<seen:
            raise TelegramCursorReview()
        if now-seen>=self.CURSOR_TTL:
            return 0,"expired"
        return offset,"current"

    def accept_batch(self, mode, updates):
        """Commit an epoch/observation before any external side effects.

        A non-destructive zero-offset probe avoids silently acknowledging
        a newly assigned lower ID. In the rare ambiguous migration or clock
        jump case, stop rather than replay a binding, revoke or send.
        """
        original=self._cursor()
        offset,seen,epoch=original
        now=int(self._clock())
        if seen is not None and now<seen:
            raise TelegramCursorReview()
        # A grossly slow local clock would make an old Telegram message
        # appear fresh after a later clock correction. Stop before processing
        # a genuine server-dated update that is far ahead of local time.
        for u in updates:
            msg=u.get("message")
            date=msg.get("date") if isinstance(msg,dict) else None
            if type(date) is int and date>now+300:
                raise TelegramCursorReview()
        reset=False
        if mode=="legacy":
            if any(u["update_id"]<offset for u in updates):
                raise TelegramCursorReview()
            reset=not updates
        elif mode=="expired":
            # With a correct clock, old acknowledged/unacknowledged updates
            # have expired on Telegram. Guard against a forward clock jump
            # by requiring fresh server message dates before changing epoch.
            for u in updates:
                msg=u.get("message")
                date=msg.get("date") if isinstance(msg,dict) else None
                if type(date) is not int or not seen+24*60*60<=date<=now+300:
                    raise TelegramCursorReview()
            reset=True
        elif mode!="current":
            raise ValueError("Invalid cursor mode")
        if reset:
            offset=0
            epoch+=1
            seen=None
        if any(u["update_id"]>=offset for u in updates):
            # Record before enqueue, not just when advancing the offset:
            # a crash between enqueue and advance must keep the same epoch.
            seen=now
        if (offset,seen,epoch)!=original:
            with self.db:
                self.db.execute("UPDATE bot_state SET offset=?,observed_at=?,epoch=? WHERE bot=?",
                                (offset,seen,epoch,self.bot_id))
        return offset,epoch

    def request_id(self,epoch,ident):
        # Preserve v0/v1 outbox idempotency for the initial epoch.
        return f"tg:{self.bot_id}:{ident}" if epoch==0 else f"tg:{self.bot_id}:{epoch}:{ident}"

    def advance(self, offset):
        with self.db:
            self.db.execute("UPDATE bot_state SET offset=max(offset,?),observed_at=coalesce(observed_at,?) WHERE bot=?",
                            (offset,int(self._clock()),self.bot_id))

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
        self._dispatch_ref = None
        self._dispatch_cursor = None
        self._pending_inbox_result = None
        self._dispatch_progress = False
        self._fast_poll = False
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

    def _verify_polling(self):
        self.bot.identify()
        # Existing webhooks belong to the administrator. Make the conflict
        # observable before consuming/confirming any Telegram updates.
        if self.bot.webhook_active():
            raise TelegramError(reason="webhook_active")

    def start(self):
        if self.started:
            raise RuntimeError("Bridge already started")
        for binding in self.by_user.values():
            # Validate runtime configuration and persistent authorization
            # store before contacting Telegram. A missing grant is allowed
            # but will deny that binding until an administrator grants it.
            self.runtime.actor_granted(binding.actor(self.bot_id), *binding.destination).result()
        self._verify_polling()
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
            if not exc.send_rejected:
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
        if command=="/stop":
            version,granted=self.runtime.telegram_grant_view(actor,*binding.destination).result()
            if granted:
                try:
                    self.runtime.telegram_grant(actor,*binding.destination,False,version).result()
                except RuntimeOperationError as exc:
                    if exc.code!="conflict":
                        raise
                    return "授权状态刚刚发生变化，请重新发送 /stop 确认撤权。"
            return "聊天授权已撤销，未派发的消息已取消。已开始的发送无法撤回。重新启用需管理员确认。"
        state,stats=self.runtime.telegram_route_status(actor,*binding.destination).result()
        if not stats.granted:
            return "聊天授权未启用。请联系管理员。"
        states={"offline":"MSN 未连接，等待管理员连接",
                "different_connection":"当前连接不是本绑定的 MSN 服务或账户",
                "synchronizing":"MSN 正在同步联系人",
                "contact_missing":"MSN 已连接，但联系人不在好友列表",
                "contact_blocked":"MSN 已连接，但联系人已屏蔽",
                "contact_denied":"MSN 已连接，但本地联系人未授权",
                "contact_changing":"MSN 正在修改联系人",
                "peer_offline":"MSN 已连接，联系人离线或隐身",
                "peer_unconfirmed":"MSN 已连接，联系人状态待确认",
                "idle":"MSN 已连接，等待建立私聊",
                "opening":"MSN 已连接，正在建立私聊",
                "waiting":"MSN 已连接，等待聊天槽位或其他邀请",
                "ready":"MSN 私聊已就绪",
                "busy":"MSN 私聊等待上一条消息确认",
                "unavailable":"MSN 已连接，当前不可建立私聊"}
        names={"pending":"待发送","dispatching":"发送中","awaiting_ack":"待服务器确认",
               "sent":"服务器已确认（非已读）","unknown":"结果未知，请勿盲目重发",
               "cancelled":"已取消/拒绝"}
        reasons={"expired":"待发送已过期（未发送）","policy_blocked":"内容规则阻止（未发送）",
                 "rate_limited":"触发发送限额（未发送）"}
        # Avoid exposing addresses, arbitrary request IDs, message contents,
        # other users or routes. Count before limiting histories to five.
        lines=["聊天授权已启用；"+states.get(state,"MSN 当前不可用"),
               f"TG → MSN：{stats.outgoing_pending} 条待发送，{stats.outgoing_in_flight} 条发送中/待确认",
               (f"MSN → TG：{stats.incoming_pending} 条待发送，{stats.incoming_in_flight} 条发送中"
                if binding.receive else "MSN → TG：未启用收件"),
               "最近投递："]
        for j in stats.outgoing:
            parts=j.request_id.split(":")
            standard=len(parts) in (3,4) and parts[:2]==["tg",str(self.bot_id)] and all(
                p.isascii() and p.isdigit() for p in parts[2:])
            label=(f"第{parts[2]}代/{parts[3]}" if len(parts)==4 else parts[2]) if standard else "历史消息"
            lines.append(f"{label}：{reasons.get(j.rejection,names[j.status])}")
        if not stats.outgoing:
            lines.append("暂无消息")
        lines.append("最近 MSN → TG：")
        inbox_names={**names,"sent":"Telegram 已接受（非已读）","rejected":"Telegram 拒绝",
                     "expired":"待发送已过期（未发送）"}
        lines.extend(inbox_names[j.status] for j in stats.incoming)
        if not stats.incoming:
            lines.append("暂无消息")
        return "\n".join(lines)

    def _get_updates(self,stop,*,retry_reads,poll_timeout):
        # Only retry a read/long-poll; the committed offset is unchanged.
        # Direct/manual polls have a bounded short retry budget. The
        # supervised worker instead uses one attempt and exposes recovery
        # state during its interruptible backoff.
        attempts=3 if retry_reads else 1
        for attempt in range(attempts):
            # Recheck cursor age before every request, not just the initial
            # one. A suspended machine or long outage can cross the expiry
            # boundary between attempts.
            offset,mode=self.ledger.poll_cursor()
            try:
                return mode,self.bot.get_updates(offset,timeout=poll_timeout)
            except TelegramError as exc:
                if attempt==attempts-1 or not exc.retryable or exc.retry_after>60:
                    raise
                delay=max(2**attempt,exc.retry_after)
                if stop is not None:
                    if stop.wait(delay):
                        return mode,[]
                else:
                    time.sleep(delay)

    def poll_updates(self,stop=None,*,retry_reads=True,poll_timeout=5):
        self._require()
        if stop is not None and stop.is_set():
            return 0
        mode,updates = self._get_updates(stop,retry_reads=retry_reads,poll_timeout=poll_timeout)
        if stop is not None and stop.is_set():
            return 0
        offset,epoch = self.ledger.accept_batch(mode,updates)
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
                                             self.ledger.request_id(epoch,ident), msg[1]).result()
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
                    if not exc.send_rejected:
                        raise
        return accepted

    def dispatch_pending(self,stop=None):
        self._require()
        self._dispatch_progress = False
        if stop is not None and stop.is_set():
            return 0
        self._refresh_dynamic()
        snap = self.runtime.snapshot()
        if snap.state != "online" or snap.connection is None:
            return 0
        ref = snap.connection
        if ref != self._dispatch_ref:
            self._dispatch_ref, self._dispatch_cursor = ref, None
            # XFR cooldowns belong to one explicitly selected connection.
            # A new login must not inherit a stale invitation wait.
            self._open_at.clear()
        # One scoped query rather than one query per binding. Only currently
        # configured routes participate; unknown/stale routes cannot block them.
        candidates = {}
        for job in self.runtime.pending_telegram_jobs(ref,self.bot_id).result():
            destination = job.provider,job.account,job.peer
            b = self.by_route.get(destination)
            if b is not None and job.actor == b.actor(self.bot_id):
                candidates[destination] = (b,job)
        keys = sorted(candidates)
        start = bisect_right(keys,self._dispatch_cursor) if self._dispatch_cursor is not None else 0
        # Rotate even when a route is offline or at capacity, without altering
        # FIFO within any individual route.
        ordered = keys[start:]+keys[:start]
        count = 0
        for key in ordered[:MAX_ROUTE_CHECKS_PER_CYCLE]:
            if stop is not None and stop.is_set():
                break
            self._dispatch_cursor = key
            b,job = candidates[key]
            actor = job.actor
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
                    try:
                        if self.runtime.open_job_chat(ref,actor,job.id).result():
                            self._open_at[key] = now+30
                            self._dispatch_progress = True
                    except RuntimeOperationError as exc:
                        if exc.code not in ("protocol_error","not_allowed"):
                            raise
                        self._open_at[key] = now+30
            elif state == "ready":
                try:
                    outcome = self.runtime.dispatch_job(ref,actor,job.id).result()
                except RuntimeOperationError as exc:
                    if exc.code not in ("protocol_error","not_allowed"):
                        raise
                else:
                    submitted = outcome.status in ("awaiting_ack","sent","unknown")
                    count += int(submitted)
                    self._dispatch_progress |= submitted
        else:
            # A full traversal would otherwise start with the same route
            # every time. Rotate its starting point even for small queues.
            if ordered and len(ordered) <= MAX_ROUTE_CHECKS_PER_CYCLE:
                self._dispatch_cursor = ordered[0]
        return count

    def _flush_inbox_result(self):
        if self._pending_inbox_result is not None:
            ident,status=self._pending_inbox_result
            # Retrying this idempotent SQLite state transition never calls
            # Telegram. The slot contains only metadata, never message text.
            self.runtime.finish_telegram_inbox(ident,status).result()
            self._pending_inbox_result=None

    def _finish_inbox_result(self,ident,status):
        if self._pending_inbox_result is not None:
            raise RuntimeError("Unfinished Telegram inbox result")
        self._pending_inbox_result=(ident,status)
        self._flush_inbox_result()

    def _finish_after_error(self,ident,status):
        # Preserve the original API error (especially retry_after, permanent
        # auth errors or shutdown) if only the local commit queue is busy.
        try:
            self._finish_inbox_result(ident,status)
        except RuntimeOperationError as exc:
            if exc.code!="runtime_busy":
                raise

    def forward_messages(self,stop=None):
        self._require()
        self._flush_inbox_result()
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
                self._finish_inbox_result(item.id,"cancelled")
                break
            try:
                self.bot.send_text(int(actor.rsplit(".",1)[-1]),body)
            except TelegramError as exc:
                if exc.send_rejected:
                    self._finish_inbox_result(item.id,"rejected")
                    continue
                self._finish_after_error(item.id,"unknown")
                raise
            except BaseException:
                self._finish_after_error(item.id,"unknown")
                raise
            self._finish_inbox_result(item.id,"sent")
            count+=1
        return count

    def cycle(self,stop=None,*,retry_reads=True):
        self._require()
        if stop is not None and stop.is_set():
            return
        # Finalize an already-claimed result before showing /status or
        # claiming anything new. This is a local write, not another send.
        self._flush_inbox_result()
        # Read controls (especially /stop) before claiming pending messages.
        # This respects revocations in the fetched batch, not updates that
        # have not yet reached this worker.
        accepted = self.poll_updates(stop,retry_reads=retry_reads,
                                     poll_timeout=1 if self._fast_poll else 5)
        if stop is not None and stop.is_set():
            return
        self.dispatch_pending(stop)
        if stop is not None and stop.is_set():
            return
        forwarded = self.forward_messages(stop)
        # Shorten the next long-poll only after useful progress; never busy
        # poll simply because an unreachable route has pending messages.
        self._fast_poll = bool(accepted or self._dispatch_progress or forwarded)

    def run(self, stop, *, on_state=None):
        """Explicit worker; recover transient API or local queue saturation.

        Keep the same ledger and runtime for recovery. Never retransmit an
        already-claimed send; retain only its terminal result until the
        idempotent SQLite write succeeds. Other local errors remain fatal.
        """
        delay=1
        recovering=False
        reverify_bot=False
        def state(value):
            if on_state is not None:
                on_state(value)
        while not stop.is_set():
            try:
                if not self.started:
                    self.start()
                    if not recovering and not stop.is_set():
                        state("running")
                elif reverify_bot:
                    # Only recovery from API/transport failure needs getMe.
                    # Local queue pressure is not a Telegram auth failure.
                    self._verify_polling()
                reverify_bot=False
                if stop.is_set():
                    break
                self.cycle(stop,retry_reads=False)
            except TelegramError as exc:
                if not exc.retryable:
                    raise
                if stop.is_set():
                    break
                recovering=True
                reverify_bot=True
                state("recovering")
                if stop.wait(max(delay,exc.retry_after)):
                    break
                delay=min(delay*2,60)
            except RuntimeOperationError as exc:
                if exc.code!="runtime_busy":
                    raise
                if stop.is_set():
                    break
                recovering=True
                state("recovering")
                if stop.wait(delay):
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
        try:
            # The host joins this worker before stopping its runtime. Try
            # once to finalize metadata even if stop/terminal API failure
            # interrupted recovery. A crash/unavailable runtime still leaves
            # dispatching for conservative unknown on next startup.
            self._flush_inbox_result()
        except RuntimeOperationError as exc:
            if exc.code not in ("runtime_busy","runtime_closed"):
                raise
        finally:
            self.ledger.close()

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()
