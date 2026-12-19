"""Thread-safe command/event adapter for the trusted MSN control layer.

One worker owns the connection manager and all protocol sockets. Starting the
worker does not log in, listen on a port, or launch a server. Only explicit
commands cause network activity. Events are bounded, in memory, and replayable
by cursor until evicted. This layer is not a Web authentication boundary or a
durable message queue.
"""
from collections import deque
from concurrent.futures import Future
from dataclasses import dataclass, field
from queue import Empty, Full, Queue
from itertools import islice
from math import isfinite
from threading import Event as Signal, Lock, Thread, current_thread
import time

from connection_manager import AccountConfig, ConnectionManager, ConnectionRef, DeliveryRef
from msnp_roster import address, CONTACT_ACTIONS, OFFLINE_STATES, UNCONFIRMED
from msnp_wire import ProtocolError, text_payload
from passport_twn import TicketError
from msnp_login import LoginRejected
from outbox import DurableOutbox, RevisionConflict, OutboxCapacity, actor_id, job_key, request_key, route
from outbound_policy import DEFAULT_POLICY, OutboundPolicy, PolicyRejected, SendBudget
from identity_book import Identity, IdentityBook, BindingDenied, binding_token, usable_name, UNNAMED
from telegram_bot import positive_id, valid_message


class RuntimeOperationError(RuntimeError):
    """Fixed error code, no raw exception, header, credential, or message."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class EventGap(RuntimeError):
    def __init__(self, oldest, latest):
        super().__init__("Event history expired; resynchronize explicitly")
        self.oldest = oldest
        self.latest = latest


@dataclass(frozen=True)
class RuntimeSnapshot:
    state: str
    connection: ConnectionRef | None = None
    connecting_provider: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class RuntimeRecord:
    sequence: int
    kind: str
    connection: ConnectionRef | None = None
    data: tuple = field(default=(), repr=False)
    delivery: DeliveryRef | None = None
    error: str | None = None
    telegram_grants: tuple = field(default=(), repr=False)
    display_name: str | None = field(default=None, repr=False)
    display_source: str | None = None


@dataclass(frozen=True)
class EventBatch:
    records: tuple[RuntimeRecord, ...] = field(repr=False)
    cursor: int
    latest: int


@dataclass
class _Command:
    name: str
    args: tuple = field(repr=False)
    future: Future = field(repr=False)


def _error_code(exc):
    if isinstance(exc, PolicyRejected):
        return exc.code
    if isinstance(exc, (TicketError,LoginRejected)):
        return exc.reason
    if isinstance(exc, PermissionError):
        return "not_allowed"
    if isinstance(exc, OutboxCapacity):
        return "queue_full"
    if isinstance(exc, RevisionConflict):
        return "conflict"
    if isinstance(exc, ProtocolError):
        return "protocol_error"
    if isinstance(exc, OSError):
        return "network_error"
    if isinstance(exc, ValueError):
        return "invalid_input"
    return "internal_error"


class ClientRuntime:
    """Start once; shut down explicitly. Methods submit work, returning Futures.

    Call Future.result() only outside the worker. Cancellation is possible
    before work starts; a local wait timeout is NOT cancellation or proof
    that a network operation failed. A running login may take time to finish
    on shutdown; never claim it has stopped until the worker has exited.
    """

    def __init__(self, primary, backup=None, *, command_capacity=64, event_capacity=2048,
                 outbox_path=None, outbound_policy=DEFAULT_POLICY, _manager_factory=ConnectionManager):
        if not isinstance(primary, AccountConfig) or primary.profile.provider != "crosstalk":
            raise ValueError("Primary CrossTalk account required")
        if backup is not None and (not isinstance(backup, AccountConfig)
                                   or backup.profile.provider != "selfhost"):
            raise ValueError("Invalid self-host backup")
        if type(command_capacity) is not int or not 1 <= command_capacity <= 256:
            raise ValueError("Invalid command capacity")
        if type(event_capacity) is not int or not 1 <= event_capacity <= 65536:
            raise ValueError("Invalid event capacity")
        if not isinstance(outbound_policy,OutboundPolicy):
            raise ValueError("Invalid outbound policy")
        self._policy=outbound_policy
        self._budget=SendBudget()
        self._primary, self._backup = primary, backup
        self._factory = _manager_factory
        self._outbox_path = outbox_path
        self._outbox = None
        self._identity_book = None
        self._manager = None
        self._telegram_bot_id = None
        self._static_telegram = ()
        self._receiver_bot_id = None
        self._receiver_routes = frozenset()
        self._next_queue_maintenance = 0.0
        self._auto_known = False
        self._active_auto = ()
        self._verified_auto = ()
        self._auto_queue = deque()
        self._auto_pending = None
        self._commands = Queue(command_capacity)
        self._records = deque(maxlen=event_capacity)
        self._sequence = 0
        self._lock = Lock()
        self._stop = Signal()
        self._thread = None
        self._snapshot = RuntimeSnapshot("new")

    def snapshot(self):
        with self._lock:
            return self._snapshot

    def events(self, after=0, limit=100):
        """Return records after a cursor, or fail explicitly if history expired."""
        if type(after) is not int or after < 0 or type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid event cursor or limit")
        with self._lock:
            if after > self._sequence:
                raise ValueError("Cursor is ahead of runtime")
            oldest = self._records[0].sequence if self._records else self._sequence + 1
            if after < oldest - 1:
                raise EventGap(oldest, self._sequence)
            records = tuple(islice((r for r in self._records if r.sequence > after), limit))
            return EventBatch(records, records[-1].sequence if records else after, self._sequence)

    def _append(self, kind, connection=None, data=(), delivery=None, error=None, telegram_grants=(),
                display_name=None, display_source=None):
        with self._lock:
            self._sequence += 1
            self._records.append(RuntimeRecord(self._sequence,kind,connection,data,delivery,error,telegram_grants,
                                               display_name,display_source))

    def attach_identity_book(self, book, *, telegram_bot_id=None, telegram_bindings=()):
        """Trusted host only, before the owner worker starts."""
        if not isinstance(book, IdentityBook):
            raise ValueError("Identity book required")
        with self._lock:
            if self._snapshot.state != "new" or self._identity_book is not None:
                raise RuntimeOperationError("already_started")
            self._identity_book = book
            self._telegram_bot_id = telegram_bot_id
            self._static_telegram = tuple(telegram_bindings)

    def _auto_view(self,ref,peer,contact,revision):
        if self._identity_book is None:
            return None
        view=self._identity_book.find(Identity.msn(ref.provider,ref.account,peer))
        return view if view is not None and (view.id,view.revision)==(contact,revision) else None

    def _auto_actor(self,view,destination):
        if self._telegram_bot_id is None:
            return None
        tg=next((item.identity for item in view.identities if item.identity.platform=="telegram"),None)
        if tg is None or tg.issuer!=str(self._telegram_bot_id):
            return None
        actor=f"telegram:{tg.issuer}.{tg.subject}"
        # Static owner-configured routes remain independent, even when the
        # contact is subsequently verified. Never override their direction.
        if any(a==actor or tuple(d)==destination for a,*d in self._static_telegram):
            return None
        return actor

    def _reconcile_auto(self,manager):
        if self._outbox is None or not self._auto_known:
            return
        rows=self._outbox.auto_contacts()
        self._auto_known=bool(rows)
        ref=manager.active
        online=ref is not None and manager.online
        roster={c.account:c for c in manager.contacts(ref)} if online and rows else {}
        active=[]
        verified=[]
        for provider,account,peer,contact,revision,actor in rows:
            cfg=self._primary if provider=="crosstalk" else self._backup
            scope=ConnectionRef(provider,account,"")
            view=self._auto_view(scope,peer,contact,revision)
            if cfg is None or cfg.account!=account or view is None:
                self._outbox.drop_auto_contact(provider,account,peer)
                continue
            if actor is not None and self._telegram_bot_id is not None and self._auto_actor(view,(provider,account,peer))!=actor:
                self._outbox.revoke(actor,provider,account,peer)
                actor=None
            if online and (provider,account)==(ref.provider,ref.account):
                c=roster.get(peer)
                if c is not None and c.changing:
                    # Keep the existing binding visible/revocable, but do not
                    # let it dispatch during an in-progress contact mutation.
                    if actor is not None and self._telegram_bot_id is not None:
                        verified.append((actor,provider,account,peer))
                    continue
                if c is None or not c.in_contacts or not c.in_allow_list or c.blocked:
                    # A missing/blocked contact after reconnect is revocation,
                    # not permission to automatically re-add it.
                    self._outbox.revoke_destination(provider,account,peer)
                    continue
                active.append((provider,account,peer,contact,revision,actor))
            if actor is not None and self._telegram_bot_id is not None:
                verified.append((actor,provider,account,peer))
        self._active_auto=tuple(active)
        self._verified_auto=tuple(verified)
        if online:
            self._publish(manager.set_automatic_peers(ref,(row[2] for row in active)))

    def _cancel_binding_route(self,ref,peer):
        if self._identity_book is not None:
            self._identity_book.cancel_msn_offers(ref.provider,ref.account,peer)
        self._auto_queue=deque(x for x in self._auto_queue if x[:2]!=(ref,peer))
        if self._auto_pending is not None and self._auto_pending[:2]==(ref,peer):
            self._auto_pending=None
            self._append("binding_add_cancelled",ref,(peer,))
        if self._outbox is not None:
            self._outbox.revoke_destination(ref.provider,ref.account,peer)

    def _queue_auto_add(self,ref,peer,view,auto_telegram):
        if self._outbox is None or len(self._auto_queue)>=16 or any(q[:2]==(ref,peer) for q in self._auto_queue):
            self._append("binding_add_rejected",ref,(peer,))
            return
        if self._auto_pending is not None and self._auto_pending[:2]==(ref,peer):
            self._append("binding_add_rejected",ref,(peer,))
            return
        self._auto_queue.append((ref,peer,view.id,view.revision,time.monotonic()+30,auto_telegram))
        self._append("binding_add_queued",ref,(peer,))

    def _pump_auto_add(self,manager):
        if self._auto_pending is not None or not self._auto_queue:
            return
        ref,peer,contact,revision,deadline,auto_telegram=self._auto_queue[0]
        if (manager.active!=ref or not manager.online or time.monotonic()>=deadline or
                self._auto_view(ref,peer,contact,revision) is None):
            self._auto_queue.popleft()
            self._append("binding_add_rejected",ref,(peer,))
            return
        if not manager.contact_changes_idle(ref):
            return
        self._auto_queue.popleft()
        try:
            ident,events=manager.change_contact(ref,"add",peer)
        except (PermissionError,ValueError,ProtocolError,OSError):
            self._append("binding_add_unknown" if manager.active is None else "binding_add_rejected",ref,(peer,))
            if manager.active is None:
                self._publish(manager.last_events)
            return
        self._auto_pending=(ref,peer,ident,contact,revision,auto_telegram)
        self._publish(events)

    def _finish_auto_add(self,event):
        pending=self._auto_pending
        if pending is None or len(event.data)<3:
            return
        ref,peer,ident,contact,revision,auto_telegram=pending
        if event.connection!=ref or event.data[:3]!=(peer,"add",ident):
            return
        self._auto_pending=None
        if event.kind!="contact_changed":
            self._append("binding_add_unknown",ref,(peer,))
            return
        manager=self._manager
        view=self._auto_view(ref,peer,contact,revision)
        if (manager is None or manager.active!=ref or not manager.online or view is None or
                not any(c.account==peer and c.in_contacts and c.in_allow_list and not c.blocked and not c.changing
                        for c in manager.contacts(ref))):
            self._append("binding_add_rejected",ref,(peer,))
            return
        actor=self._auto_actor(view,(ref.provider,ref.account,peer)) if auto_telegram else None
        try:
            self._outbox.activate_auto_contact(ref.provider,ref.account,peer,contact,revision,actor)
        except PermissionError:
            self._append("binding_add_rejected",ref,(peer,))
            return
        self._auto_known=True
        self._reconcile_auto(manager)
        if any(row[:3]==(ref.provider,ref.account,peer) for row in self._active_auto):
            self._append("binding_chat_enabled",ref,(peer,"telegram" if actor else "msn"))
        else:
            self._append("binding_add_rejected",ref,(peer,))

    def _handle_binding_message(self,event):
        ref=event.connection
        limited=event.kind=="binding_message"
        peer,nickname,body=event.data[:3]
        reserved,token=binding_token(body)
        if not (limited or reserved):
            return False
        status="rejected"
        if token is not None and self._identity_book is not None:
            try:
                identity=Identity.msn(ref.provider,ref.account,peer)
                result=self._identity_book.redeem(identity,token,nickname,
                       expected_offer=event.data[3] if limited else None)
                status=result.status
                if result.auto_add:
                    self._queue_auto_add(ref,peer,result.contact,result.auto_telegram)
            except BindingDenied:
                pass
        self._append("binding_"+status,ref,(peer,))
        return True

    def _receive_routes(self, *, active=False):
        if self._receiver_bot_id is None:
            return frozenset()
        prefix=f"telegram:{self._receiver_bot_id}."
        dynamic=tuple((row[5],*row[:3]) for row in self._active_auto if row[5] is not None) if active else self._verified_auto
        return self._receiver_routes | frozenset(row for row in dynamic if row[0].startswith(prefix))

    def _capture_telegram(self,event):
        # Ordinary message events are produced only by the authenticated
        # private switchboard, after its contact-eligibility check. Reserved
        # binding messages were intercepted before this function.
        ref=event.connection
        peer,_,body=event.data
        if self._receiver_bot_id is None or not valid_message(body):
            return
        for actor,provider,account,target in self._receive_routes(active=True):
            if (provider,account,target)!=(ref.provider,ref.account,peer):
                continue
            # Recheck a still-existing roster; a final valid message followed
            # by socket loss in the same batch may still be persisted.
            manager=self._manager
            if manager.active==ref and manager.online:
                if not any(c.account==peer and c.allowed and c.eligible and not c.changing
                           for c in manager.contacts(ref)):
                    continue
            try:
                self._outbox.capture_inbox(actor,provider,account,peer,body)
            except OutboxCapacity:
                self._append("telegram_inbox_full",ref,(peer,),error="queue_full")

    def _claim_telegram(self,manager,ref,ident):
        if self._receiver_bot_id is None or manager.active!=ref or not manager.online:
            return None
        roster={c.account:c for c in manager.contacts(ref)}
        routes=frozenset(row for row in self._receive_routes(active=True)
                         if row[1:3]==(ref.provider,ref.account)
                         and row[3] in roster and roster[row[3]].allowed
                         and roster[row[3]].eligible and not roster[row[3]].changing)
        return self._outbox.claim_inbox(ident,ref.provider,ref.account,self._receiver_bot_id,routes)

    def _publish(self, events):
        for event in events:
            display_name=display_source=None
            if event.kind in ("message","binding_message") and self._handle_binding_message(event):
                continue
            if event.kind == "message":
                peer,nickname,body=event.data
                # Snapshot the displayed name at reception so old events
                # cannot be attributed to a later re-association of the peer.
                nickname=usable_name(nickname)
                display_name=nickname or UNNAMED
                display_source="msn" if nickname else None
                if self._identity_book is not None:
                    ref=event.connection
                    view=self._identity_book.find(Identity.msn(ref.provider,ref.account,peer))
                    if view is not None and view.display_source in ("mc","telegram"):
                        display_name,display_source=view.display_name,view.display_source
            grants = ()
            if self._outbox is not None:
                # Durable outcomes must not depend on an in-memory event cursor.
                self._outbox.record_event(event)
                if event.kind in ("contact_pending","contact_changed") and event.data[1] in ("remove","block"):
                    ref=event.connection
                    self._cancel_binding_route(ref,event.data[0])
                if event.kind == "message":
                    ref = event.connection
                    grants = self._outbox.telegram_receive_grants(ref.provider,ref.account,event.data[0])
                    self._capture_telegram(event)
            self._append(event.kind,event.connection,event.data,event.delivery,telegram_grants=grants,
                         display_name=display_name,display_source=display_source)
            if event.kind in ("contact_changed","contact_rejected","contact_unknown"):
                self._finish_auto_add(event)
            if event.kind=="disconnected":
                ref=event.connection
                self._active_auto=()
                self._auto_queue=deque(x for x in self._auto_queue if x[0]!=ref)
                if self._auto_pending is not None and self._auto_pending[0]==ref:
                    self._append("binding_add_unknown",ref,(self._auto_pending[1],))
                    self._auto_pending=None

    def _state(self, state, connection=None, provider=None, error=None):
        with self._lock:
            if self._stop.is_set() and state != "stopped":
                state, provider = "stopping", None
            self._snapshot = RuntimeSnapshot(state, connection, provider, error)

    def _sync(self, manager, error=None):
        state = "offline" if manager.active is None else "online" if manager.online else "synchronizing"
        self._state(state, manager.active, error=error)

    def start(self):
        with self._lock:
            if self._snapshot.state != "new":
                raise RuntimeOperationError("already_started")
            self._snapshot = RuntimeSnapshot("starting")
            self._thread = Thread(target=self._run, name="Skyski-MSN-owner", daemon=True)
            try:
                self._thread.start()
            except BaseException:
                self._thread = None
                self._stop.set()
                self._snapshot = RuntimeSnapshot("stopped", error="internal_error")
                raise
        return self

    def _submit(self, name, *args):
        future = Future()
        with self._lock:
            if self._thread is None or self._stop.is_set() or self._snapshot.state == "stopped":
                raise RuntimeOperationError("runtime_closed")
            try:
                self._commands.put_nowait(_Command(name, args, future))
            except Full:
                raise RuntimeOperationError("runtime_busy") from None
        return future

    def connect(self, provider, *, password, allow_legacy_tcp=False):
        if provider not in ("crosstalk", "selfhost"):
            raise ValueError("Invalid provider")
        if not isinstance(password, str) or not password or len(password) > 1024:
            raise ValueError("Invalid password")
        if allow_legacy_tcp is not True:
            raise PermissionError("Legacy TCP must be explicitly enabled")
        return self._submit("connect", provider, password)

    @staticmethod
    def _ref(ref):
        if not isinstance(ref, ConnectionRef):
            raise ValueError("Connection reference required")
        return ref

    def contacts(self, ref):
        return self._submit("contacts", self._ref(ref))

    def change_contact(self,ref,action,peer):
        if not isinstance(action,str) or action not in CONTACT_ACTIONS:
            raise ValueError("Invalid contact action")
        ref=self._ref(ref)
        peer=address(peer)
        if peer==ref.account:
            raise PermissionError("Cannot change own contact")
        return self._submit("change_contact",ref,action,peer)

    def chat_state(self, ref, peer):
        return self._submit("chat_state", self._ref(ref), address(peer))

    def open_chat(self, ref, peer):
        return self._submit("open_chat", self._ref(ref), address(peer))

    def send_text(self, ref, peer, text):
        # Reject oversized or malformed bodies before storing them in a queue.
        # The protocol layer validates again before transmission.
        if not isinstance(text, str) or len(text) > 1200:
            raise ValueError("Invalid or oversized message")
        text_payload(text)
        return self._submit("send_text", self._ref(ref), address(peer), text)

    def set_allowed_peers(self, ref, peers):
        if isinstance(peers, (str, bytes)):
            raise ValueError("A collection of peers is required")
        bounded = set()
        for n, peer in enumerate(peers):
            if n >= 10000:
                raise ValueError("Too many contact grants")
            bounded.add(address(peer))
        return self._submit("set_allowed_peers", self._ref(ref), frozenset(bounded))

    def disconnect(self, ref):
        return self._submit("disconnect", self._ref(ref))

    def _outbox_submit(self, name, *args):
        if self._outbox_path is None:
            raise RuntimeOperationError("outbox_not_enabled")
        return self._submit(name, *args)

    def _route(self, provider, account, peer):
        destination = route(provider, account, peer)
        configured = self._primary if provider == "crosstalk" else self._backup
        if configured is None or configured.account != destination[1]:
            raise PermissionError("MSN service/account not configured")
        return destination

    # These methods are trusted local adapter operations. The caller MUST
    # derive actor IDs from authenticated identities and enforce admin access
    # for grants/dispatch. Connection IDs are not authorization tokens.
    def grant_actor(self, actor, provider, account, peer):
        return self._outbox_submit("grant", actor_id(actor), *self._route(provider, account, peer))

    def actor_granted(self, actor, provider, account, peer):
        return self._outbox_submit("granted", actor_id(actor), *self._route(provider, account, peer))

    def pending_jobs(self, actor, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid job list limit")
        return self._outbox_submit("pending_jobs", actor_id(actor), limit)

    def pending_telegram_jobs(self, ref, bot_id):
        if not positive_id(bot_id):
            raise ValueError("Invalid Telegram bot")
        return self._outbox_submit("pending_telegram_jobs", self._ref(ref), bot_id)

    def revoke_actor(self, actor, provider, account, peer):
        return self._outbox_submit("revoke", actor_id(actor), *self._route(provider, account, peer))

    def configure_telegram_bindings(self, bindings):
        normalized = tuple((actor_id(actor),*self._route(provider,account,peer))
                           for actor,provider,account,peer in bindings)
        if len(normalized)>100:
            raise ValueError("Too many Telegram bindings")
        return self._outbox_submit("configure_telegram_bindings", normalized)

    def configure_telegram_receivers(self,bot_id,routes):
        """Trusted host/adapter, explicit private receive opt-in, not a grant."""
        routes=tuple((actor_id(actor),*self._route(provider,account,peer))
                     for actor,provider,account,peer in routes)
        if bot_id is None:
            if routes:
                raise ValueError("Receiver requires a bot")
        elif not positive_id(bot_id) or any(not a.startswith(f"telegram:{bot_id}.") or
                not a[len(f"telegram:{bot_id}."):].isdigit() or
                a[len(f"telegram:{bot_id}."):].startswith("0") or
                len(a[len(f"telegram:{bot_id}."):])>16 or
                not positive_id(int(a[len(f"telegram:{bot_id}."):])) or
                int(a[len(f"telegram:{bot_id}."):])==bot_id for a,*_ in routes):
            raise ValueError("Invalid Telegram receiver")
        if len(routes)>100 or len({r[0] for r in routes})!=len(routes) or len({r[1:] for r in routes})!=len(routes):
            raise ValueError("Ambiguous Telegram receiver")
        return self._outbox_submit("configure_telegram_receivers",bot_id,frozenset(routes))

    def pending_telegram_inbox(self,ref,limit=100):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("Invalid receive queue limit")
        return self._outbox_submit("pending_telegram_inbox",self._ref(ref),limit)

    def claim_telegram_inbox(self,ref,ident):
        return self._outbox_submit("claim_telegram_inbox",self._ref(ref),job_key(ident))

    def finish_telegram_inbox(self,ident,status):
        return self._outbox_submit("finish_telegram_inbox",job_key(ident),status)

    def telegram_inbox_history(self,actor,provider,account,peer,limit=5):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("Invalid receive history limit")
        return self._outbox_submit("inbox_history",actor_id(actor),*self._route(provider,account,peer),limit)

    def telegram_grant(self, actor, provider, account, peer, allowed, version):
        return self._outbox_submit("telegram_grant",actor_id(actor),*self._route(provider,account,peer),
                                   allowed,version)

    def telegram_grant_view(self, actor, provider, account, peer):
        return self._outbox_submit("telegram_grant_view",actor_id(actor),*self._route(provider,account,peer))

    def telegram_route_status(self,actor,provider,account,peer):
        return self._outbox_submit("telegram_route_status",actor_id(actor),*self._route(provider,account,peer))

    def automatic_bindings(self):
        return self._outbox_submit("automatic_bindings")

    def verified_telegram_bindings(self):
        """Verified persisted routes, including offline; not a send permit."""
        return self._outbox_submit("verified_telegram_bindings")

    def email_snapshot(self):
        return self._outbox_submit("email_snapshot")

    def grant_version(self, actor):
        return self._outbox_submit("grant_version", actor_id(actor))

    def email_grant(self, actor, provider, account, peer, allowed, version, revision):
        return self._outbox_submit("email_grant", actor_id(actor), *self._route(provider, account, peer),
                                   allowed, version, revision)

    def revoke_all(self, actor):
        return self._outbox_submit("revoke_all", actor_id(actor))

    def email_contacts(self, actor):
        return self._outbox_submit("email_contacts", actor_id(actor))

    def email_history(self, actor, provider, account, peer, limit=50):
        return self._outbox_submit("email_history", actor_id(actor), *self._route(provider, account, peer), limit)

    def pending_email(self, ref):
        return self._outbox_submit("pending_email", self._ref(ref))

    def enqueue_job(self, actor, provider, account, peer, request_id, text):
        if not isinstance(text, str) or len(text) > 1200:
            raise ValueError("Invalid or oversized message")
        text_payload(text)
        return self._outbox_submit("enqueue", actor_id(actor), *self._route(provider, account, peer),
                                   request_key(request_id), text)

    def email_enqueue(self, actor, provider, account, peer, request_id, text):
        if not isinstance(text, str) or len(text) > 1200:
            raise ValueError("Invalid or oversized message")
        text_payload(text)
        return self._outbox_submit("email_enqueue", actor_id(actor), *self._route(provider, account, peer),
                                   request_key(request_id), text)

    def job_status(self, actor, job_id):
        return self._outbox_submit("status", actor_id(actor), job_key(job_id))

    def list_jobs(self, actor, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid job list limit")
        return self._outbox_submit("list_jobs", actor_id(actor), limit)

    def cancel_job(self, actor, job_id):
        return self._outbox_submit("cancel", actor_id(actor), job_key(job_id))

    def open_job_chat(self, ref, actor, job_id):
        return self._outbox_submit("open_job_chat", self._ref(ref), actor_id(actor), job_key(job_id))

    def dispatch_job(self, ref, actor, job_id):
        return self._outbox_submit("dispatch_job", self._ref(ref), actor_id(actor), job_key(job_id))

    def _open_job_chat(self, manager, ref, actor, job_id):
        # Check pending state and source authorization on the same owner
        # thread as revocation, before sending even a chat invitation.
        job = self._outbox.status(actor, job_id)
        if ref != manager.active or (job.provider, job.account) != (ref.provider, ref.account):
            raise PermissionError("Job belongs to a different connection")
        if job.status != "pending":
            return False
        if self._outbox.pending_body(actor,job_id) is None:
            return False
        if not self._outbox.granted(actor,job.provider,job.account,job.peer):
            return False
        if manager.chat_state(ref,job.peer) != "idle":
            return False
        manager.open_chat(ref,job.peer)
        return True

    def _dispatch_job(self, manager, ref, actor, job_id):
        job = self._outbox.status(actor, job_id)
        if ref != manager.active or (job.provider, job.account) != (ref.provider, ref.account):
            raise PermissionError("Job belongs to a different connection")
        if job.status != "pending":
            return job
        # No durable claim until the existing, locally authorized chat can
        # send immediately. The owner thread serializes revocation and send.
        if not manager.can_send(ref, job.peer):
            raise ProtocolError("Chat is not ready or authorized")
        body=self._outbox.pending_body(actor,job_id)
        if body is None:
            return self._outbox.status(actor,job_id)
        try:
            self._budget.claim(ref.provider,ref.account,job.peer,body)
        except PolicyRejected as exc:
            rejected=self._outbox.reject(actor,job_id,exc.code)
            self._append("outbound_rejected",ref,error=exc.code)
            return rejected
        reserved = self._outbox.reserve(actor, job_id, ref)
        if reserved is None:
            return self._outbox.status(actor, job_id)
        peer, body = reserved
        try:
            delivery, events = manager.send_text(ref, peer, body)
            self._outbox.submitted(actor, job_id, delivery)
            self._publish(events)
        except BaseException:
            # Claim was committed before the write; even if persistence fails
            # after transmission, failure or recovery may only mark unknown.
            self._outbox.ambiguous(actor, job_id)
            raise
        return self._outbox.status(actor, job_id)

    def _telegram_route_status(self,manager,actor,provider,account,peer):
        # Gather the durable queue and the live route in one owner command.
        # A service switch or grant change cannot occur between these reads.
        stats=self._outbox.telegram_route_stats(actor,provider,account,peer)
        if not stats.granted:
            return "disabled",stats
        ref=manager.active
        if ref is None:
            return "offline",stats
        if (ref.provider,ref.account)!=(provider,account):
            return "different_connection",stats
        if not manager.online:
            return "synchronizing",stats
        contact=next((c for c in manager.contacts(ref) if getattr(c,"account",None)==peer),None)
        if contact is None or not contact.in_contacts:
            return "contact_missing",stats
        if contact.blocked:
            return "contact_blocked",stats
        if contact.changing:
            return "contact_changing",stats
        if not contact.allowed or not contact.eligible:
            return "contact_denied",stats
        state=manager.chat_state(ref,peer)
        if state=="unavailable":
            if contact.presence in OFFLINE_STATES:
                state="peer_offline"
            elif contact.presence==UNCONFIRMED:
                state="peer_unconfirmed"
        return state,stats

    def _execute(self, manager, cmd):
        name, args = cmd.name, cmd.args
        previous = manager.active
        if name == "connect" and previous is None:
            self._state("connecting", provider=args[0])
        try:
            self._reconcile_auto(manager)
            if name == "connect":
                result = manager.connect(args[0], password=args[1], allow_legacy_tcp=True)
                if self._identity_book is not None:
                    manager.set_binding_offer(result,lambda peer:self._identity_book.pending_msn_offer(result.provider,result.account,peer))
                self._append("connected", result)
            elif name == "send_text":
                ref,peer,body=args
                self._policy.check(body)
                if ref!=manager.active or not manager.can_send(ref,peer):
                    raise PermissionError("Chat not ready or authorized")
                self._budget.claim(ref.provider,ref.account,peer,body)
                result, events = manager.send_text(*args)
                self._publish(events)
            elif name=="change_contact":
                ref,action,peer=args
                if action in ("remove","block") and ref==manager.active:
                    self._cancel_binding_route(ref,peer)
                    self._reconcile_auto(manager)
                result,events=manager.change_contact(ref,action,peer)
                self._publish(events)
            elif name in ("disconnect", "set_allowed_peers"):
                if name=="set_allowed_peers" and args[0]==manager.active and self._outbox is not None:
                    ref,peers=args
                    for _,p,a,peer in self._receiver_routes:
                        if (p,a)==(ref.provider,ref.account) and peer not in peers:
                            self._outbox.cancel_inbox_route(p,a,peer)
                    for p,a,peer,*_ in self._outbox.auto_contacts():
                        if (p,a)==(ref.provider,ref.account) and peer not in peers:
                            self._cancel_binding_route(ref,peer)
                    # The receive catalog omits send-only TG bindings. An
                    # explicit allow-list removal must revoke those too.
                    self._outbox.revoke_telegram_outside_peers(ref.provider,ref.account,peers)
                    self._reconcile_auto(manager)
                self._publish(getattr(manager, name)(*args))
                result = None
            elif name=="configure_telegram_receivers":
                bot_id,routes=args
                if self._identity_book is not None and (bot_id!=self._telegram_bot_id or
                        not routes.issubset(self._static_telegram)):
                    raise PermissionError("Receiver configuration differs from trusted host")
                self._receiver_bot_id,self._receiver_routes=bot_id,routes
                self._outbox.reconcile_inbox(self._receive_routes())
                result=None
            elif name=="telegram_route_status":
                result=self._telegram_route_status(manager,*args)
            elif name=="pending_telegram_jobs":
                ref,bot_id=args
                result=() if manager.active!=ref or not manager.online else \
                    self._outbox.pending_telegram_jobs(ref,bot_id)
            elif name=="pending_telegram_inbox":
                ref,limit=args
                result=() if self._receiver_bot_id is None or manager.active!=ref or not manager.online else \
                    self._outbox.pending_inbox(ref.provider,ref.account,self._receiver_bot_id,limit)
            elif name=="claim_telegram_inbox":
                result=self._claim_telegram(manager,*args)
            elif name=="finish_telegram_inbox":
                self._outbox.finish_inbox(*args)
                result=None
            elif name=="automatic_bindings":
                result=tuple((row[5],*row[:3]) for row in self._active_auto if row[5] is not None)
            elif name=="verified_telegram_bindings":
                result=self._verified_auto
            elif name in ("contacts", "open_chat", "chat_state"):
                result = getattr(manager, name)(*args)
            elif name in ("grant", "granted", "revoke", "enqueue", "status", "list_jobs", "pending_jobs", "cancel",
                          "email_snapshot", "grant_version", "email_grant", "revoke_all",
                          "email_contacts", "email_history", "email_enqueue", "pending_email",
                          "configure_telegram_bindings", "telegram_grant", "telegram_grant_view", "inbox_history"):
                result = getattr(self._outbox, name)(*args)
            elif name == "open_job_chat":
                result = self._open_job_chat(manager, *args)
            elif name == "dispatch_job":
                result = self._dispatch_job(manager, *args)
            else:
                raise RuntimeError("Unknown internal command")
        except Exception as exc:
            code = _error_code(exc)
            if previous is not None and manager.active is None:
                self._publish(manager.last_events)
            self._append("operation_failed", previous, (args[0],) if name == "connect" else (), error=code)
            self._sync(manager, code)
            cmd.future.set_exception(RuntimeOperationError(code))
            return code != "internal_error"
        self._sync(manager)
        cmd.future.set_result(result)
        return True

    def _poll(self, manager):
        ref = manager.active
        if ref is None:
            return True
        try:
            self._reconcile_auto(manager)
            self._publish(manager.poll(ref, timeout=0.05))
            if manager.active==ref:
                self._reconcile_auto(manager)
                self._pump_auto_add(manager)
            # Preserve the prior failure code until a successful explicit
            # operation changes it; background polls should not erase it.
            self._sync(manager, self.snapshot().error)
            return True
        except Exception as exc:
            code = _error_code(exc)
            if manager.active is None:
                self._publish(manager.last_events)
            elif manager.active == ref:
                # Even an unexpected poll failure must not leave stale grants
                # or a hot failure loop active.
                self._publish(manager.disconnect(ref))
            self._append("connection_failed", ref, error=code)
            self._sync(manager, code)
            return code != "internal_error"

    def _run(self):
        manager = None
        fatal = None
        try:
            if self._outbox_path is not None:
                self._outbox = DurableOutbox(self._outbox_path,outbound_policy=self._policy)
                self._outbox.configure_email_routes(
                    (cfg.profile.provider,cfg.account,peer)
                    for cfg in (self._primary,self._backup) if cfg is not None
                    for peer in cfg.allowed_peers)
            manager = self._factory(self._primary, self._backup)
            self._manager=manager
            if self._outbox is not None:
                self._auto_known=bool(self._outbox.auto_contacts())
                self._reconcile_auto(manager)
            self._sync(manager)
            while not self._stop.is_set():
                try:
                    # A TCP chunk can decode hundreds of complete frames.
                    # Do not sleep 50 ms between them; still process at most
                    # one queued command before each owner-thread poll.
                    cmd = self._commands.get_nowait() if manager.has_buffered_frames() else self._commands.get(timeout=0.05)
                except Empty:
                    cmd = None
                if cmd is not None:
                    try:
                        # Claim a command atomically against shutdown. Once
                        # running it cannot be cancelled by queue shutdown.
                        with self._lock:
                            stopping = self._stop.is_set()
                            running = not stopping and cmd.future.set_running_or_notify_cancel()
                        if stopping:
                            cmd.future.cancel()
                        elif running:
                            if not self._execute(manager, cmd):
                                fatal = "internal_error"
                                break
                    except BaseException:
                        if not cmd.future.done():
                            cmd.future.set_exception(RuntimeOperationError("internal_error"))
                        raise
                    finally:
                        # Drop queued argument references promptly; Python
                        # strings cannot be guaranteed erased from memory.
                        cmd.args = ()
                if self._outbox is not None and time.monotonic()>=self._next_queue_maintenance:
                    self._outbox.maintain_queues()
                    self._next_queue_maintenance=time.monotonic()+60
                # Interleave polling with commands, even when the queue is busy.
                if not self._stop.is_set() and not self._poll(manager):
                    fatal = "internal_error"
                    break
        except BaseException:
            fatal = "internal_error"
        finally:
            with self._lock:
                self._stop.set()
            self._state("stopping", manager.active if manager else None, error=fatal)
            if manager is not None and manager.active is not None:
                try:
                    self._publish(manager.disconnect(manager.active))
                except BaseException:
                    fatal = "internal_error"
            if self._outbox is not None:
                try:
                    self._outbox.close()
                except BaseException:
                    fatal = "internal_error"
                self._outbox = None
            while True:
                try:
                    cmd = self._commands.get_nowait()
                except Empty:
                    break
                cmd.args = ()
                cmd.future.cancel()
            if fatal:
                self._append("runtime_failed", error=fatal)
            self._state("stopped", error=fatal)

    def shutdown(self, timeout=10):
        """Stop accepting commands, cancel queued work, disconnect, join worker.

        A timeout leaves the runtime stopping. Call again to await completion;
        never submit the operation again based only on a timeout.
        """
        if timeout is not None and (not isinstance(timeout, (float, int)) or not isfinite(timeout) or not 0 <= timeout <= 180):
            raise ValueError("Invalid shutdown timeout")
        with self._lock:
            thread = self._thread
            if current_thread() is thread:
                raise RuntimeOperationError("cannot_join_owner")
            self._stop.set()
            if thread is None:
                self._snapshot = RuntimeSnapshot("stopped")
                return
            if self._snapshot.state != "stopped":
                prior = self._snapshot
                self._snapshot = RuntimeSnapshot("stopping", prior.connection, error=prior.error)
        thread.join(timeout)
        if thread.is_alive():
            raise TimeoutError("Runtime still stopping")

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.shutdown()
