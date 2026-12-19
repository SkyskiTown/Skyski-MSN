"""Shared, single-owner MSN client. No listener, server or retry loop.

Reference-based compatibility only. Actual service deployments have not been
tested. Use only with permission and informed consent to legacy plaintext TCP.
The caller owns polling and must not share an instance between threads.
"""
from dataclasses import dataclass, field
from collections import OrderedDict
import select
import socket
import time

from msnp_connect import authenticate
from msnp_dispatch import Dispatch
from msnp_login import ServerProfile
from msnp_roster import Roster, address, OFFLINE_STATES
from msnp_session import Switchboard
from msnp_transport import WireConnection
from msnp_wire import ProtocolError
from passport_twn import PassportTicketProvider
from service_profile import ServiceProfile
from outbound_policy import DEFAULT_POLICY

MAX_SESSIONS = 16  # Default local capacity, not a server quota.
MAX_CONFIGURED_SESSIONS = 128

def validate_max_sessions(value):
    if type(value) is not int or not 1 <= value <= MAX_CONFIGURED_SESSIONS:
        raise ValueError("max_sessions must be an integer between 1 and 128")
    return value

IDLE_CHAT_TTL = 300
CAPACITY_IDLE_TTL = 60

def _resolve(host):
    records = socket.getaddrinfo(host, 1863, socket.AF_INET, socket.SOCK_STREAM)
    return {r[4][0] for r in records}


@dataclass(frozen=True)
class ContactView:
    account: str
    nickname: str
    presence: str
    allowed: bool
    eligible: bool
    in_contacts: bool = True
    blocked: bool = False
    changing: bool = False
    in_allow_list: bool = False


@dataclass
class _Chat:
    connection: WireConnection
    session: Switchboard
    deadline: float | None
    binding_offer: str | None = field(default=None,repr=False)
    last_activity: float = field(default_factory=time.monotonic)


class MsnClient:
    """Direct MSNP8/9 notification and private text sessions.

    Events: ('online',), ('presence', peer, state), ('ready', peer),
    ('message', peer, nickname, text), ('sent'|'unknown', peer, id),
    ('closed'|'unavailable', peer). A server ACK is not a read receipt.
    Call poll regularly (at least once per second); call close for all exits.
    """

    def __init__(self, profile, account, *, allow_legacy_tcp=False,
                 allowed_peers=(), version="MSNP9",
                 timeout=5, max_sessions=MAX_SESSIONS, _resolve_host=None, _connect=None, _https_request=None):
        if allow_legacy_tcp is not True:
            raise PermissionError("Legacy TCP must be explicitly enabled")
        if not isinstance(profile, ServiceProfile):
            raise ValueError("A validated explicit service profile is required")
        if version not in ("MSNP8", "MSNP9") or not 0 < timeout <= 10:
            raise ValueError("Invalid protocol version or timeout")
        self.profile = profile
        self.account = address(account)
        self.version = version
        self.timeout = timeout
        self.max_sessions = validate_max_sessions(max_sessions)
        self._allowed = {address(p) for p in allowed_peers} - {self.account}
        self._resolve_host = _resolve_host or _resolve
        self._connector = _connect or WireConnection.connect
        self._ticket = PassportTicketProvider(
            profile.auth_endpoint, approved_host=profile.auth_host,
            request=_https_request, timeout=timeout)
        self.ns = None
        self.roster = Roster()
        self.dispatch = None
        self.sessions = {}
        self._binding_offer = lambda peer:None
        self._binding_attempts = OrderedDict()
        self._request_deadline = None
        self._sync_deadline = None
        self._mutation_deadline = None
        self._ping_deadline = None
        self._next_ping = None
        self._used = False
        self.last_close_events = []

    def login(self, password):
        """One login attempt; no automatic reconnect or authentication retry."""
        if self._used:
            raise ProtocolError("Use a fresh client instance for a new login")
        self._used = True
        if not isinstance(password, str) or not password or len(password) > 1024:
            raise ValueError("Invalid password")
        # Pin DNS results for this lifecycle. Never trust a redirect's DNS/IP
        # simply because the server advertised it. Private addresses require
        # a separately configured self-hosted service and explicit opt-in.
        service = self.profile
        resolved = tuple(sorted({service.approved_ip(ip) for ip in self._resolve_host(service.dispatch_host)}))
        if not resolved:
            raise ProtocolError("No approved dispatch address")
        hosts = frozenset(resolved) | service.approved_redirect_ips | {service.dispatch_host}
        dp = ServerProfile(service.provider, frozenset(resolved), frozenset({service.dispatch_port}))
        ns = ServerProfile(service.provider, hosts, frozenset({service.notification_port}))
        sb = ServerProfile(service.provider, hosts, frozenset({service.switchboard_port}))

        def connect(profile, destination, **kwargs):
            host, port = profile.destination(destination)
            if host == service.dispatch_host:
                # Do not re-resolve the hostname after checking its addresses.
                host = resolved[0]
            return self._connector(profile, f"{host}:{port}", **kwargs)

        self._connect = connect
        try:
            self.ns = authenticate(dp, f"{resolved[0]}:{service.dispatch_port}", self.account, password,
                                   self._ticket, allow_legacy_tcp=True,
                                   redirect_profile=ns, timeout=self.timeout,
                                   version=self.version, connect=connect)
            self.dispatch = Dispatch(service.provider, self.roster, sb, self._allowed.__contains__,
                                     lambda peer:self._binding_offer(peer) if peer!=self.account else None)
            self.ns.send(self.roster.start())
            self._sync_deadline = time.monotonic() + 60
        except BaseException:
            self.close()
            raise

    @property
    def connected(self):
        return self.ns is not None

    @property
    def online(self):
        return self.ns is not None and self.roster.state == "online"

    def contacts(self):
        """Immutable local view; a partially synchronized roster is not usable."""
        if not self.online:
            raise ProtocolError("Contact snapshot not synchronized")
        return tuple(ContactView(c.account, c.nickname, c.presence,
                                 c.account in self._allowed,
                                 self.dispatch.eligible(c.account),bool(c.lists & 1),
                                 bool(c.lists & 4),self.roster.changing(c.account),bool(c.lists & 2))
                     for c in sorted(self.roster.contacts.values(), key=lambda c: c.account))

    def set_binding_offer(self,lookup):
        if not callable(lookup):
            raise ValueError("Binding lookup required")
        self._binding_offer=lookup

    def contact_changes_idle(self):
        return self.online and self.roster.mutation is None

    def _accept_binding_invitation(self, invitation):
        offer=invitation.binding_offer
        if offer is None:
            return True
        if sum(c.binding_offer is not None for c in self.sessions.values())>=4:
            return False
        now=time.monotonic()
        count,last=self._binding_attempts.get(offer,(0,-1000))
        if count>=3 or now-last<5:
            return False
        self._binding_attempts[offer]=(count+1,now)
        self._binding_attempts.move_to_end(offer)
        while len(self._binding_attempts)>1024:
            self._binding_attempts.popitem(last=False)
        return True

    def change_contact(self,action,peer):
        peer=address(peer)
        if peer==self.account:
            raise PermissionError("Cannot change own contact")
        if not self.online:
            raise ProtocolError("Contact snapshot not synchronized")
        ident,packet,event=self.roster.begin_change(action,peer)
        events=[event]
        if packet is not None or action in ("remove","block"):
            self.dispatch.invalidate_peer(peer)
            events.extend(self._drop(peer))
        if packet is not None:
            try:
                self.ns.send(packet)
                self._mutation_deadline=time.monotonic()+30
            except BaseException:
                self.last_close_events=events+self.close()
                raise
        return ident,events

    def set_allowed_peers(self, peers):
        """Explicit local authorization, independent of server contact flags."""
        allowed = {address(p) for p in peers} - {self.account}
        if self.dispatch is not None:
            self.dispatch.invalidate_revoked(allowed)
        self._allowed.clear()
        self._allowed.update(allowed)
        events = []
        for peer in tuple(self.sessions):
            if peer not in allowed or self.sessions[peer].binding_offer is not None:
                events.extend(self._drop(peer))
        return events

    def open_chat(self, peer):
        peer = address(peer)
        if not self.online or peer in self.sessions or len(self.sessions) >= self.max_sessions:
            raise ProtocolError("Chat unavailable")
        packet = self.dispatch.request(peer)
        try:
            self.ns.send(packet)
            self._request_deadline = time.monotonic() + 30
        except BaseException:
            self.last_close_events = self.close()
            raise

    def chat_state(self, peer):
        peer = address(peer)
        if not self.online or not self.dispatch.eligible(peer):
            return "unavailable"
        chat = self.sessions.get(peer)
        if chat is not None:
            if chat.connection.closed or chat.binding_offer is not None:
                return "unavailable"
            if not chat.session.ready:
                return "opening"
            return "busy" if chat.session.pending else "ready"
        if self.dispatch.pending is not None and self.dispatch.pending[1] == peer:
            if not self.dispatch.pending_revoked:
                return "opening"
        if not self.dispatch.outgoing_eligible(peer):
            return "unavailable"
        if self.dispatch.pending is not None:
            return "waiting"
        return "idle" if len(self.sessions) < self.max_sessions else "waiting"

    def can_send(self, peer):
        peer = address(peer)
        if not self.online or not self.dispatch.eligible(peer):
            return False
        chat = self.sessions.get(peer)
        return chat is not None and chat.binding_offer is None and chat.session.ready and not chat.session.pending and not chat.connection.closed

    def send_text(self, peer, text):
        """Enqueue one text message; poll for ACK. Never automatically resend."""
        peer = address(peer)
        if not self.online or not self.dispatch.eligible(peer) or peer not in self.sessions:
            raise PermissionError("Peer not authorized or session unavailable")
        DEFAULT_POLICY.check(text)
        chat = self.sessions[peer]
        if chat.binding_offer is not None:
            raise PermissionError("Verification-only chat")
        ident, packet = chat.session.send(text)
        try:
            chat.connection.send(packet)
            chat.last_activity = time.monotonic()
            chat.deadline = chat.last_activity + 30
        except ProtocolError:
            # Delivery could have occurred before the transport failure.
            self._drop(peer)
            return ident, [("unknown", peer, ident), ("closed", peer)]
        except BaseException:
            # A local interruption can happen after partial transmission.
            # Shut down and preserve indeterminate outcomes; do not retry.
            self.last_close_events = self.close()
            raise
        return ident, []

    def _drop(self, peer):
        chat = self.sessions.pop(peer, None)
        if chat is None:
            return []
        chat.connection.close()
        raw=chat.session.disconnected()
        if chat.binding_offer is not None:
            return []  # No ordinary chat/ready/closed events for proof sockets.
        return [(event[0], peer, *event[1:]) for event in raw]

    def _reap_idle(self, now, *, pressure=False):
        """Retire only fully idle, joined, ordinary chats.

        At capacity free at most one oldest quiet slot; normal maintenance
        closes all chats idle past the longer threshold. A socket may have
        input not yet processed in this poll, so check both buffers and
        readiness again. Like any TCP close, a later arrival can race it.
        """
        events=[]
        limit=CAPACITY_IDLE_TTL if pressure else IDLE_CHAT_TTL
        if pressure and len(self.sessions)<self.max_sessions:
            return events
        for peer,chat in sorted(self.sessions.items(),key=lambda item:item[1].last_activity):
            if now-chat.last_activity<limit:
                break
            conn=chat.connection
            if (chat.binding_offer is not None or chat.deadline is not None
                    or not chat.session.ready or chat.session.pending
                    or chat.session.has_incomplete_message or conn.closed
                    or conn.has_buffered_input):
                continue
            if select.select([conn.sock],[],[],0)[0]:
                continue
            events.extend(self._drop(peer))
            if pressure:
                break
        return events

    def _yield_opening_chat(self, peer, chat):
        """Resolve crossed private invitations without replacing a live chat.

        Before CAL, the peer's invitation is already further along. Once
        both parties have potentially sent CAL, choose the same initiator
        by normalized address. This is a local tie-break, not a wire change.
        """
        if chat.binding_offer is not None or chat.session.ready or chat.session.pending:
            return False
        state=chat.session.state
        return (state in ("auth","authenticated") or
                (state in ("inviting","ringing") and self.account>peer))

    def _notification(self, frame):
        events = []
        for event in self.dispatch.handle(frame):
            kind = event[0]
            if kind == "send":
                self.ns.send(event[1])
            elif kind == "synced":
                self.ns.send(self.roster.set_online())
            elif kind == "online":
                self._sync_deadline = None
                self._next_ping = time.monotonic() + 30
                events.append(event)
            elif kind == "pong":
                self._ping_deadline = None
                self._next_ping = time.monotonic() + max(5, min(event[1], 60))
            elif kind == "resync_required":
                raise ProtocolError("Roster invalidated; explicit reconnect required")
            elif kind in ("incoming", "outgoing","binding_incoming"):
                invitation = event[1]
                if kind == "outgoing":
                    self._request_deadline = None
                peer = invitation.peer
                existing=self.sessions.get(peer)
                if existing is not None:
                    if kind!="incoming" or not self._yield_opening_chat(peer,existing):
                        if kind=="outgoing":
                            events.append(("cancelled",))
                        continue
                    # The losing outgoing socket has not joined or sent a
                    # message. Remove it before the replacement (including
                    # when at capacity); poll ignores its old ready entries.
                    events.extend(self._drop(peer))
                if kind in ("incoming","outgoing") and len(self.sessions)>=self.max_sessions:
                    events.extend(self._reap_idle(time.monotonic(),pressure=True))
                if len(self.sessions) >= self.max_sessions or not self._accept_binding_invitation(invitation):
                    if kind == "outgoing":
                        events.append(("unavailable", peer))
                    continue
                conn = None
                try:
                    conn = self._connect(self.dispatch.switchboards, invitation.destination,
                                         allow_legacy_tcp=True, timeout=self.timeout)
                    session = Switchboard(self.account, peer)
                    conn.send(session.start(invitation.ticket, invitation.session_id))
                    self.sessions[peer] = _Chat(conn, session, time.monotonic() + (15 if invitation.binding_offer else 30),
                                                invitation.binding_offer)
                    if kind=="incoming":
                        # An XFR still on the NS wire cannot replace this
                        # accepted invitation. Keep its transaction until
                        # correlated response, but never open its socket.
                        self.dispatch.invalidate_peer(peer)
                except (OSError, ProtocolError):
                    if conn is not None:
                        conn.close()
                    if invitation.binding_offer is None:
                        events.append(("unavailable", peer))
            elif kind in ("cancelled", "rejected"):
                self._request_deadline = None
                events.append(event)
            elif kind == "contact_changed":
                self._mutation_deadline=None
                events.append(event)
            elif kind in ("contact_request","contact_request_removed"):
                events.append(event)
            elif kind == "presence":
                events.append(event)
                if event[2] in OFFLINE_STATES:
                    events.extend(self._drop(event[1]))
        return events

    def _session(self, peer, frame):
        chat = self.sessions[peer]
        if chat.binding_offer is not None:
            if (self.dispatch.binding_offer(peer)!=chat.binding_offer or
                    (chat.deadline is not None and time.monotonic()>=chat.deadline)):
                return self._drop(peer)
            for event in chat.session.handle(frame):
                if event[0]=="message":
                    # Only one private text is submitted to the owner proof
                    # handler. No other traffic, reply or promotion of socket.
                    self._drop(peer)
                    return [("binding_message",*event[1:],chat.binding_offer)]
                if event[0]=="closed":
                    return self._drop(peer)
            return []
        if not self.dispatch.eligible(peer):
            return self._drop(peer)
        events = []
        chat.last_activity=time.monotonic()
        for event in chat.session.handle(frame):
            kind = event[0]
            if kind=="ready":
                # A successfully authenticated join is evidence that the
                # previous UNK probe worked, not a presence announcement.
                # Future chats get one normal attempt, even after idle reap.
                self.roster.unconfirmed_attempts.discard(peer)
            if kind in ("ready", "sent", "unknown"):
                chat.deadline = None
            events.append(event if kind == "message" else (kind, peer, *event[1:]))
            if kind == "closed":
                self.sessions.pop(peer)
                chat.connection.close()
        if chat.session.state == "authenticated":
            chat.connection.send(chat.session.invite())
        return events

    @property
    def has_buffered_frames(self):
        """Only completed frames, never a partially received TCP frame."""
        return self.ns is not None and (
            self.ns.has_complete_frames or
            any(chat.connection.has_complete_frames for chat in self.sessions.values()))

    def poll(self, timeout=0.5):
        """Process readable sockets, enforce deadlines and return events."""
        if self.ns is None or not 0 <= timeout <= 1:
            raise ValueError("Connected client and timeout in [0,1] required")
        events = []
        try:
            mapping = {self.ns.sock: (None, self.ns)}
            mapping.update({c.connection.sock: (p, c.connection) for p, c in self.sessions.items()})
            ready = [s for s, (_, c) in mapping.items() if c.frames]
            readable, _, _ = select.select(list(mapping), [], [], 0 if ready else timeout)
            ready.extend(s for s in readable if s not in ready)
            for sock in ready:
                peer, conn = mapping[sock]
                if peer is None:
                    frame=conn.receive_ready()
                    if frame is not None:
                        events.extend(self._notification(frame))
                elif peer in self.sessions and self.sessions[peer].connection is conn:
                    try:
                        frame=conn.receive_ready()
                        if frame is not None:
                            events.extend(self._session(peer, frame))
                    except (OSError, ProtocolError):
                        events.extend(self._drop(peer))
            now = time.monotonic()
            self.ns.check_read_deadline(now,drain_buffered=True)
            # An already-decoded response can be behind another completed
            # frame in the same recv. Drain that bounded prefix before
            # declaring its operation failed; no further recv is performed
            # while frames are buffered. Once empty, enforce all deadlines.
            if not self.ns.has_complete_frames:
                for deadline in (self._sync_deadline, self._ping_deadline, self._request_deadline,self._mutation_deadline):
                    if deadline is not None and now >= deadline:
                        raise ProtocolError("Notification operation timed out")
            for peer, chat in tuple(self.sessions.items()):
                chat.session.expire_messages()
                try:
                    chat.connection.check_read_deadline(now,drain_buffered=True)
                except ProtocolError:
                    events.extend(self._drop(peer))
                    continue
                allowed=(self.dispatch.binding_offer(peer)==chat.binding_offer
                         if chat.binding_offer is not None else self.dispatch.eligible(peer))
                expired=chat.deadline is not None and now>=chat.deadline
                # Only ordinary chats may finish processing the bounded
                # prefix before a handshake/ACK timeout. Binding proof
                # expiry and revocation remain hard boundaries.
                if not allowed or (expired and (chat.binding_offer is not None or
                                               not chat.connection.has_complete_frames)):
                    events.extend(self._drop(peer))
            events.extend(self._reap_idle(now))
            events.extend(self._reap_idle(now,pressure=True))
            if self.online and self._ping_deadline is None and now >= self._next_ping:
                self.ns.send(self.roster.ping())
                self._ping_deadline = now + 15
            return events
        except BaseException:
            # If the notification channel fails, never keep using old grants.
            self.last_close_events = events + self.close()
            raise

    def close(self):
        events = []
        for peer in tuple(self.sessions):
            events.extend(self._drop(peer))
        if self.ns is not None:
            self.ns.close()
            self.ns = None
        events.extend(self.roster.abandon_change())
        self.roster.invalidate()
        self._mutation_deadline=None
        if self.dispatch is not None:
            self.dispatch.pending = None
        return events

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
