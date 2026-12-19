"""Trusted, single-owner control layer for GUI/Web/bridge integration.

A standby service is never activated implicitly. Every command and event is
bound to a connection generation, service and account. Passwords are supplied
only to an explicit connect call; no configuration, event, retry or queue
contains a password. No UI authentication or persistence is implemented here.
"""
from dataclasses import dataclass, field, replace
from uuid import uuid4
from threading import get_ident

from msn_client import MsnClient, MAX_SESSIONS, validate_max_sessions
from msnp_roster import address
from msnp_wire import ProtocolError
from service_profile import ServiceProfile


@dataclass(frozen=True)
class AccountConfig:
    profile: ServiceProfile
    account: str
    allowed_peers: frozenset = frozenset()
    max_sessions: int = MAX_SESSIONS

    def __post_init__(self):
        if not isinstance(self.profile, ServiceProfile):
            raise ValueError("A validated service profile is required")
        validate_max_sessions(self.max_sessions)
        account = address(self.account)
        peers = frozenset(address(peer) for peer in self.allowed_peers) - {account}
        object.__setattr__(self, "account", account)
        object.__setattr__(self, "allowed_peers", peers)


@dataclass(frozen=True)
class ConnectionRef:
    provider: str
    account: str
    generation: str


@dataclass(frozen=True)
class DeliveryRef:
    connection: ConnectionRef
    peer: str
    generation: str


@dataclass(frozen=True)
class Event:
    connection: ConnectionRef
    kind: str
    data: tuple = field(default=(), repr=False)
    delivery: DeliveryRef | None = None


class ConnectionManager:
    """One explicitly active connection; standby is configured but inactive.

    Intended to be invoked by a single trusted owner (event loop). GUI and Web
    adapters must authenticate their users and serialize commands before use.
    A connection ref is a routing/generation guard, not an authorization token.
    """

    preferred_provider = "crosstalk"

    def __init__(self, primary, backup=None, *, _client_factory=MsnClient):
        if not isinstance(primary, AccountConfig) or primary.profile.provider != "crosstalk":
            raise ValueError("Primary CrossTalk account configuration required")
        if backup is not None and (not isinstance(backup, AccountConfig)
                                   or backup.profile.provider != "selfhost"):
            raise ValueError("Backup must be a separately configured self-hosted account")
        self._owner = get_ident()
        self._accounts = {"crosstalk": primary}
        if backup is not None:
            self._accounts["selfhost"] = backup
        self._factory = _client_factory
        self._active = None
        self._client = None
        self._pending = {}
        self._auto_peers = frozenset()
        self.last_events = []

    @property
    def configured_providers(self):
        return tuple(self._accounts)

    @property
    def active(self):
        return self._active

    @property
    def online(self):
        return self._client is not None and self._client.online

    def _check_owner(self):
        if get_ident() != self._owner:
            raise RuntimeError("Connection manager must run on its owner thread")

    def connect(self, provider, *, password, allow_legacy_tcp=False):
        """Start exactly one explicit login; sync follows on poll. No fallback."""
        self._check_owner()
        if self._active is not None:
            raise ProtocolError("Disconnect the active service before selecting another")
        if provider not in self._accounts:
            raise ValueError("Service not configured")
        if allow_legacy_tcp is not True:
            raise PermissionError("Legacy TCP must be explicitly enabled")
        config = self._accounts[provider]
        client = self._factory(config.profile, config.account,
                               allow_legacy_tcp=True, allowed_peers=config.allowed_peers,
                               max_sessions=config.max_sessions)
        try:
            client.login(password)
        except BaseException:
            client.close()
            raise
        self._client = client
        self._active = ConnectionRef(provider, config.account, uuid4().hex)
        self.last_events = []
        return self._active

    def _require(self, ref):
        self._check_owner()
        if not isinstance(ref, ConnectionRef) or self._active is None or ref != self._active:
            raise PermissionError("Stale or incorrect connection reference")
        return self._client

    def _events(self, ref, raw):
        result = []
        for kind, *data in raw:
            delivery = None
            if kind in ("sent", "unknown"):
                # Switchboards reuse numeric wire IDs; expose a separate,
                # unique application ID instead of routing by wire ID alone.
                peer, wire_id = data
                delivery = self._pending.pop((peer, wire_id), None)
                data = [peer]
                if delivery is None:
                    # An orphaned wire result may not acknowledge any
                    # application submission. Expose only a diagnostic.
                    data = [peer, kind]
                    kind = "untracked_confirmation"
            result.append(Event(ref, kind, tuple(data), delivery))
        return result

    def _finish(self, ref, raw):
        events = self._events(ref, raw)
        # Defensive terminal state for any outstanding delivery that did not
        # receive a wire-level close event; never silently mark it delivered.
        for delivery in self._pending.values():
            events.append(Event(ref, "unknown", (delivery.peer,), delivery))
        self._pending.clear()
        events.append(Event(ref, "disconnected"))
        self._client = None
        self._active = None
        self._auto_peers = frozenset()
        self.last_events = events
        return events

    def poll(self, ref, timeout=0.5):
        client = self._require(ref)
        try:
            return self._events(ref, client.poll(timeout))
        except BaseException:
            if not client.connected:
                self._finish(ref, client.last_close_events)
            raise

    def has_buffered_frames(self):
        self._check_owner()
        return self._client is not None and bool(getattr(self._client,"has_buffered_frames",False))

    def contacts(self, ref):
        return self._require(ref).contacts()

    def set_binding_offer(self,ref,lookup):
        client=self._require(ref)
        # Optional capability on transport fixtures/legacy diagnostic clients.
        if hasattr(client,"set_binding_offer"):
            client.set_binding_offer(lookup)

    def contact_changes_idle(self,ref):
        client=self._require(ref)
        return client.contact_changes_idle()

    def set_automatic_peers(self,ref,peers):
        client=self._require(ref)
        peers=frozenset(address(peer) for peer in peers)-{ref.account}
        if peers==self._auto_peers:
            return []
        static=self._accounts[ref.provider].allowed_peers
        events=self._events(ref,client.set_allowed_peers(static|peers))
        self._auto_peers=peers
        return events

    def change_contact(self,ref,action,peer):
        client=self._require(ref)
        try:
            ident,raw=client.change_contact(action,peer)
        except BaseException:
            if not client.connected:
                self._finish(ref,client.last_close_events)
            raise
        return ident,self._events(ref,raw)

    def open_chat(self, ref, peer):
        client = self._require(ref)
        try:
            client.open_chat(peer)
        except BaseException:
            if not client.connected:
                self._finish(ref, client.last_close_events)
            raise

    def chat_state(self, ref, peer):
        return self._require(ref).chat_state(peer)

    def can_send(self, ref, peer):
        return self._require(ref).can_send(peer)

    def send_text(self, ref, peer, text):
        client = self._require(ref)
        peer = address(peer)
        delivery = DeliveryRef(ref, peer, uuid4().hex)
        try:
            wire_id, raw = client.send_text(peer, text)
        except BaseException:
            if not client.connected:
                self._finish(ref, client.last_close_events)
            raise
        key = (peer, wire_id)
        # With the single-owner core, a peer has at most one unacknowledged
        # message. A repeated key indicates a broken client contract.
        if key in self._pending:
            prior = self._pending.pop(key)
            events = [Event(ref, "unknown", (peer,), prior),
                      Event(ref, "unknown", (peer,), delivery)]
            events.extend(self._finish(ref, client.close()))
            self.last_events = events
            raise ProtocolError("Conflicting delivery transaction")
        self._pending[key] = delivery
        return delivery, self._events(ref, raw)

    def set_allowed_peers(self, ref, peers):
        client = self._require(ref)
        config = replace(self._accounts[ref.provider], allowed_peers=frozenset(peers))
        events = self._events(ref, client.set_allowed_peers(config.allowed_peers|self._auto_peers))
        # Revocations remain effective on subsequent explicit reconnects.
        self._accounts[ref.provider] = config
        return events

    def disconnect(self, ref):
        client = self._require(ref)
        return self._finish(ref, client.close())
