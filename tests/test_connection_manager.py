import socket
import unittest

from connection_manager import AccountConfig, ConnectionManager
from msn_client import MsnClient
from msnp_transport import WireConnection
from msnp_wire import ProtocolError
from passport_twn import TicketError
from service_profile import AUTH_ENDPOINT, ServiceProfile

ACCOUNT = "same@example.invalid"
PEER = "peer@example.invalid"


def accounts():
    primary = AccountConfig(ServiceProfile.crosstalk(confirmed_auth_endpoint=AUTH_ENDPOINT),
                            ACCOUNT, frozenset({PEER}))
    backup = AccountConfig(ServiceProfile.selfhost(
        dispatch_host="backup.example.invalid", confirmed_auth_endpoint="https://auth.example.invalid/login2.srf",
        dispatch_port=21863, notification_port=21864, switchboard_port=21865,
        allow_private_network=True), ACCOUNT, frozenset({PEER}))
    return primary, backup


class FakeClient:
    def __init__(self, profile, account, *, allow_legacy_tcp, allowed_peers, max_sessions=16):
        self.max_sessions = max_sessions
        self.profile = profile
        self.account = account
        self.allowed_peers = allowed_peers
        self.connected = self.online = False
        self.last_close_events = []
        self.events = []
        self.calls = []
        self.pending = None

    def login(self, password):
        self.calls.append(("login", password))
        if password == "invalid":
            raise TicketError("Authentication failed")
        self.connected = True

    def poll(self, timeout):
        if self.events == "disconnect":
            self.last_close_events = self.close()
            raise ProtocolError("Connection ended")
        if any(e[0] == "online" for e in self.events):
            self.online = True
        events = self.events
        self.events = []
        if any(e[0] in ("sent", "unknown") for e in events):
            self.pending = None
        return events

    def open_chat(self, peer):
        if peer not in self.allowed_peers:
            raise PermissionError("Peer not authorized")
        self.calls.append(("open", peer))

    def send_text(self, peer, text):
        if peer not in self.allowed_peers or self.pending is not None:
            raise PermissionError("Peer not authorized or busy")
        self.calls.append(("send", peer, text))
        self.pending = (peer, "3")
        return "3", []

    def set_allowed_peers(self, peers):
        self.allowed_peers = peers
        if self.pending is not None and self.pending[0] not in peers:
            events = [("unknown", *self.pending)]
            self.pending = None
            return events
        return []

    def close(self):
        self.connected = self.online = False
        if self.pending is not None:
            events = [("unknown", *self.pending)]
            self.pending = None
            return events
        return []


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.clients = []
        def factory(*args, **kwargs):
            client = FakeClient(*args, **kwargs)
            self.clients.append(client)
            return client
        self.primary, self.backup = accounts()
        self.manager = ConnectionManager(self.primary, self.backup, _client_factory=factory)

    def connect(self, provider="crosstalk", password="primary-test"):
        return self.manager.connect(provider, password=password, allow_legacy_tcp=True)

    def test_configured_capacity_reaches_selected_client(self):
        from dataclasses import replace
        manager=ConnectionManager(replace(self.primary,max_sessions=64),
                                  replace(self.backup,max_sessions=2),
                                  _client_factory=lambda *a,**kw:FakeClient(*a,**kw))
        ref=manager.connect("crosstalk",password="fixture",allow_legacy_tcp=True)
        self.assertEqual(manager._client.max_sessions,64)
        manager.disconnect(ref)
        ref=manager.connect("selfhost",password="fixture",allow_legacy_tcp=True)
        self.assertEqual(manager._client.max_sessions,2)
        manager.disconnect(ref)

    def test_initial_config_does_not_start_services(self):
        self.assertEqual(self.manager.configured_providers, ("crosstalk", "selfhost"))
        self.assertIsNone(self.manager.active)
        self.assertFalse(self.clients)
        with self.assertRaises(PermissionError):
            self.manager.connect("crosstalk", password="test")
        self.assertFalse(self.clients)

    def test_primary_rejection_does_not_start_backup(self):
        with self.assertRaises(TicketError):
            self.connect(password="invalid")
        self.assertIsNone(self.manager.active)
        self.assertEqual([x.profile.provider for x in self.clients], ["crosstalk"])
        self.assertFalse(self.clients[0].connected)

    def test_switch_requires_explicit_disconnect_and_fresh_password(self):
        a = self.connect()
        self.assertEqual(self.clients[0].calls, [("login", "primary-test")])
        self.assertFalse(self.manager.online)
        self.clients[0].events = [("online",)]
        self.assertEqual(self.manager.poll(a)[0].connection, a)
        self.assertTrue(self.manager.online)
        with self.assertRaises(ProtocolError):
            self.connect("selfhost", "backup-test")
        self.assertEqual(len(self.clients), 1)
        self.manager.disconnect(a)
        b = self.connect("selfhost", "backup-test")
        self.assertEqual(self.clients[1].calls, [("login", "backup-test")])
        self.assertEqual((a.account, b.account), (ACCOUNT, ACCOUNT))
        self.assertNotEqual(a, b)
        for call in (lambda: self.manager.poll(a), lambda: self.manager.open_chat(a, PEER),
                     lambda: self.manager.send_text(a, PEER, "wrong service"),
                     lambda: self.manager.set_allowed_peers(a, []), lambda: self.manager.disconnect(a)):
            with self.assertRaises(PermissionError):
                call()
        self.assertEqual(self.clients[1].calls, [("login", "backup-test")])

    def test_reconnect_same_account_rejects_old_generation(self):
        a = self.connect()
        self.manager.disconnect(a)
        b = self.connect()
        self.assertNotEqual(a.generation, b.generation)
        with self.assertRaises(PermissionError):
            self.manager.open_chat(a, PEER)

    def test_delivery_ids_unique_across_reused_wire_id(self):
        a = self.connect()
        first, events = self.manager.send_text(a, PEER, "one")
        self.assertEqual(events, [])
        self.clients[0].events = [("sent", PEER, "3")]
        event = self.manager.poll(a)[0]
        self.assertEqual(event.delivery, first)
        second, _ = self.manager.send_text(a, PEER, "two")
        self.assertNotEqual(first, second)
        self.clients[0].events = [("unknown", PEER, "3")]
        self.assertEqual(self.manager.poll(a)[0].delivery, second)

    def test_disconnect_and_no_retry(self):
        a = self.connect()
        d, _ = self.manager.send_text(a, PEER, "possibly delivered")
        self.clients[0].events = "disconnect"
        with self.assertRaises(ProtocolError):
            self.manager.poll(a)
        self.assertEqual([(e.kind, e.delivery) for e in self.manager.last_events],
                         [("unknown", d), ("disconnected", None)])
        self.assertIsNone(self.manager.active)
        self.assertEqual(len(self.clients), 1)

    def test_revocation_persists_on_reconnect_and_not_to_other_service(self):
        a = self.connect()
        d, _ = self.manager.send_text(a, PEER, "maybe")
        events = self.manager.set_allowed_peers(a, [])
        self.assertEqual(events[0].delivery, d)
        self.assertEqual(events[0].kind, "unknown")
        self.manager.disconnect(a)
        b = self.connect()
        with self.assertRaises(PermissionError):
            self.manager.send_text(b, PEER, "not authorized")
        self.manager.disconnect(b)
        c = self.connect("selfhost")
        self.manager.open_chat(c, PEER)
        self.assertIn(("open", PEER), self.clients[2].calls)

    def test_wrong_thread_cannot_connect_or_control(self):
        import threading
        errors = []
        def call(fn):
            try:
                fn()
            except Exception as exc:
                errors.append(type(exc))
        t = threading.Thread(target=call, args=(self.connect,))
        t.start()
        t.join()
        self.assertEqual(errors, [RuntimeError])
        self.assertFalse(self.clients)
        ref = self.connect()
        t = threading.Thread(target=call, args=(lambda: self.manager.disconnect(ref),))
        t.start()
        t.join()
        self.assertEqual(errors, [RuntimeError, RuntimeError])
        self.assertEqual(self.manager.active, ref)

    def test_orphan_confirmation_is_not_reported_as_sent(self):
        ref = self.connect()
        self.clients[0].events = [("sent", PEER, "3")]
        event = self.manager.poll(ref)[0]
        self.assertEqual(event.kind, "untracked_confirmation")
        self.assertIsNone(event.delivery)

    def test_immediate_unknown_is_associated_with_application_delivery(self):
        ref = self.connect()
        self.clients[0].send_text = lambda peer, text: ("3", [("unknown", peer, "3")])
        delivery, events = self.manager.send_text(ref, PEER, "uncertain")
        self.assertEqual((events[0].kind, events[0].delivery), ("unknown", delivery))
        self.assertEqual([e.kind for e in self.manager.disconnect(ref)], ["disconnected"])

    def test_missing_backup(self):
        mgr = ConnectionManager(self.primary)
        with self.assertRaises(ValueError):
            mgr.connect("selfhost", password="test", allow_legacy_tcp=True)

    def test_event_repr_hides_message_content(self):
        a = self.connect()
        self.clients[0].events = [("message", PEER, "Nick", "private text")]
        event = self.manager.poll(a)[0]
        self.assertNotIn("private text", repr(event))
        self.assertEqual(event.data[-1], "private text")


class BackupWireTests(unittest.TestCase):
    """Raw protocol frames over socketpairs; not a deployed backup server."""
    def setUp(self):
        self.primary, self.backup = accounts()
        self.addr = "127.0.0.1"
        self.ports = (21863, 21864, 21865)
        self.sockets = {}
        self.connections = []
        self.auth = []
        for port in self.ports:
            client, server = socket.socketpair()
            server.settimeout(1)
            self.sockets[port] = client, server
            self.addCleanup(client.close)
            self.addCleanup(server.close)

        def connect(profile, destination, **kwargs):
            host, port = profile.destination(destination)
            self.assertEqual(profile.name, "selfhost")
            self.assertEqual(host, self.addr)
            self.connections.append(port)
            return WireConnection(self.sockets[port][0], timeout=1)

        def https(host, path, auth, timeout):
            self.auth.append((host, path, auth))
            return 200, ["Passport1.4da-status=success,from-PP='backup-token'"]

        def factory(profile, account, **kwargs):
            self.assertEqual(profile.provider, "selfhost")
            return MsnClient(profile, account, **kwargs, _connect=connect, _https_request=https,
                             _resolve_host=lambda host: [self.addr])
        self.manager = ConnectionManager(self.primary, self.backup, _client_factory=factory)

    def feed(self, port, data):
        self.sockets[port][1].sendall(data)

    def expect(self, port, data):
        actual = b""
        while len(actual) < len(data):
            chunk = self.sockets[port][1].recv(len(data)-len(actual))
            self.assertTrue(chunk)
            actual += chunk
        self.assertEqual(actual, data)

    def handshake(self, ns_destination=None):
        reply = b"VER 1 MSNP9\r\nCVR 2 0.1.0 0.1.0 1.0.0000 https://example.invalid/a https://example.invalid/b\r\n"
        destination = ns_destination or "backup.example.invalid:21864"
        self.feed(21863, reply + f"XFR 3 NS {destination} 0 backup.example.invalid:21863\r\n".encode())
        self.feed(21864, reply + f"USR 3 TWN S ct=1,rver=1,wp=FS_40SEC_0_COMPACT,lc=1,id=1\r\nUSR 4 OK {ACCOUNT} Bot 1 0\r\n".encode())

    def test_backup_uses_common_login_roster_and_message_path(self):
        self.handshake()
        ref = self.manager.connect("selfhost", password="backup-only", allow_legacy_tcp=True)
        self.addCleanup(lambda: self.manager.disconnect(ref) if self.manager.active == ref else None)
        self.assertEqual(self.connections, [21863, 21864])
        self.assertEqual(self.auth[0][:2], ("auth.example.invalid", "/login2.srf"))
        self.assertIn("pwd=backup-only,", self.auth[0][2])
        login = f"VER 1 MSNP9 CVR0\r\nCVR 2 0x0409 win 10.0 i386 SkyskiMSN 0.1.0 SkyskiMSN {ACCOUNT}\r\nUSR 3 TWN I {ACCOUNT}\r\n".encode()
        self.expect(21863, login)
        self.expect(21864, login + b"USR 4 TWN S backup-token\r\nSYN 5 0\r\n")
        self.feed(21864, f"SYN 5 1 1 1\r\nLSG 0 Friends 0\r\nLST {PEER} Nick 3 0\r\nCHG 6 NLN 0\r\nILN 6 NLN {PEER} Nick 0\r\n".encode())
        events = []
        for _ in range(5):
            events.extend(self.manager.poll(ref))
        self.assertTrue(self.manager.online)
        self.assertIn("online", [e.kind for e in events])
        self.expect(21864, b"CHG 6 NLN 0\r\n")
        self.manager.open_chat(ref, PEER)
        self.expect(21864, b"XFR 7 SB\r\n")
        self.feed(21864, b"XFR 7 SB 127.0.0.1:21865 CKI backup-switchboard-ticket\r\n")
        self.manager.poll(ref)
        self.expect(21865, f"USR 1 {ACCOUNT} backup-switchboard-ticket\r\n".encode())
        self.feed(21865, f"USR 1 OK {ACCOUNT} Bot\r\nCAL 2 RINGING 12\r\nJOI {PEER} Nick\r\n".encode())
        self.manager.poll(ref)
        self.expect(21865, f"CAL 2 {PEER}\r\n".encode())
        self.manager.poll(ref)
        self.assertEqual(self.manager.poll(ref)[0].kind, "ready")
        delivery, immediate = self.manager.send_text(ref, PEER, "hello")
        self.assertEqual(immediate, [])
        body = b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nhello"
        self.expect(21865, f"MSG 3 A {len(body)}\r\n".encode()+body)
        self.feed(21865, b"ACK 3\r\n" + f"MSG {PEER} Nick {len(body)}\r\n".encode()+body)
        event = self.manager.poll(ref)[0]
        self.assertEqual((event.kind, event.delivery), ("sent", delivery))
        self.assertEqual(self.manager.poll(ref)[0].data, (PEER, "Nick", "hello"))

    def test_backup_rejects_unapproved_private_redirect(self):
        self.handshake("192.168.1.2:21864")
        with self.assertRaises(ProtocolError):
            self.manager.connect("selfhost", password="backup-only", allow_legacy_tcp=True)
        self.assertEqual(self.connections, [21863])
        self.assertFalse(self.auth)
        self.assertIsNone(self.manager.active)

    def test_backup_rejects_wrong_role_port(self):
        self.handshake("127.0.0.1:21865")
        with self.assertRaises(ProtocolError):
            self.manager.connect("selfhost", password="backup-only", allow_legacy_tcp=True)
        self.assertFalse(self.auth)
        self.assertEqual(self.connections, [21863])
