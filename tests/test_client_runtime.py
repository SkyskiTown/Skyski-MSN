"""Offline tests of the actual owner worker, event delivery and socket fixtures."""
import socket
import threading
import time
import unittest
from concurrent.futures import CancelledError

from client_runtime import ClientRuntime, EventGap, RuntimeOperationError
from connection_manager import AccountConfig, ConnectionManager
from msn_client import MsnClient
from msnp_transport import WireConnection
from msnp_wire import ProtocolError
from passport_twn import TicketError
from service_profile import AUTH_ENDPOINT, ServiceProfile

ACCOUNT = "runtime@example.invalid"
PEER = "peer@example.invalid"


def configs():
    primary = AccountConfig(ServiceProfile.crosstalk(confirmed_auth_endpoint=AUTH_ENDPOINT),
                            ACCOUNT, frozenset({PEER}))
    backup = AccountConfig(ServiceProfile.selfhost(dispatch_host="backup.example.invalid",
             confirmed_auth_endpoint="https://login.example.invalid/login2.srf"),
             "backup@example.invalid", frozenset({PEER}))
    return primary, backup


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.01)
    raise AssertionError("Condition not met before test deadline")


class Stub:
    """The real manager calls this injected client only on one owner thread."""
    def __init__(self, profile, account, *, allowed_peers, allow_legacy_tcp,
                 gate=None, entered=None, fail_poll=None, max_sessions=16):
        self.max_sessions = max_sessions
        self.provider = profile.provider
        self.account = account
        self.allowed = allowed_peers
        self.connected = self.online = False
        self.last_close_events = []
        self.events = []
        self.gate, self.entered, self.fail_poll = gate, entered, fail_poll
        self.calls = []
        self.owner = threading.get_ident()
        self.pending = None

    def check(self):
        if threading.get_ident() != self.owner:
            raise RuntimeError("Wrong owner thread")

    def login(self, password):
        self.check()
        self.calls.append(("login", self.provider))
        if self.entered:
            self.entered.set()
        if self.gate and not self.gate.wait(5):
            raise RuntimeError("Test login gate timed out")
        if password == "bad-test-password":
            raise TicketError("secret error from remote")
        if password == "internal-test-password":
            raise RuntimeError("secret internal detail")
        self.connected = True
        self.events = [("online",)]

    def poll(self, timeout):
        self.check()
        if self.fail_poll and self.fail_poll.is_set():
            self.last_close_events = self.close()
            raise ProtocolError("fixture disconnect")
        ev, self.events = self.events, []
        if any(e[0] == "online" for e in ev):
            self.online = True
        if any(e[0] == "sent" for e in ev):
            self.pending = None
        return ev

    def contacts(self):
        self.check()
        if not self.online:
            raise ProtocolError("Not synchronized")
        return (PEER,)

    def open_chat(self, peer):
        self.check()
        if peer not in self.allowed:
            raise PermissionError("Peer not allowed")
        self.calls.append(("open", peer))
        self.events.append(("ready", peer))

    def can_send(self, peer):
        self.check()
        return self.online and peer in self.allowed and self.pending is None

    def send_text(self, peer, text):
        self.check()
        if peer not in self.allowed:
            raise PermissionError("Peer not allowed")
        self.calls.append(("send", peer))
        self.pending = (peer, "3")
        if text != "unconfirmed":
            self.events.append(("sent", peer, "3"))
        return "3", []

    def set_allowed_peers(self, allowed):
        self.check()
        self.allowed = allowed
        if self.pending and self.pending[0] not in allowed:
            ev = [("unknown", *self.pending)]
            self.pending = None
            return ev
        return []

    def close(self):
        self.check()
        self.connected = self.online = False
        self.calls.append(("close",))
        if self.pending:
            ev = [("unknown", *self.pending)]
            self.pending = None
            return ev
        return []


class RuntimeTests(unittest.TestCase):
    def make_runtime(self, *, gate=None, entered=None, fail_poll=None, **kwargs):
        primary, backup = configs()
        clients = []
        def client_factory(*args, **kw):
            c = Stub(*args, **kw, gate=gate, entered=entered, fail_poll=fail_poll)
            clients.append(c)
            return c
        def manager_factory(p, b):
            return ConnectionManager(p, b, _client_factory=client_factory)
        r = ClientRuntime(primary, backup, _manager_factory=manager_factory, **kwargs)
        self.addCleanup(r.shutdown)
        if gate:
            self.addCleanup(gate.set)
        r.start()
        return r, clients

    def online(self, r):
        ref = r.connect("crosstalk", password="fixture", allow_legacy_tcp=True).result(5)
        wait_for(lambda: r.snapshot().state == "online")
        return ref

    def test_start_inactive_and_no_automatic_connection(self):
        r, clients = self.make_runtime()
        wait_for(lambda: r.snapshot().state == "offline")
        self.assertEqual(clients, [])
        self.assertEqual(r.events().records, ())
        with self.assertRaises(PermissionError):
            r.connect("crosstalk", password="fixture")
        r.shutdown()
        self.assertEqual(r.snapshot().state, "stopped")
        with self.assertRaises(RuntimeOperationError):
            r.start()

    def test_connection_and_event_cursor(self):
        r, clients = self.make_runtime()
        ref = self.online(r)
        self.assertNotEqual(clients[0].owner, threading.get_ident())
        self.assertEqual(r.contacts(ref).result(5), (PEER,))
        first = r.events(limit=1)
        self.assertEqual(first.records[0].kind, "connected")
        following = r.events(first.cursor)
        self.assertEqual([e.kind for e in following.records], ["online"])
        self.assertEqual(r.events(following.cursor).records, ())

    def test_message_delivery_and_receipt(self):
        r, clients = self.make_runtime()
        ref = self.online(r)
        r.open_chat(ref, PEER).result(5)
        delivery = r.send_text(ref, PEER, "hello").result(5)
        record = wait_for(lambda: next((e for e in r.events().records if e.kind == "sent"), None))
        self.assertEqual(record.delivery, delivery)
        self.assertEqual(record.connection, ref)
        self.assertEqual(clients[0].calls[:3], [("login", "crosstalk"), ("open", PEER), ("send", PEER)])

    def test_login_rejection_is_sanitized_and_no_fallback(self):
        r, clients = self.make_runtime()
        f = r.connect("crosstalk", password="bad-test-password", allow_legacy_tcp=True)
        with self.assertRaises(RuntimeOperationError) as ctx:
            f.result(5)
        self.assertEqual(ctx.exception.code, "authentication_failed")
        self.assertNotIn("secret", str(ctx.exception))
        self.assertEqual(r.snapshot().state, "offline")
        self.assertEqual([c.provider for c in clients], ["crosstalk"])
        self.assertEqual(r.events().records[-1].data, ("crosstalk",))
        self.assertNotIn("bad-test-password", repr(r.events().records))

    def test_internal_failure_stops_worker(self):
        r, clients = self.make_runtime()
        f = r.connect("crosstalk", password="internal-test-password", allow_legacy_tcp=True)
        with self.assertRaises(RuntimeOperationError) as ctx:
            f.result(5)
        self.assertEqual(ctx.exception.code, "internal_error")
        wait_for(lambda: r.snapshot().state == "stopped")
        self.assertEqual(r.snapshot().error, "internal_error")
        self.assertEqual(r.events().records[-1].kind, "runtime_failed")
        self.assertFalse(clients[0].connected)

    def test_switch_requires_disconnect_and_fresh_reference(self):
        r, clients = self.make_runtime()
        old = self.online(r)
        with self.assertRaises(RuntimeOperationError):
            r.connect("selfhost", password="separate-fixture", allow_legacy_tcp=True).result(5)
        r.disconnect(old).result(5)
        new = r.connect("selfhost", password="separate-fixture", allow_legacy_tcp=True).result(5)
        self.assertNotEqual(old, new)
        self.assertEqual(new.provider, "selfhost")
        with self.assertRaises(RuntimeOperationError) as ctx:
            r.open_chat(old, PEER).result(5)
        self.assertEqual(ctx.exception.code, "not_allowed")
        self.assertEqual(len(clients), 2)

    def test_revocation_changes_future_permissions(self):
        r, _ = self.make_runtime()
        ref = self.online(r)
        delivery = r.send_text(ref, PEER, "unconfirmed").result(5)
        r.set_allowed_peers(ref, []).result(5)
        record = next(e for e in r.events().records if e.kind == "unknown")
        self.assertEqual(record.delivery, delivery)
        with self.assertRaises(RuntimeOperationError):
            r.send_text(ref, PEER, "not allowed").result(5)

    def test_poll_disconnect_marks_unknown_and_stays_offline(self):
        fail_poll = threading.Event()
        r, clients = self.make_runtime(fail_poll=fail_poll)
        ref = self.online(r)
        delivery = r.send_text(ref, PEER, "unconfirmed").result(5)
        fail_poll.set()
        wait_for(lambda: r.snapshot().state == "offline")
        record = next(e for e in r.events().records if e.kind == "unknown")
        self.assertEqual(record.delivery, delivery)
        self.assertIn("connection_failed", [e.kind for e in r.events().records])
        self.assertEqual(len(clients), 1)

    def test_shutdown_flushes_unknown_and_stops_accepting_work(self):
        r, clients = self.make_runtime()
        ref = self.online(r)
        delivery = r.send_text(ref, PEER, "unconfirmed").result(5)
        r.shutdown()
        self.assertEqual(r.snapshot().state, "stopped")
        self.assertFalse(clients[0].connected)
        self.assertEqual(next(e for e in r.events().records if e.kind == "unknown").delivery, delivery)
        with self.assertRaises(RuntimeOperationError):
            r.connect("crosstalk", password="fixture", allow_legacy_tcp=True)

    def test_queue_backpressure_cancellation_and_shutdown_timeout(self):
        gate, entered = threading.Event(), threading.Event()
        r, clients = self.make_runtime(gate=gate, entered=entered, command_capacity=1)
        first = r.connect("crosstalk", password="fixture", allow_legacy_tcp=True)
        self.assertTrue(entered.wait(5))
        second = r.connect("selfhost", password="separate-fixture", allow_legacy_tcp=True)
        self.assertFalse(first.cancel(), "A running command cannot be cancelled")
        with self.assertRaises(RuntimeOperationError) as ctx:
            r.connect("selfhost", password="another-fixture", allow_legacy_tcp=True)
        self.assertEqual(ctx.exception.code, "runtime_busy")
        with self.assertRaises(TimeoutError):
            r.shutdown(timeout=0)
        self.assertEqual(r.snapshot().state, "stopping")
        gate.set()
        first.result(5)
        r.shutdown()
        with self.assertRaises(CancelledError):
            second.result(5)
        self.assertEqual([c.provider for c in clients], ["crosstalk"])
        self.assertEqual(r.snapshot().state, "stopped")

    def test_cancelled_queued_command_never_runs(self):
        gate, entered = threading.Event(), threading.Event()
        r, clients = self.make_runtime(gate=gate, entered=entered)
        first = r.connect("crosstalk", password="fixture", allow_legacy_tcp=True)
        self.assertTrue(entered.wait(5))
        second = r.connect("selfhost", password="separate-fixture", allow_legacy_tcp=True)
        self.assertTrue(second.cancel())
        gate.set()
        first.result(5)
        wait_for(lambda: r.snapshot().state == "online")
        self.assertEqual(len(clients), 1)

    def test_event_overflow_is_not_silently_skipped(self):
        r, _ = self.make_runtime(event_capacity=2)
        ref = self.online(r)
        r.open_chat(ref, PEER).result(5)
        wait_for(lambda: r.events(after=1).latest >= 3)
        with self.assertRaises(EventGap) as ctx:
            r.events(after=0)
        self.assertEqual(ctx.exception.oldest, 2)
        self.assertEqual([e.sequence for e in r.events(after=1).records], [2, 3])

    def test_invalid_body_cursor_and_shutdown(self):
        r, _ = self.make_runtime()
        ref = self.online(r)
        with self.assertRaises(ValueError):
            r.send_text(ref, PEER, "x"*100000)
        with self.assertRaises(ValueError):
            r.events(after=10000)
        with self.assertRaises(ValueError):
            r.shutdown(timeout=float("nan"))

    def test_shutdown_before_start(self):
        p, b = configs()
        r = ClientRuntime(p, b)
        r.shutdown()
        self.assertEqual(r.snapshot().state, "stopped")
        with self.assertRaises(RuntimeOperationError):
            r.start()


class RuntimeWireTest(unittest.TestCase):
    def test_auth_roster_send_receive_ack_and_shutdown(self):
        """Actual socketpair byte streams processed by worker, no public network."""
        p, b = configs()
        ip = "8.8.4.4"  # Only used as an approved fixture identifier.
        pairs = {port: socket.socketpair() for port in (1863, 1864, 1865)}
        for client, server in pairs.values():
            server.settimeout(5)
            self.addCleanup(client.close)
            self.addCleanup(server.close)

        def connect(profile, destination, **kwargs):
            host, port = profile.destination(destination)
            self.assertEqual((profile.name, host), ("crosstalk", ip))
            return WireConnection(pairs[port][0], timeout=2)

        def ticket(host, path, authorization, timeout):
            self.assertIn("pwd=fixture-password,", authorization)
            return (200, ["Passport1.4da-status=success,from-PP='fixture-token'"])

        def factory(profile, account, **kwargs):
            return MsnClient(profile, account, **kwargs, _resolve_host=lambda host: [ip],
                             _connect=connect, _https_request=ticket)
        def manager_factory(primary, backup):
            return ConnectionManager(primary, backup, _client_factory=factory)

        def feed(port, raw):
            pairs[port][1].sendall(raw)

        def expect(port, expected):
            actual = b""
            while len(actual) < len(expected):
                data = pairs[port][1].recv(len(expected)-len(actual))
                self.assertTrue(data)
                actual += data
            self.assertEqual(actual, expected)

        cvr = b"VER 1 MSNP9\r\nCVR 2 0.1.0 0.1.0 1.0.0000 https://example.invalid/a https://example.invalid/b\r\n"
        feed(1863, cvr+f"XFR 3 NS {ip}:1864 0 {ip}:1863\r\n".encode())
        feed(1864, cvr+f"USR 3 TWN S ct=1,rver=1,wp=FS_40SEC_0_COMPACT,lc=1,id=1\r\nUSR 4 OK {ACCOUNT} Bot 1 0\r\n".encode())
        import tempfile
        from pathlib import Path
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        db_path = Path(directory.name) / "wire.sqlite"
        r = ClientRuntime(p, b, _manager_factory=manager_factory, outbox_path=db_path).start()
        self.addCleanup(r.shutdown)
        ref = r.connect("crosstalk", password="fixture-password", allow_legacy_tcp=True).result(5)
        login = f"VER 1 MSNP9 CVR0\r\nCVR 2 0x0409 win 10.0 i386 SkyskiMSN 0.1.0 SkyskiMSN {ACCOUNT}\r\nUSR 3 TWN I {ACCOUNT}\r\n".encode()
        expect(1863, login)
        expect(1864, login+b"USR 4 TWN S fixture-token\r\nSYN 5 0\r\n")
        # A realistic burst of contacts must not incur a 50 ms runtime
        # queue wait per decoded frame (the old loop needed >15 seconds).
        roster_size=301
        roster=f"SYN 5 1 {roster_size} 1\r\nLSG 0 Friends 0\r\nLST {PEER} Nick 3 0\r\n"
        roster+="".join(f"LST z{i:04d}@example.invalid Contact 3 0\r\n" for i in range(roster_size-1))
        roster+=f"CHG 6 NLN 0\r\nILN 6 NLN {PEER} Nick 0\r\n"
        feed(1864,roster.encode())
        wait_for(lambda: r.snapshot().state == "online")
        wait_for(lambda: any(e.kind == "presence" for e in r.events().records))
        contacts = r.contacts(ref).result(5)
        self.assertEqual(len(contacts),roster_size)
        self.assertEqual(contacts[0].account, PEER)
        self.assertTrue(contacts[0].allowed)
        self.assertTrue(contacts[0].eligible)
        expect(1864, b"CHG 6 NLN 0\r\n")
        r.open_chat(ref, PEER).result(5)
        expect(1864, b"XFR 7 SB\r\n")
        feed(1864, f"XFR 7 SB {ip}:1865 CKI fixture-sb\r\n".encode())
        expect(1865, f"USR 1 {ACCOUNT} fixture-sb\r\n".encode())
        feed(1865, f"USR 1 OK {ACCOUNT} Bot\r\nCAL 2 RINGING 23\r\nJOI {PEER} Nick\r\n".encode())
        expect(1865, f"CAL 2 {PEER}\r\n".encode())
        wait_for(lambda: any(e.kind == "ready" for e in r.events().records))
        with self.assertRaises(RuntimeOperationError) as rejected:
            r.send_text(ref, PEER, "I will kill you").result(5)
        self.assertEqual(rejected.exception.code,"policy_blocked")
        # The next MSG must still have transaction 3; blocked text may not
        # consume a transaction or touch the actual local protocol stream.
        delivery = r.send_text(ref, PEER, "hello").result(5)
        body = b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nhello"
        expect(1865, f"MSG 3 A {len(body)}\r\n".encode()+body)
        feed(1865, b"ACK 3\r\n"+f"MSG {PEER} Nick {len(body)}\r\n".encode()+body)
        wait_for(lambda: any(e.kind == "message" for e in r.events().records))
        records = r.events().records
        self.assertEqual(next(e for e in records if e.kind == "sent").delivery, delivery)
        self.assertEqual(next(e for e in records if e.kind == "message").data, (PEER, "Nick", "hello"))
        actor = "email:wire-test"
        r.grant_actor(actor, "crosstalk", ACCOUNT, PEER).result(5)
        job = r.enqueue_job(actor, "crosstalk", ACCOUNT, PEER, "wire-job", "durable").result(5)
        outcome = r.dispatch_job(ref, actor, job.id).result(5)
        self.assertEqual(outcome.status, "awaiting_ack")
        body2 = b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\ndurable"
        expect(1865, f"MSG 4 A {len(body2)}\r\n".encode()+body2)
        feed(1865, b"ACK 4\r\n")
        wait_for(lambda: r.job_status(actor, job.id).result(5).status == "sent")
        self.assertEqual(r.dispatch_job(ref, actor, job.id).result(5).status, "sent")

        # Exercise the actual Email HTTP adapter through the same protocol
        # socket, not a mocked client or an artificial ACK status.
        from client_config import ClientConfig
        from email_adapter import EmailDispatcher
        from test_email_adapter import HTTPFixture,ADMIN,ACTOR,CONTACT
        http = HTTPFixture(r,ClientConfig(p,b))
        self.addCleanup(http.close)
        self.assertEqual(http.post("/v1/admin/grant",http.grant_payload(),ADMIN)[0],200)
        status, queued = http.post("/v1/im/send",dict(CONTACT,actor=ACTOR,body="Email via MSNP"))
        self.assertEqual(status,202)
        dispatcher = EmailDispatcher(r)
        self.assertEqual(dispatcher.cycle(),1)
        body3 = b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nEmail via MSNP"
        expect(1865, f"MSG 5 A {len(body3)}\r\n".encode()+body3)
        feed(1865, b"ACK 5\r\n")
        wait_for(lambda: r.job_status(ACTOR,queued["job"]).result(5).status == "sent")
        status, history = http.post("/v1/im/history",dict(CONTACT,actor=ACTOR,limit=50))
        self.assertEqual(status,200)
        self.assertEqual(history["outgoing"][0]["status"],"sent")
        self.assertEqual(dispatcher.cycle(),0)
        r.shutdown()
        self.assertEqual(r.snapshot().state, "stopped")
        self.assertTrue(all(client.fileno() == -1 for client, server in pairs.values()))
        from outbox import DurableOutbox
        reopened = DurableOutbox(db_path)
        try:
            self.assertEqual(reopened.status(actor, job.id).status, "sent")
        finally:
            reopened.close()
