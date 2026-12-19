"""Independent raw-wire fixtures derived from the pinned mirror, not live tests."""
import socket
import time
import unittest

from crosstalk import CrossTalkClient, AUTH_ENDPOINT, DISPATCH_HOST
from msnp_transport import WireConnection
from msn_client import IDLE_CHAT_TTL, CAPACITY_IDLE_TTL, MAX_SESSIONS
from msnp_roster import Contact
from test_msnp_wire import chunk
from msnp_wire import ProtocolError, Decoder, Frame, read_text
from passport_twn import TicketError, parse_ticket

# Public-looking documentation-free example only: sockets are injected,
# never passed to a system network connector.
IP = "8.8.4.4"
ACCOUNT = "bot@example.invalid"
PEER = "peer@example.invalid"
CHALLENGE = "ct=1,rver=1,wp=FS_40SEC_0_COMPACT,lc=1,id=1"
TOKEN = "fixture_0opaque-ticket"
CVR = b"CVR 2 0.1.0 0.1.0 1.0.0000 https://invalid.invalid/downloads https://invalid.invalid/compat\r\n"
VER = b"VER 1 MSNP9\r\n"


class DirectTests(unittest.TestCase):
    def setUp(self):
        self.sockets = {}
        self.connected = []
        self.auth = []
        self.sb_ports=iter((1865,1866))
        self.auth_result = (200, ["Passport1.4da-status=success,from-PP='" + TOKEN + "'"])
        for port in (1863, 1864, 1865, 1866):
            client, server = socket.socketpair()
            server.settimeout(1)
            self.sockets[port] = client, server
            self.addCleanup(client.close)
            self.addCleanup(server.close)
        self.client = self.make_client()
        self.addCleanup(self.client.close)

    def make_client(self, **kw):
        def connect(profile, destination, **kwargs):
            host, port = profile.destination(destination)
            self.assertEqual(host, IP)
            self.assertTrue(kwargs["allow_legacy_tcp"])
            if port==1865:
                port=next(self.sb_ports)
            self.connected.append(port)
            return WireConnection(self.sockets[port][0], timeout=1)

        def https(host, path, authorization, timeout):
            self.auth.append((host, path, authorization))
            return self.auth_result

        return CrossTalkClient(ACCOUNT, allow_legacy_tcp=True,
                               confirmed_auth_endpoint=AUTH_ENDPOINT, allowed_peers=[PEER],
                               _resolve_host=lambda host: [IP] if host == DISPATCH_HOST else [],
                               _connect=connect, _https_request=https, **kw)

    def feed(self, port, data):
        self.sockets[port][1].sendall(data)

    def expect(self, port, expected):
        received = b""
        sock = self.sockets[port][1]
        while len(received) < len(expected):
            data = sock.recv(len(expected)-len(received))
            self.assertTrue(data, "Unexpected EOF")
            received += data
        self.assertEqual(received, expected)

    def handshake(self, redirect=None):
        self.feed(1863, VER + CVR + (redirect if redirect is not None else
                  f"XFR 3 NS {IP}:1864 0 {IP}:1863\r\n".encode()))
        self.feed(1864, VER + CVR + f"USR 3 TWN S {CHALLENGE}\r\n".encode() +
                  f"USR 4 OK {ACCOUNT} 测试用户 1 0\r\n".encode())

    def ready(self, peer=PEER):
        self.client.set_allowed_peers([peer])
        self.handshake()
        self.client.login("fake-password")
        self.assertEqual(self.connected, [1863, 1864])
        self.assertEqual(len(self.auth), 1)
        self.assertIn(",pwd=fake-password,"+CHALLENGE, self.auth[0][2])
        for port in (1863, 1864):
            self.expect(port, b"VER 1 MSNP9 CVR0\r\nCVR 2 0x0409 win 10.0 i386 SkyskiMSN 0.1.0 SkyskiMSN "+ACCOUNT.encode()+b"\r\nUSR 3 TWN I "+ACCOUNT.encode()+b"\r\n")
        self.expect(1864, f"USR 4 TWN S {TOKEN}\r\nSYN 5 0\r\n".encode())
        self.feed(1864, f"SYN 5 1 1 1\r\nGTC A\r\nBLP AL\r\nLSG 0 Other%20Contacts 0\r\nLST {peer} 好友 3 0\r\nCHG 6 NLN 0\r\nILN 6 NLN {peer} 好友 0\r\n".encode())
        events = []
        for _ in range(7):
            events.extend(self.client.poll())
        self.expect(1864, b"CHG 6 NLN 0\r\n")
        self.assertTrue(self.client.online)
        self.assertIn(("online",), events)
        self.assertIn(("presence", peer, "NLN"), events)

    def outgoing(self):
        self.client.open_chat(PEER)
        self.expect(1864, b"XFR 7 SB\r\n")
        self.feed(1864, f"XFR 7 SB {IP}:1865 CKI fixture-sb-ticket\r\n".encode())
        self.client.poll()
        self.expect(1865, f"USR 1 {ACCOUNT} fixture-sb-ticket\r\n".encode())
        self.feed(1865, f"USR 1 OK {ACCOUNT} Bot\r\nCAL 2 RINGING 123\r\nJOI {PEER} 好友\r\n".encode())
        self.client.poll()
        self.expect(1865, f"CAL 2 {PEER}\r\n".encode())
        self.client.poll()
        self.assertEqual(self.client.poll(), [("ready", PEER)])

    def test_full_direct_message_and_ack(self):
        self.ready()
        self.outgoing()
        ident, events = self.client.send_text(PEER, "你好")
        self.assertEqual((ident, events), ("3", []))
        body = b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + "你好".encode()
        self.expect(1865, f"MSG 3 A {len(body)}\r\n".encode()+body)
        self.feed(1865, b"ACK 3\r\n" + f"MSG {PEER} 好友 {len(body)}\r\n".encode()+body)
        self.assertEqual(self.client.poll(), [("sent", PEER, "3")])
        self.assertEqual(self.client.poll(), [("message", PEER, "好友", "你好")])

    def test_partial_switchboard_frame_does_not_block_notification_or_lose_ack(self):
        self.ready()
        self.outgoing()
        ident,_=self.client.send_text(PEER,"outbound")
        payload=b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\noutbound"
        self.expect(1865,f"MSG {ident} A {len(payload)}\r\n".encode()+payload)
        incoming=b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\ninbound"
        self.feed(1865,f"MSG {PEER} Nick {len(incoming)}\r\n".encode()+incoming[:25])
        self.feed(1864,f"NLN AWY {PEER} Nick 0\r\n".encode())
        self.assertEqual(self.client.poll(timeout=0.1),[("presence",PEER,"AWY")])
        self.assertEqual(self.client.chat_state(PEER),"busy")
        conn=self.client.sessions[PEER].connection
        self.assertIsNotNone(conn._partial_deadline)
        self.feed(1865,incoming[25:]+f"ACK {ident}\r\n".encode())
        self.assertEqual(self.client.poll(),[("message",PEER,"Nick","inbound")])
        self.assertEqual(self.client.poll(),[("sent",PEER,ident)])
        self.assertEqual(self.client.chat_state(PEER),"ready")

    def test_buffered_ack_survives_expired_trailing_fragment_and_ack_deadline(self):
        self.ready()
        self.outgoing()
        ident,_=self.client.send_text(PEER,"outbound")
        payload=b"Content-Type: text/plain; charset=UTF-8\r\n\r\nfirst"
        message=f"MSG {PEER} Nick {len(payload)}\r\n".encode()+payload
        self.feed(1865,message+message+f"ACK {ident}\r\nACK ".encode())
        self.assertEqual(self.client.poll(),[("message",PEER,"Nick","first")])
        chat=self.client.sessions[PEER]
        self.assertTrue(chat.connection.has_complete_frames)
        self.assertIsNotNone(chat.connection._partial_deadline)
        chat.connection._partial_deadline=0
        chat.deadline=0
        self.assertTrue(self.client.has_buffered_frames)
        self.assertEqual(self.client.poll(),[("message",PEER,"Nick","first")])
        self.assertEqual(self.client.poll(),[("sent",PEER,ident),("closed",PEER)])
        self.assertTrue(self.client.online)
        self.assertFalse(self.client.has_buffered_frames)
        self.assertFalse(chat.session.pending)

    def test_ack_timeout_still_closes_after_buffered_prefix_without_ack(self):
        self.ready()
        self.outgoing()
        ident,_=self.client.send_text(PEER,"outbound")
        payload=b"Content-Type: text/plain\r\n\r\nfirst"
        message=f"MSG {PEER} Nick {len(payload)}\r\n".encode()+payload
        self.feed(1865,message+message+message)
        self.assertEqual(self.client.poll(),[("message",PEER,"Nick","first")])
        self.client.sessions[PEER].deadline=0
        self.assertEqual(self.client.poll(),[("message",PEER,"Nick","first")])
        self.assertEqual(self.client.poll(),[("message",PEER,"Nick","first"),
                                            ("unknown",PEER,ident),("closed",PEER)])
        self.assertTrue(self.client.online)

    def test_buffered_notification_response_resolves_deadline(self):
        self.ready()
        self.client.ns.send(self.client.roster.ping())
        self.expect(1864,b"PNG\r\n")
        self.client._ping_deadline=time.monotonic()+15
        self.feed(1864,f"NLN AWY {PEER} Nick 0\r\nGTC A\r\nQNG 45\r\n".encode())
        self.assertEqual(self.client.poll(),[("presence",PEER,"AWY")])
        self.assertTrue(self.client.has_buffered_frames)
        self.client._ping_deadline=0
        self.assertEqual(self.client.poll(),[])
        self.assertEqual(self.client.poll(),[])
        self.assertIsNone(self.client._ping_deadline)
        self.assertTrue(self.client.online)

    def test_stalled_switchboard_fragment_expires_without_disconnect_of_notification(self):
        self.ready()
        self.outgoing()
        ident,_=self.client.send_text(PEER,"outbound")
        self.feed(1865,b"ACK ")
        self.assertEqual(self.client.poll(),[])
        self.assertIsNotNone(self.client.sessions[PEER].connection._partial_deadline)
        self.client.sessions[PEER].connection._partial_deadline=0
        self.assertEqual(self.client.poll(timeout=0),[("unknown",PEER,ident),("closed",PEER)])
        self.assertTrue(self.client.online)
        self.feed(1864,f"NLN BSY {PEER} Nick 0\r\n".encode())
        self.assertEqual(self.client.poll(),[("presence",PEER,"BSY")])

    def test_stalled_notification_fragment_disconnects_and_preserves_unknown(self):
        self.ready()
        self.outgoing()
        ident,_=self.client.send_text(PEER,"outbound")
        self.feed(1864,b"NLN ")
        self.assertEqual(self.client.poll(),[])
        self.assertIsNotNone(self.client.ns._partial_deadline)
        self.client.ns._partial_deadline=0
        with self.assertRaises(ProtocolError):
            self.client.poll(timeout=0)
        self.assertFalse(self.client.connected)
        self.assertIn(("unknown",PEER,ident),self.client.last_close_events)

    def test_incoming_and_revocation(self):
        self.ready()
        self.feed(1864, f"RNG 123 {IP}:1865 CKI fixture-rng {PEER} Nick\r\n".encode())
        self.client.poll()
        self.expect(1865, f"ANS 1 {ACCOUNT} fixture-rng 123\r\n".encode())
        self.feed(1865, f"IRO 1 1 1 {PEER} Nick\r\nANS 1 OK\r\n".encode())
        self.client.poll()
        self.assertEqual(self.client.poll(), [("ready", PEER)])
        self.assertEqual(self.client.set_allowed_peers([]), [("closed", PEER)])
        with self.assertRaises(PermissionError):
            self.client.send_text(PEER, "do not send")

    def start_outgoing(self,peer=PEER):
        self.client.open_chat(peer)
        self.expect(1864,b"XFR 7 SB\r\n")
        self.feed(1864,f"XFR 7 SB {IP}:1865 CKI fixture-out\r\n".encode())
        self.client.poll()
        self.expect(1865,f"USR 1 {ACCOUNT} fixture-out\r\n".encode())

    def rng(self,peer=PEER,session="123"):
        self.feed(1864,f"RNG {session} {IP}:1865 CKI fixture-in {peer} Nick\r\n".encode())

    def answer(self,port,peer=PEER):
        self.expect(port,f"ANS 1 {ACCOUNT} fixture-in 123\r\n".encode())
        self.feed(port,f"IRO 1 1 1 {peer} Nick\r\nANS 1 OK\r\n".encode())
        self.client.poll()
        self.assertEqual(self.client.poll(),[("ready",peer)])

    def invite(self,peer=PEER):
        self.feed(1865,f"USR 1 OK {ACCOUNT} Bot\r\n".encode())
        self.client.poll()
        self.expect(1865,f"CAL 2 {peer}\r\n".encode())

    def test_idle_joined_chat_retires_without_disconnect_and_can_reopen(self):
        self.ready()
        self.outgoing()
        self.client.sessions[PEER].last_activity=time.monotonic()-IDLE_CHAT_TTL-1
        self.assertEqual(self.client.poll(timeout=0),[("closed",PEER)])
        self.assertTrue(self.client.online)
        self.assertEqual(self.client.chat_state(PEER),"idle")
        self.rng()
        self.client.poll()
        self.answer(1866)
        self.assertTrue(self.client.can_send(PEER))

    def test_idle_reap_protects_pending_ack_and_refreshes_activity(self):
        self.ready()
        self.outgoing()
        ident,_=self.client.send_text(PEER,"waiting for ACK")
        chat=self.client.sessions[PEER]
        chat.last_activity=time.monotonic()-IDLE_CHAT_TTL-1
        self.assertEqual(self.client.poll(timeout=0),[])
        self.assertEqual(self.client.chat_state(PEER),"busy")
        self.feed(1865,f"ACK {ident}\r\n".encode())
        self.assertEqual(self.client.poll(),[("sent",PEER,ident)])
        self.assertEqual(self.client.chat_state(PEER),"ready")
        self.assertLess(time.monotonic()-chat.last_activity,IDLE_CHAT_TTL)

    def test_idle_reap_protects_partial_tcp_and_segment_assembly(self):
        self.ready()
        self.outgoing()
        chat=self.client.sessions[PEER]
        ident="{12345678-1234-1234-1234-123456789ABC}"
        p=chunk(ident,2,b"hello ",first=True).payload
        raw=f"MSG {PEER} Nick {len(p)}\r\n".encode()+p
        self.feed(1865,raw[:15])
        chat.last_activity=time.monotonic()-IDLE_CHAT_TTL-1
        self.assertEqual(self.client.poll(),[])
        self.assertTrue(chat.connection.has_buffered_input)
        self.assertEqual(self.client.poll(timeout=0),[])
        self.feed(1865,raw[15:])
        self.assertEqual(self.client.poll(),[])
        self.assertTrue(chat.session.has_incomplete_message)
        chat.last_activity=time.monotonic()-IDLE_CHAT_TTL-1
        self.assertEqual(self.client.poll(timeout=0),[])
        p=chunk(ident,1,b"world",content=None).payload
        self.feed(1865,f"MSG {PEER} Nick {len(p)}\r\n".encode()+p)
        self.assertEqual(self.client.poll(),[("message",PEER,"Nick","hello world")])
        self.assertFalse(chat.session.has_incomplete_message)

    def test_session_capacity_retires_oldest_and_accepts_new_authorized_invite(self):
        self.check_capacity(MAX_SESSIONS)

    def test_custom_session_capacity_retires_oldest_and_accepts_new_invite(self):
        self.client.close()
        self.client=self.make_client(max_sessions=2)
        self.addCleanup(self.client.close)
        self.check_capacity(2)

    def check_capacity(self,capacity):
        self.ready()
        ports=list(range(1865,1865+capacity+1))
        for port in ports[2:]:
            c,s=socket.socketpair()
            s.settimeout(1)
            self.sockets[port]=c,s
            self.addCleanup(c.close);self.addCleanup(s.close)
        self.sb_ports=iter(ports)
        peers=[f"capacity{i}@example.invalid" for i in range(len(ports))]
        # These synthetic contacts are already authorized; every chatting
        # socket still performs the actual RNG / ANS / IRO handshake.
        for peer in peers:
            self.client.roster.contacts[peer]=Contact(peer,"Peer",3,(),"NLN")
        self.client.set_allowed_peers(peers)
        for port,peer in zip(ports[:-1],peers[:-1]):
            self.rng(peer)
            self.client.poll()
            self.answer(port,peer)
        self.assertEqual(len(self.client.sessions),capacity)
        self.assertEqual(self.client.chat_state(peers[-1]),"waiting")
        self.rng(peers[-1])
        self.assertEqual(self.client.poll(),[])
        self.assertNotIn(peers[-1],self.client.sessions)
        self.client.sessions[peers[0]].last_activity=time.monotonic()-CAPACITY_IDLE_TTL-10
        self.client.sessions[peers[1]].last_activity=time.monotonic()-CAPACITY_IDLE_TTL+10
        self.rng(peers[-1])
        self.assertEqual(self.client.poll(),[("closed",peers[0])])
        self.answer(ports[-1],peers[-1])
        self.assertEqual(len(self.client.sessions),capacity)
        self.assertNotIn(peers[0],self.client.sessions)
        self.assertEqual(self.client.chat_state(peers[1]),"ready")

    def test_unconfirmed_successful_join_rearms_one_attempt_after_idle_reap(self):
        self.ready()
        peer="new@example.invalid"
        self.client.change_contact("add",peer)
        self.expect(1864,b"ADD 7 FL new@example.invalid new%40example.invalid\r\n")
        self.feed(1864,b"ADD 7 FL 2 new@example.invalid New\r\n")
        self.client.poll()
        self.expect(1864,b"ADD 8 AL new@example.invalid New\r\n")
        self.feed(1864,b"ADD 8 AL 3 new@example.invalid New\r\n")
        self.client.poll()
        self.client.set_allowed_peers([PEER,peer])
        self.client.open_chat(peer)
        self.expect(1864,b"XFR 9 SB\r\n")
        self.feed(1864,f"XFR 9 SB {IP}:1865 CKI fixture-out\r\n".encode())
        self.client.poll()
        self.expect(1865,f"USR 1 {ACCOUNT} fixture-out\r\n".encode())
        self.invite(peer)
        self.feed(1865,f"CAL 2 RINGING 123\r\nJOI {peer} Nick\r\n".encode())
        self.client.poll()
        self.assertEqual(self.client.poll(),[("ready",peer)])
        self.assertEqual(self.client.roster.contacts[peer].presence,"UNK")
        self.client.sessions[peer].last_activity=time.monotonic()-IDLE_CHAT_TTL-1
        self.assertEqual(self.client.poll(timeout=0),[("closed",peer)])
        self.assertEqual(self.client.chat_state(peer),"idle")
        self.client.open_chat(peer)
        self.expect(1864,b"XFR 10 SB\r\n")
        self.feed(1864,b"217 10\r\n")
        self.assertEqual(self.client.poll(),[("rejected",)])
        self.assertEqual(self.client.chat_state(peer),"unavailable")

    def test_incoming_before_xfr_cancels_only_late_outgoing_redirect(self):
        self.ready()
        self.client.open_chat(PEER)
        self.expect(1864,b"XFR 7 SB\r\n")
        self.rng()
        self.client.poll()
        self.answer(1865)
        self.assertEqual(self.client.chat_state(PEER),"ready")
        self.feed(1864,f"XFR 7 SB {IP}:1865 CKI fixture-out\r\n".encode())
        self.assertEqual(self.client.poll(),[("cancelled",)])
        self.assertEqual(self.connected,[1863,1864,1865])
        self.assertIsNone(self.client.dispatch.pending)
        ident,_=self.client.send_text(PEER,"on accepted invitation")
        self.assertEqual(ident,"2")
        self.feed(1865,b"ACK 2\r\n")
        self.assertEqual(self.client.poll(),[("sent",PEER,"2")])

    def test_late_xfr_rejection_does_not_close_winning_incoming_chat(self):
        self.ready()
        self.client.open_chat(PEER)
        self.expect(1864,b"XFR 7 SB\r\n")
        self.rng()
        self.client.poll()
        self.answer(1865)
        self.feed(1864,b"217 7\r\n")
        self.assertEqual(self.client.poll(),[("cancelled",)])
        self.assertEqual(self.client.chat_state(PEER),"ready")
        self.assertIsNone(self.client._request_deadline)

    def test_failed_incoming_does_not_cancel_pending_outgoing(self):
        self.ready()
        self.client.open_chat(PEER)
        self.expect(1864,b"XFR 7 SB\r\n")
        connect=self.client._connect
        def fail(*a,**kw):
            raise OSError("fixture switchboard unavailable")
        self.client._connect=fail
        self.rng()
        self.assertEqual(self.client.poll(),[("unavailable",PEER)])
        self.assertFalse(self.client.dispatch.pending_revoked)
        self.client._connect=connect
        self.feed(1864,f"XFR 7 SB {IP}:1865 CKI fixture-out\r\n".encode())
        self.client.poll()
        self.expect(1865,f"USR 1 {ACCOUNT} fixture-out\r\n".encode())

    def test_incoming_before_cal_replaces_unjoined_socket(self):
        self.ready()
        self.start_outgoing()
        # Buffer NS RNG first. The old SB is simultaneously readable but
        # cannot consume a USR or send CAL after its socket is replaced.
        self.feed(1864,f"NLN AWY {PEER} Nick 0\r\n".encode())
        self.rng()
        self.assertEqual(self.client.poll(),[("presence",PEER,"AWY")])
        self.feed(1865,f"USR 1 OK {ACCOUNT} Bot\r\n".encode())
        self.assertEqual(self.client.poll(),[("closed",PEER)])
        self.assertEqual(self.sockets[1865][0].fileno(),-1)
        self.answer(1866)
        self.assertEqual(self.connected,[1863,1864,1865,1866])

    def test_incoming_for_different_peer_does_not_cancel_pending_xfr(self):
        self.ready()
        other="other@example.invalid"
        self.client.change_contact("add",other)
        self.expect(1864,f"ADD 7 FL {other} other%40example.invalid\r\n".encode())
        self.feed(1864,f"ADD 7 FL 2 {other} Other\r\n".encode())
        self.client.poll()
        self.expect(1864,f"ADD 8 AL {other} Other\r\n".encode())
        self.feed(1864,f"ADD 8 AL 3 {other} Other\r\n".encode())
        self.client.poll()
        self.client.set_allowed_peers([PEER,other])
        self.client.open_chat(PEER)
        self.expect(1864,b"XFR 9 SB\r\n")
        self.rng(other)
        self.client.poll()
        self.answer(1865,other)
        self.assertFalse(self.client.dispatch.pending_revoked)
        self.feed(1864,f"XFR 9 SB {IP}:1865 CKI fixture-out\r\n".encode())
        self.client.poll()
        self.expect(1866,f"USR 1 {ACCOUNT} fixture-out\r\n".encode())
        self.assertEqual(self.client.chat_state(PEER),"opening")
        self.assertEqual(self.client.chat_state(other),"ready")

    def test_crossed_cal_lower_account_keeps_outgoing_session(self):
        self.ready()
        self.start_outgoing()
        self.invite()
        self.rng()
        self.assertEqual(self.client.poll(),[])
        self.assertEqual(self.connected,[1863,1864,1865])
        self.feed(1865,f"CAL 2 RINGING 123\r\nJOI {PEER} Nick\r\n".encode())
        self.client.poll()
        self.assertEqual(self.client.poll(),[("ready",PEER)])
        self.assertTrue(self.client.can_send(PEER))

    def test_crossed_cal_higher_account_yields_to_incoming(self):
        peer="aaa@example.invalid"
        self.ready(peer)
        self.start_outgoing(peer)
        self.invite(peer)
        self.feed(1865,b"CAL 2 RINGING 555\r\n")
        self.client.poll()
        self.rng(peer)
        self.assertEqual(self.client.poll(),[("closed",peer)])
        self.assertEqual(self.sockets[1865][0].fileno(),-1)
        self.answer(1866,peer)
        self.assertTrue(self.client.can_send(peer))
        self.assertEqual(self.connected,[1863,1864,1865,1866])

    def test_duplicate_invitation_never_replaces_ready_chat_with_pending_ack(self):
        self.ready()
        self.outgoing()
        ident,_=self.client.send_text(PEER,"awaiting acknowledgement")
        self.rng(session="456")
        self.assertEqual(self.client.poll(),[])
        self.assertEqual(self.connected,[1863,1864,1865])
        self.assertEqual(self.client.chat_state(PEER),"busy")
        self.feed(1865,f"ACK {ident}\r\n".encode())
        self.assertEqual(self.client.poll(),[("sent",PEER,ident)])
        self.rng(session="457")
        self.assertEqual(self.client.poll(),[])
        self.assertEqual(self.client.chat_state(PEER),"ready")
        self.assertEqual(self.connected,[1863,1864,1865])

    def test_revocation_and_regrant_do_not_resurrect_pending_invite(self):
        self.ready()
        self.client.open_chat(PEER)
        self.expect(1864, b"XFR 7 SB\r\n")
        self.client.set_allowed_peers([])
        self.client.set_allowed_peers([PEER])
        self.feed(1864, f"XFR 7 SB {IP}:1865 CKI fixture-sb-ticket\r\n".encode())
        self.assertEqual(self.client.poll(), [("cancelled",)])
        self.assertEqual(self.connected, [1863, 1864])
        self.client.open_chat(PEER)
        self.expect(1864, b"XFR 8 SB\r\n")

    def test_offline_notification_cancels_pending_xfr_even_after_reappearance(self):
        self.ready()
        self.client.open_chat(PEER)
        self.expect(1864,b"XFR 7 SB\r\n")
        self.feed(1864,f"FLN {PEER}\r\nNLN NLN {PEER} Nick 0\r\n".encode())
        self.assertEqual(self.client.poll(),[("presence",PEER,"FLN")])
        self.assertEqual(self.client.chat_state(PEER),"unavailable")
        self.assertEqual(self.client.poll(),[("presence",PEER,"NLN")])
        self.assertEqual(self.client.chat_state(PEER),"waiting")
        self.feed(1864,f"XFR 7 SB {IP}:1865 CKI fixture-sb-ticket\r\n".encode())
        self.assertEqual(self.client.poll(),[("cancelled",)])
        self.assertEqual(self.connected,[1863,1864])
        self.assertEqual(self.client.chat_state(PEER),"idle")
        self.client.open_chat(PEER)
        self.expect(1864,b"XFR 8 SB\r\n")

    def test_explicit_offline_and_hidden_do_not_start_outgoing_invitation(self):
        self.ready()
        self.feed(1864,f"FLN {PEER}\r\nNLN HDN {PEER} Nick 0\r\n".encode())
        for state in ("FLN","HDN"):
            self.assertEqual(self.client.poll(),[("presence",PEER,state)])
            self.assertEqual(self.client.chat_state(PEER),"unavailable")
            with self.assertRaises(PermissionError):
                self.client.open_chat(PEER)
            self.assertIsNone(self.client.dispatch.pending)

    def test_contact_add_remove_and_server_ack(self):
        self.ready()
        peer="new@example.invalid"
        ident,events=self.client.change_contact("add",peer)
        self.assertEqual(events,[("contact_pending",peer,"add",ident)])
        self.expect(1864,b"ADD 7 FL new@example.invalid new%40example.invalid\r\n")
        self.assertNotIn(peer,self.client.roster.contacts)
        self.feed(1864,b"ADD 7 FL 2 new@example.invalid New\r\n")
        self.assertEqual(self.client.poll(),[])
        self.expect(1864,b"ADD 8 AL new@example.invalid New\r\n")
        self.assertTrue(self.client.roster.changing(peer))
        self.feed(1864,b"ILN 7 NLN new@example.invalid New 0\r\nADD 8 AL 3 new@example.invalid New\r\n")
        self.assertEqual(self.client.poll(),[("presence",peer,"NLN")])
        self.assertEqual(self.client.poll(),[("contact_changed",peer,"add",ident)])
        c=next(c for c in self.client.contacts() if c.account==peer)
        self.assertTrue(c.in_contacts)
        self.assertFalse(c.allowed)
        self.assertFalse(c.eligible) # owner allowlist is independent
        with self.assertRaises(PermissionError):
            self.client.open_chat(peer)
        ident,_=self.client.change_contact("remove",peer)
        self.expect(1864,b"REM 9 FL new@example.invalid\r\n")
        self.feed(1864,b"REM 9 FL 4 new@example.invalid\r\n")
        self.client.poll()
        self.expect(1864,b"REM 10 AL new@example.invalid\r\n")
        self.feed(1864,b"REM 10 AL 5 new@example.invalid\r\n")
        self.assertEqual(self.client.poll(),[("contact_changed",peer,"remove",ident)])
        self.assertNotIn(peer,self.client.roster.contacts)

    def test_block_closes_chat_and_pending_delivery_then_unblock(self):
        self.ready();self.outgoing()
        self.client.send_text(PEER,"unconfirmed")
        # Read the outgoing message so the fixture never relies on a buffered write.
        self.sockets[1865][1].recv(4096)
        ident,events=self.client.change_contact("block",PEER)
        self.assertIn(("unknown",PEER,"3"),events)
        self.assertIn(("closed",PEER),events)
        self.assertFalse(self.client.can_send(PEER))
        with self.assertRaises(ProtocolError):
            self.client.change_contact("remove",PEER)
        self.expect(1864,f"REM 8 AL {PEER}\r\n".encode())
        self.feed(1864,f"REM 8 AL 2 {PEER}\r\n".encode())
        self.client.poll()
        self.expect(1864,f"ADD 9 BL {PEER} %E5%A5%BD%E5%8F%8B\r\n".encode())
        self.feed(1864,f"ADD 9 BL 3 {PEER} 好友\r\n".encode())
        self.assertEqual(self.client.poll(),[("contact_changed",PEER,"block",ident)])
        self.assertTrue(self.client.contacts()[0].blocked)
        self.assertFalse(self.client.contacts()[0].eligible)
        with self.assertRaises(PermissionError):
            self.client.change_contact("add",PEER)
        ident,_=self.client.change_contact("unblock",PEER)
        self.expect(1864,f"REM 10 BL {PEER}\r\n".encode())
        self.feed(1864,f"REM 10 BL 4 {PEER}\r\n".encode())
        self.client.poll()
        self.expect(1864,f"ADD 11 AL {PEER} %E5%A5%BD%E5%8F%8B\r\n".encode())
        self.feed(1864,f"ADD 11 AL 5 {PEER} 好友\r\n".encode())
        self.assertEqual(self.client.poll(),[("contact_changed",PEER,"unblock",ident)])
        self.assertFalse(self.client.contacts()[0].blocked)
        self.assertTrue(self.client.contacts()[0].eligible)

    def test_contact_rejection_partial_change_requires_reconnect(self):
        self.ready()
        ident,_=self.client.change_contact("block",PEER)
        self.expect(1864,f"REM 7 AL {PEER}\r\n".encode())
        self.feed(1864,f"REM 7 AL 2 {PEER}\r\n".encode());self.client.poll()
        self.expect(1864,f"ADD 8 BL {PEER} %E5%A5%BD%E5%8F%8B\r\n".encode())
        self.feed(1864,b"201 8\r\n")
        with self.assertRaises(ProtocolError):
            self.client.poll()
        self.assertEqual(self.client.last_close_events,[("contact_rejected",PEER,"block",ident,1)])
        self.assertFalse(self.client.connected)

    def test_wrong_contact_ack_and_disconnect_are_unknown_not_success(self):
        self.ready()
        ident,_=self.client.change_contact("remove",PEER)
        self.expect(1864,f"REM 7 FL {PEER}\r\n".encode())
        self.feed(1864,b"REM 7 FL 2 wrong@example.invalid\r\n")
        with self.assertRaises(ProtocolError):
            self.client.poll()
        self.assertEqual(self.client.last_close_events,[("contact_unknown",PEER,"remove",ident,0)])
        self.assertFalse(self.client.connected)

    def test_reverse_request_never_adds_or_grants_contact(self):
        self.ready()
        peer="new@example.invalid"
        self.feed(1864,b"ADD 0 RL 2 new@example.invalid New\r\n")
        self.assertEqual(self.client.poll(),[("contact_request",peer)])
        c=next(c for c in self.client.contacts() if c.account==peer)
        self.assertFalse(c.in_contacts)
        self.assertFalse(c.eligible)
        self.feed(1864,b"REM 0 RL 3 new@example.invalid\r\n")
        self.assertEqual(self.client.poll(),[("contact_request_removed",peer)])
        self.assertNotIn(peer,self.client.roster.contacts)
        with self.assertRaises(PermissionError):
            self.client.change_contact("add",ACCOUNT)
        with self.assertRaises(ValueError):
            self.client.change_contact("add","a%62@example.invalid")

    def test_unauthorized_invitation_never_connects(self):
        self.ready()
        self.client.set_allowed_peers([])
        self.feed(1864, f"RNG 123 {IP}:1865 CKI fixture-rng {PEER} Nick\r\n".encode())
        self.client.poll()
        self.assertEqual(self.connected, [1863, 1864])

    def test_wrong_redirect_never_authenticates(self):
        self.handshake(f"XFR 3 NS {IP}:1865 0 {IP}:1863\r\n".encode())
        with self.assertRaises(ProtocolError):
            self.client.login("fake")
        self.assertEqual(self.connected, [1863])
        self.assertFalse(self.auth)

    def test_unapproved_address_never_authenticates(self):
        self.handshake(b"XFR 3 NS 127.0.0.1:1864 0 127.0.0.1:1863\r\n")
        with self.assertRaises(ProtocolError):
            self.client.login("fake")
        self.assertEqual(self.connected, [1863])
        self.assertFalse(self.auth)

    def test_auth_rejection_is_one_attempt(self):
        self.auth_result = (401, [])
        self.handshake()
        with self.assertRaises(TicketError):
            self.client.login("fake")
        with self.assertRaises(ProtocolError):
            self.client.login("fake")
        self.assertEqual(len(self.auth), 1)
        self.assertIsNone(self.client.ns)

    def test_disconnect_preserves_unknown_delivery(self):
        self.ready()
        self.outgoing()
        self.client.send_text(PEER, "maybe delivered")
        self.sockets[1864][1].close()
        with self.assertRaises(ProtocolError):
            self.client.poll()
        self.assertIn(("unknown", PEER, "3"), self.client.last_close_events)
        self.assertFalse(self.client.online)

    def test_wrong_peer_closes_switchboard(self):
        self.ready()
        self.outgoing()
        self.feed(1865, b"JOI unwanted@example.invalid Other\r\n")
        self.assertEqual(self.client.poll(), [("closed", PEER)])
        self.assertTrue(self.client.online)


class RegressionTests(unittest.TestCase):
    def test_mirror_ticket_and_duplicate_status(self):
        self.assertEqual(parse_ticket("Passport1.4da-status=success,from-PP='opaque-token'"), "opaque-token")
        with self.assertRaises(TicketError):
            parse_ticket("Passport1.4da-status=failed,da-status=success,from-PP='opaque-token'")

    def test_duplicate_content_type(self):
        payload = b"Content-Type: text/plain\r\nContent-Type: text/html\r\n\r\nhello"
        self.assertIsNone(read_text(Frame("MSG", (), payload)))

    def test_utf8_nickname(self):
        f = Decoder().feed("LST peer@example.invalid 好友 3 0\r\n".encode())[0]
        self.assertEqual(f.args[1], "好友")

    def test_legacy_opt_in_and_auth_confirmation(self):
        with self.assertRaises(PermissionError):
            CrossTalkClient(ACCOUNT)
        with self.assertRaises(PermissionError):
            CrossTalkClient(ACCOUNT, allow_legacy_tcp=True, confirmed_auth_endpoint="https://evil.invalid/login2.srf")
        with self.assertRaises(ValueError):
            CrossTalkClient(ACCOUNT, allow_legacy_tcp=True, confirmed_auth_endpoint=AUTH_ENDPOINT,
                            approved_redirect_ips=["192.168.1.1"])

    def test_tls_default_verifies_certificate_and_hostname(self):
        import ssl
        from unittest.mock import patch
        from passport_twn import PassportTicketProvider
        with patch("passport_twn.http.client.HTTPSConnection") as https:
            conn = https.return_value
            conn.getresponse.return_value.status = 200
            conn.getresponse.return_value.headers.get_all.return_value = [
                "Passport1.4da-status=success,from-PP='fixture-ticket'"]
            provider = PassportTicketProvider(AUTH_ENDPOINT, approved_host="ctas.login.ugnet.xyz")
            self.assertEqual(provider.get_ticket(ACCOUNT, "fake", CHALLENGE), "fixture-ticket")
            context = https.call_args.kwargs["context"]
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            self.assertEqual(https.call_args.args, ("ctas.login.ugnet.xyz", 443))
            conn.close.assert_called_once()

    def test_fragmentation_raw_unicode(self):
        import random
        data = f"NLN NLN {PEER} 好友 0\r\nQNG\r\n".encode()
        for seed in range(64):
            rng = random.Random(seed)
            decoder = Decoder()
            frames = []
            pos = 0
            while pos < len(data):
                n = rng.randint(1, 12)
                frames.extend(decoder.feed(data[pos:pos+n]))
                pos += n
            decoder.finish()
            self.assertEqual([f.command for f in frames], ["NLN", "QNG"])

    def test_invalid_utf8_rejects_terminal_controls(self):
        for raw in [b"LST a@b \xff 3 0\r\n", b"ACK 1\x1b\r\n"]:
            with self.assertRaises(ProtocolError):
                Decoder().feed(raw)
        for payload in [b"Content-Type: text/plain\r\n\r\n\x1b",
                        b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!"]:
            self.assertIsNone(read_text(Frame("MSG", (), payload)))

    def test_qng_without_interval(self):
        from msnp_roster import Roster
        roster = Roster()
        roster.state = "online"
        roster.ping()
        self.assertEqual(roster.handle(Frame("QNG", ())), [("pong", 60)])

    def test_frame_repr_does_not_expose_payload_or_ticket(self):
        f = Frame("USR", ("1", "fixture-secret"), b"private")
        self.assertNotIn("fixture-secret", repr(f))
        self.assertNotIn("private", repr(f))
