"""Real MSNP socket streams and durable authorization, no public network."""
import socket
import tempfile
import unittest
from pathlib import Path

from client_runtime import ClientRuntime, RuntimeOperationError
from connection_manager import ConnectionManager
from identity_book import Identity, IdentityBook, BindingDenied
from msn_client import MsnClient
from msnp_transport import WireConnection
from msnp_wire import text_payload
from outbox import DurableOutbox
from telegram_bot import TelegramBot
from telegram_bridge import TelegramBridge
from test_client_runtime import ACCOUNT, configs, wait_for
from test_telegram_bridge import ACTOR, Api, BOT, TOKEN, USER, update
from test_msnp_wire import chunk

PEER = "stranger@example.invalid"
DEST = ("crosstalk", ACCOUNT, PEER)
MSN = Identity.msn(*DEST)
TG = Identity.telegram(BOT, USER)


class AutoContactWire(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.book = IdentityBook(self.path / "identity.sqlite")
        self.addCleanup(self.book.close)
        self.pairs = {port: socket.socketpair() for port in range(1863, 1869)}
        self.opened = []
        self.sb_ports=iter((1865,1868,1867))
        self.sb_first=1866

        for c, s in self.pairs.values():
            s.settimeout(5)
            self.addCleanup(c.close)
            self.addCleanup(s.close)

        def connect(profile, destination, **kwargs):
            host, port = profile.destination(destination)
            self.assertEqual(host, "8.8.4.4")
            if port==1865:
                port=self.sb_first if not any(x>=1865 for x in self.opened) else next(self.sb_ports)
            self.opened.append(port)
            return WireConnection(self.pairs[port][0], timeout=2)

        def factory(profile, account, **kwargs):
            return MsnClient(profile, account, **kwargs,
                             _resolve_host=lambda host: ["8.8.4.4"],
                             _connect=connect,
                             _https_request=lambda *a: (200, ["Passport1.4da-status=success,from-PP='fixture-token'"]))

        def manager(p,b):
            return ConnectionManager(p,b,_client_factory=factory)

        self.r = ClientRuntime(*configs(), _manager_factory=manager, outbox_path=self.path/"outbox.sqlite")
        self.r.attach_identity_book(self.book, telegram_bot_id=BOT)
        self.r.start()
        self.addCleanup(self.r.shutdown)
        cvr = b"VER 1 MSNP9\r\nCVR 2 0.1.0 0.1.0 1.0.0000 https://example.invalid/a https://example.invalid/b\r\n"
        self.feed(1863, cvr+b"XFR 3 NS 8.8.4.4:1864 0 8.8.4.4:1863\r\n")
        self.feed(1864, cvr+f"USR 3 TWN S ct=1,rver=1,wp=FS_40SEC_0_COMPACT,lc=1,id=1\r\nUSR 4 OK {ACCOUNT} Bot 1 0\r\n".encode())
        self.ref = self.r.connect("crosstalk", password="fixture-password", allow_legacy_tcp=True).result(5)
        login = f"VER 1 MSNP9 CVR0\r\nCVR 2 0x0409 win 10.0 i386 SkyskiMSN 0.1.0 SkyskiMSN {ACCOUNT}\r\nUSR 3 TWN I {ACCOUNT}\r\n".encode()
        self.expect(1863, login)
        self.expect(1864, login+b"USR 4 TWN S fixture-token\r\nSYN 5 0\r\n")
        self.feed(1864,b"SYN 5 1 0 0\r\nCHG 6 NLN 0\r\n")
        self.expect(1864,b"CHG 6 NLN 0\r\n")
        wait_for(lambda:self.r.snapshot().state=="online")
        self.api = Api()
        self.bridge = TelegramBridge(self.r, TelegramBot(TOKEN,BOT,_request=self.api),
                                     self.path/"tg.sqlite", (), identity_book=self.book).start()
        self.addCleanup(self.bridge.close)
        self.book.register(TG,"TG Fixture")
        self.update_id = 0

    def feed(self, port, data):
        self.pairs[port][1].sendall(data)

    def expect(self, port, data):
        server=self.pairs[port][1]
        received=b""
        while len(received)<len(data):
            part=server.recv(len(data)-len(received))
            self.assertTrue(part,received)
            received+=part
        self.assertEqual(received,data)

    def events(self,kind):
        return [e for e in self.r.events().records if e.kind==kind]

    def prepare(self):
        c=self.book.find(TG)
        return self.book.prepare(MSN, contact_id=c.id,revision=c.revision,source_platform="telegram",auto_add=True)

    def tg(self, body):
        self.update_id+=1
        self.api.updates=[update(self.update_id,body,**{"from":{"id":USER,"is_bot":False,"first_name":"TG Fixture"}})]
        return self.bridge.poll_updates()

    def rng(self, port, peer=PEER):
        self.feed(1864,f"RNG 123 8.8.4.4:1865 CKI fixture-rng {peer} Nick\r\n".encode())

    def barrier(self, version):
        # NS stream ordering: a subsequent RL event proves that the
        # previous invitation was processed, without an arbitrary sleep.
        marker=f"marker{version}@example.invalid"
        self.feed(1864,f"ADD 0 RL {version} {marker} Marker\r\n".encode())
        wait_for(lambda:any(e.data==(marker,) for e in self.events("contact_request")))

    def chat(self,port):
        self.rng(port)
        self.expect(port, f"ANS 1 {ACCOUNT} fixture-rng 123\r\n".encode())
        self.feed(port,f"IRO 1 1 1 {PEER} Nick\r\nANS 1 OK\r\n".encode())

    def message(self,port,body):
        payload=text_payload(body)
        self.feed(port,f"MSG {PEER} Nick {len(payload)}\r\n".encode()+payload)

    def fragment(self,port,ident,part,body,*,first=False,content=b"text/plain; charset=UTF-8"):
        payload=chunk(ident,part,body,first=first,content=content).payload
        self.feed(port,f"MSG {PEER} Nick {len(payload)}\r\n".encode()+payload)

    def denied(self):
        self.assertFalse(self.r.actor_granted(ACTOR,*DEST).result(5))
        self.assertEqual(self.r.automatic_bindings().result(5),())
        with self.assertRaises(RuntimeOperationError) as err:
            self.r.send_text(self.ref,PEER,"ordinary").result(5)
        self.assertEqual(err.exception.code,"not_allowed")

    def activate(self):
        token=self.prepare()
        self.assertEqual(self.tg("绑定 "+token),0)
        self.chat(1865)
        self.message(1865,"绑定 "+token)
        self.expect(1864,f"ADD 7 FL {PEER} stranger%40example.invalid\r\n".encode())
        self.denied()
        self.feed(1864,f"ADD 7 FL 10 {PEER} Nick\r\n".encode())
        self.expect(1864,f"ADD 8 AL {PEER} Nick\r\n".encode())
        self.denied()
        self.feed(1864,f"ADD 8 AL 11 {PEER} Nick\r\n".encode())
        wait_for(lambda:self.events("binding_chat_enabled"))
        self.assertEqual(self.r.automatic_bindings().result(5),((ACTOR,*DEST),))
        return token

    def test_complete_messages_and_ack_survive_stalled_tail_then_reopen(self):
        self.sb_first=1865
        self.sb_ports=iter((1868,1867))
        self.activate()
        self.chat(1868)
        wait_for(lambda:self.events("ready"))
        self.assertEqual(self.tg("first outbound"),1)
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("first outbound")
        self.expect(1868,f"MSG 2 A {len(payload)}\r\n".encode()+payload)
        job=self.r.list_jobs(ACTOR).result(5)[0]
        self.assertEqual(job.status,"awaiting_ack")
        def msg(body):
            data=text_payload(body)
            return f"MSG {PEER} Nick {len(data)}\r\n".encode()+data
        # Coalesce valid incoming text, the durable outbound ACK, another
        # message and a trailing partial command on the actual socket.
        self.feed(1868,msg("before acknowledgement")+b"ACK 2\r\n"+
                  msg("after acknowledgement")+b"MSG ")
        wait_for(lambda:self.r.job_status(ACTOR,job.id).result(5).status=="sent")
        wait_for(lambda:len(self.events("message"))==2)
        wait_for(lambda:any(e.data==(PEER,) for e in self.events("closed")))
        self.assertEqual(self.r.snapshot().connection,self.ref)
        self.assertEqual(self.r.snapshot().state,"online")
        self.assertEqual(self.bridge.forward_messages(),2)
        self.assertEqual([p["text"] for method,p in self.api.calls
                          if method=="sendMessage"][-2:],
                         ["before acknowledgement","after acknowledgement"])
        self.assertEqual(self.bridge.dispatch_pending(),0)
        # Reuse the actual MSNP transaction number on a fresh socket.
        self.chat(1867)
        wait_for(lambda:len(self.events("ready"))==2)
        self.assertEqual(self.tg("second outbound"),1)
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("second outbound")
        self.expect(1867,f"MSG 2 A {len(payload)}\r\n".encode()+payload)
        second=self.r.list_jobs(ACTOR).result(5)[0]
        self.assertNotEqual(second.id,job.id)
        self.feed(1867,b"ACK 2\r\n")
        wait_for(lambda:self.r.job_status(ACTOR,second.id).result(5).status=="sent")
        self.assertEqual(self.r.job_status(ACTOR,job.id).result(5).status,"sent")
        self.assertEqual(self.bridge.forward_messages(),0)

    def test_proof_gate_dual_ack_chat_bridge_policy_and_revocation(self):
        token=self.prepare()
        self.rng(1867)
        self.barrier(2)
        self.assertEqual(self.opened,[1863,1864])
        self.assertEqual(self.tg("绑定 "+token),0)
        self.rng(1867,"other@example.invalid")
        self.barrier(3)
        self.assertEqual(self.opened,[1863,1864])
        self.chat(1866)
        self.message(1866,"ordinary stranger message")
        wait_for(lambda:self.events("binding_rejected"))
        self.assertFalse(self.events("message"))
        self.assertFalse(self.events("ready"))
        self.denied()
        # Explicit fresh owner issuance resets the challenge, not the chat.
        token=self.activate()
        self.assertNotIn(token,repr(self.r.events().records))
        self.assertEqual(self.book.find(MSN).display_name,"TG Fixture")
        with self.assertRaises(BindingDenied):
            self.book.redeem(MSN,token)
        self.chat(1868)
        wait_for(lambda:self.events("ready"))
        self.assertEqual(self.tg("I will kill you"),0)
        self.assertEqual(self.tg("hello from Telegram"),1)
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("hello from Telegram")
        self.expect(1868,f"MSG 2 A {len(payload)}\r\n".encode()+payload)
        self.feed(1868,b"ACK 2\r\n")
        self.message(1868,"hello from MSN")
        wait_for(lambda:self.events("message"))
        self.assertEqual(self.bridge.forward_messages(),1)
        self.assertEqual(self.api.calls[-1],("sendMessage",{"chat_id":USER,"text":"hello from MSN"}))
        self.message(1868,"pending before block")
        wait_for(lambda:any(r.status=="pending" for r in self.r.telegram_inbox_history(ACTOR,*DEST).result(5)))
        self.r.change_contact(self.ref,"block",PEER).result(5)
        self.assertEqual(self.bridge.forward_messages(),0)
        self.assertEqual(self.r.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"cancelled")
        self.expect(1864,f"REM 9 AL {PEER}\r\n".encode())
        self.denied()
        self.feed(1864,f"REM 9 AL 12 {PEER}\r\n".encode())
        self.expect(1864,f"ADD 10 BL {PEER} Nick\r\n".encode())
        self.feed(1864,f"ADD 10 BL 13 {PEER} Nick\r\n".encode())
        wait_for(lambda:any(c.account==PEER and c.blocked for c in self.r.contacts(self.ref).result(5)))
        token=self.book.prepare(MSN,auto_add=True)
        self.rng(1867)
        self.barrier(14)
        self.assertEqual(self.opened,[1863,1864,1866,1865,1868])
        self.denied()

    def test_first_telegram_message_after_binding_without_initial_presence(self):
        self.sb_first=1865
        self.sb_ports=iter((1868,1867))
        self.activate()
        c=next(c for c in self.r.contacts(self.ref).result(5) if c.account==PEER)
        self.assertEqual(c.presence,"UNK")
        self.assertTrue(c.in_allow_list)
        self.assertEqual(self.tg("first message after binding"),1)
        job=self.r.pending_jobs(ACTOR).result(5)[0]
        self.assertEqual(self.bridge.dispatch_pending(),0)
        self.expect(1864,b"XFR 9 SB\r\n")
        self.assertEqual(self.r.chat_state(self.ref,PEER).result(5),"opening")
        self.feed(1864,b"XFR 9 SB 8.8.4.4:1865 CKI fixture-sb\r\n")
        self.expect(1868,f"USR 1 {ACCOUNT} fixture-sb\r\n".encode())
        self.feed(1868,f"USR 1 OK {ACCOUNT} Bot\r\n".encode())
        self.expect(1868,f"CAL 2 {PEER}\r\n".encode())
        self.feed(1868,b"CAL 2 RINGING 123\r\n")
        self.assertEqual(self.bridge.dispatch_pending(),0)
        self.assertEqual(self.r.job_status(ACTOR,job.id).result(5).status,"pending")
        self.feed(1868,f"JOI {PEER} Nick\r\n".encode())
        wait_for(lambda:self.events("ready"))
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("first message after binding")
        self.expect(1868,f"MSG 3 A {len(payload)}\r\n".encode()+payload)
        self.feed(1868,b"ACK 3\r\n")
        wait_for(lambda:self.r.job_status(ACTOR,job.id).result(5).status=="sent")
        self.assertEqual(self.bridge.dispatch_pending(),0)
        self.assertEqual(next(c for c in self.r.contacts(self.ref).result(5)
                              if c.account==PEER).presence,"UNK")

    def test_crossed_tg_invitation_preserves_ack_and_unknown_across_chat_reopen(self):
        self.sb_first=1865
        self.sb_ports=iter((1868,1867))
        self.activate()
        self.assertEqual(self.tg("first queued message"),1)
        first=self.r.pending_jobs(ACTOR).result(5)[0]
        self.assertEqual(self.bridge.dispatch_pending(),0)
        self.expect(1864,b"XFR 9 SB\r\n")
        # The other MSN client invites before our NS redirect arrives.
        self.chat(1868)
        self.feed(1864,b"XFR 9 SB 8.8.4.4:1865 CKI unused-ticket\r\n")
        wait_for(lambda:self.events("ready") and self.events("cancelled"))
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("first queued message")
        self.expect(1868,f"MSG 2 A {len(payload)}\r\n".encode()+payload)
        self.rng(1867)
        self.barrier(12)
        self.assertEqual(self.opened,[1863,1864,1865,1868])
        self.assertEqual(self.r.job_status(ACTOR,first.id).result(5).status,"awaiting_ack")
        self.feed(1868,b"ACK 2\r\n")
        wait_for(lambda:self.r.job_status(ACTOR,first.id).result(5).status=="sent")

        self.assertEqual(self.tg("unconfirmed second message"),1)
        second=self.r.pending_jobs(ACTOR).result(5)[0]
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("unconfirmed second message")
        self.expect(1868,f"MSG 3 A {len(payload)}\r\n".encode()+payload)
        self.feed(1868,f"BYE {PEER}\r\n".encode())
        wait_for(lambda:self.r.job_status(ACTOR,second.id).result(5).status=="unknown")
        self.assertEqual(self.bridge.dispatch_pending(),0)

        # A fresh incoming chat starts with the same wire transaction IDs.
        # Old unknown deliveries must never become sent or be replayed.
        self.chat(1867)
        wait_for(lambda:len(self.events("ready"))==2)
        self.assertEqual(self.tg("third message on fresh chat"),1)
        third=self.r.pending_jobs(ACTOR).result(5)[0]
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("third message on fresh chat")
        self.expect(1867,f"MSG 2 A {len(payload)}\r\n".encode()+payload)
        self.feed(1867,b"ACK 2\r\n")
        wait_for(lambda:self.r.job_status(ACTOR,third.id).result(5).status=="sent")
        self.assertEqual(self.tg("fourth message reuses old unknown wire id"),1)
        fourth=self.r.pending_jobs(ACTOR).result(5)[0]
        self.assertEqual(self.bridge.dispatch_pending(),1)
        payload=text_payload("fourth message reuses old unknown wire id")
        self.expect(1867,f"MSG 3 A {len(payload)}\r\n".encode()+payload)
        self.feed(1867,b"ACK 3\r\n")
        wait_for(lambda:self.r.job_status(ACTOR,fourth.id).result(5).status=="sent")
        self.assertEqual(self.r.job_status(ACTOR,first.id).result(5).status,"sent")
        self.assertEqual(self.r.job_status(ACTOR,second.id).result(5).status,"unknown")
        self.assertEqual(self.r.job_status(ACTOR,third.id).result(5).status,"sent")
        deliveries=[e.delivery for e in self.events("sent")+self.events("unknown")]
        self.assertEqual(len(deliveries),4)
        self.assertEqual(len(set(deliveries)),4)
        self.assertEqual(self.bridge.dispatch_pending(),0)
        self.assertEqual(self.r.snapshot().connection,self.ref)

    def test_offline_invite_failure_waits_for_presence_without_resending(self):
        self.sb_first=1865
        self.sb_ports=iter((1868,1867))
        self.activate()
        self.assertEqual(self.tg("pending until peer is online"),1)
        job=self.r.pending_jobs(ACTOR).result(5)[0]
        self.assertEqual(self.bridge.dispatch_pending(),0)
        self.expect(1864,b"XFR 9 SB\r\n")
        self.feed(1864,b"XFR 9 SB 8.8.4.4:1865 CKI fixture-sb\r\n")
        self.expect(1868,f"USR 1 {ACCOUNT} fixture-sb\r\n".encode())
        self.feed(1868,f"USR 1 OK {ACCOUNT} Bot\r\n".encode())
        self.expect(1868,f"CAL 2 {PEER}\r\n".encode())
        self.feed(1868,b"217 2\r\n")
        wait_for(lambda:self.r.chat_state(self.ref,PEER).result(5)=="unavailable")
        self.bridge._open_at.clear()  # prove this is not just the TG retry timer
        for _ in range(3):
            self.assertEqual(self.bridge.dispatch_pending(),0)
            self.assertEqual(self.r.chat_state(self.ref,PEER).result(5),"unavailable")
        self.assertEqual(self.opened,[1863,1864,1865,1868])
        self.assertEqual(self.r.job_status(ACTOR,job.id).result(5).status,"pending")
        self.feed(1864,f"NLN NLN {PEER} Nick 0\r\n".encode())
        wait_for(lambda:self.r.chat_state(self.ref,PEER).result(5)=="idle")
        self.assertEqual(self.bridge.dispatch_pending(),0)
        self.expect(1864,b"XFR 10 SB\r\n")

    def test_partial_ack_failure_never_grants(self):
        self.sb_first=1865
        token=self.prepare()
        self.tg("绑定 "+token)
        self.chat(1865)
        self.message(1865,"绑定 "+token)
        self.expect(1864,f"ADD 7 FL {PEER} stranger%40example.invalid\r\n".encode())
        self.feed(1864,f"ADD 7 FL 2 {PEER} Nick\r\n".encode())
        self.expect(1864,f"ADD 8 AL {PEER} Nick\r\n".encode())
        self.feed(1864,b"ADD 8 AL 3 wrong@example.invalid Wrong\r\n")
        wait_for(lambda:self.r.snapshot().state=="offline")
        self.assertFalse(self.r.actor_granted(ACTOR,*DEST).result(5))
        self.assertFalse(self.events("binding_chat_enabled"))
        self.assertTrue(self.events("binding_add_unknown"))
        self.r.shutdown()
        store=DurableOutbox(self.path/"outbox.sqlite")
        try:self.assertEqual(store.auto_contacts(),())
        finally:store.close()

    def test_segmented_msn_message_reaches_telegram_once_and_only_complete(self):
        self.sb_first=1865
        self.sb_ports=iter((1868,1867))
        self.activate()
        self.chat(1868)
        wait_for(lambda:self.events("ready"))
        ident="{12345678-1234-1234-1234-123456789ABC}"
        # Candidate-style packet size and a UTF-8 boundary split. Neither
        # frame alone is the requested human message.
        body="A"*1201+"你"+"你好，CrossTalk！"*110
        raw=body.encode("utf-8")
        parts=[raw[i:i+1202] for i in range(0,len(raw),1202)]
        self.assertGreater(len(parts),1)
        self.fragment(1868,ident,len(parts),parts[0],first=True)
        # A subsequent ordinary MSG on this same socket is a stream
        # barrier: the first chunk has been handled before the assertion.
        self.message(1868,"ordinary marker")
        wait_for(lambda:any(e.data[-1]=="ordinary marker" for e in self.events("message")))
        self.assertEqual([e.data[-1] for e in self.events("message")],["ordinary marker"])
        self.assertEqual(self.bridge.forward_messages(),1)
        for i in reversed(range(1,len(parts))):
            self.fragment(1868,ident,i,parts[i],content=None if i%2 else b"text/plain; charset=UTF-8")
        wait_for(lambda:any(e.data[-1]==body for e in self.events("message")))
        self.assertEqual(self.bridge.forward_messages(),1)
        for i in range(len(parts)):
            self.fragment(1868,ident,len(parts) if i==0 else i,parts[i],first=i==0)
        self.message(1868,"after duplicate")
        wait_for(lambda:any(e.data[-1]=="after duplicate" for e in self.events("message")))
        self.assertEqual(self.bridge.forward_messages(),1)
        sent=[p["text"] for method,p in self.api.calls if method=="sendMessage"]
        self.assertEqual(sent.count(body),1)
        self.assertEqual(sent[-3:],["ordinary marker",body,"after duplicate"])
        self.assertEqual([e.data[-1] for e in self.events("message")],
                         ["ordinary marker",body,"after duplicate"])

    def test_binding_proof_never_uses_first_fragment_as_complete_command(self):
        token=self.prepare()
        self.assertEqual(self.tg("绑定 "+token),0)
        self.chat(1866)
        ident="{22345678-1234-1234-1234-123456789ABC}"
        # The first piece looks like an exact valid proof by itself; the
        # full logical message is not a valid statement.
        self.fragment(1866,ident,2,("绑定 "+token).encode("utf-8"),first=True)
        self.fragment(1866,ident,1,b" invalid suffix",content=None)
        wait_for(lambda:self.events("binding_rejected"))
        self.denied()
        self.assertFalse(self.events("binding_add_queued"))
        self.assertFalse(self.events("message"))
        # A fresh challenge, correctly split across chunks, is valid only
        # when the entire proof arrives and both FL/AL ACKs are confirmed.
        token=self.prepare()
        self.tg("绑定 "+token)
        self.chat(1865)
        ident="{32345678-1234-1234-1234-123456789ABC}"
        proof=("绑定 "+token).encode("utf-8")
        self.fragment(1865,ident,2,proof[:2],first=True)
        self.fragment(1865,ident,1,proof[2:],content=None)
        self.expect(1864,f"ADD 7 FL {PEER} stranger%40example.invalid\r\n".encode())
        self.denied()
        self.feed(1864,f"ADD 7 FL 2 {PEER} Nick\r\n".encode())
        self.expect(1864,f"ADD 8 AL {PEER} Nick\r\n".encode())
        self.denied()
        self.feed(1864,f"ADD 8 AL 3 {PEER} Nick\r\n".encode())
        wait_for(lambda:self.events("binding_chat_enabled"))
        self.assertTrue(self.r.actor_granted(ACTOR,*DEST).result(5))
        self.assertNotIn(token,repr(self.r.events().records))


class AutoContactStore(unittest.TestCase):
    def test_durable_epoch_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"store.sqlite"
            store=DurableOutbox(path)
            store.activate_auto_contact(*DEST,"a"*32,2,ACTOR)
            store.close()
            store=DurableOutbox(path)
            try:
                self.assertEqual(store.auto_contacts(),((*DEST,"a"*32,2,ACTOR),))
                self.assertTrue(store.granted(ACTOR,*DEST))
                store.configure_telegram_bindings(())
                self.assertTrue(store.granted(ACTOR,*DEST))
                store.revoke(ACTOR,*DEST)
                self.assertFalse(store.granted(ACTOR,*DEST))
                self.assertEqual(store.auto_contacts(),((*DEST,"a"*32,2,None),))
                store.revoke_destination(*DEST)
                self.assertFalse(store.auto_contacts())
            finally:store.close()

    def test_source_confirmation_expiry_reverification_and_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            now=[1000]
            book=IdentityBook(Path(tmp)/"id.sqlite",_clock=lambda:now[0])
            try:
                c=book.register(TG,"TG")
                token=book.prepare(MSN,contact_id=c.id,revision=c.revision,source_platform="telegram",auto_add=True)
                self.assertIsNone(book.pending_msn_offer(*DEST))
                book.redeem(TG,token)
                digest=book.pending_msn_offer(*DEST)
                self.assertIsNotNone(digest)
                self.assertIsNone(book.pending_msn_offer("selfhost",ACCOUNT,PEER))
                with self.assertRaises(BindingDenied):
                    book.redeem(MSN,token,expected_offer="0"*64)
                result=book.redeem(MSN,token,expected_offer=digest)
                self.assertTrue(result.auto_telegram)
                self.assertIsNone(book.pending_msn_offer(*DEST))
                token=book.prepare(MSN,auto_add=True)
                result=book.redeem(MSN,token)
                self.assertTrue(result.auto_add)
                self.assertFalse(result.auto_telegram)
                token=book.prepare(MSN,auto_add=True)
                now[0]+=100000
                self.assertIsNone(book.pending_msn_offer(*DEST))
                with self.assertRaises(BindingDenied):
                    book.redeem(MSN,token)
                token=book.prepare(MSN,auto_add=True)
                book.cancel_msn_offers(*DEST)
                self.assertIsNone(book.pending_msn_offer(*DEST))
                with self.assertRaises(BindingDenied):
                    book.redeem(MSN,token)
            finally:book.close()


if __name__=="__main__":
    unittest.main()
