import json
from contextlib import closing
import sqlite3
import threading
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import Future
from uuid import uuid4
from dataclasses import replace

from telegram_bot import TelegramBot, TelegramError
from telegram_bridge import Binding, TelegramBridge, TelegramLedger, TelegramCursorReview
from client_runtime import ClientRuntime, RuntimeOperationError, EventGap
from connection_manager import ConnectionManager
from msn_client import ContactView
from test_client_runtime import Stub, configs, wait_for, ACCOUNT, PEER

BOT, USER = 12345, 98765
TOKEN = "12345:synthetic-test-token"
DEST = ("crosstalk", ACCOUNT, PEER)
ACTOR = "telegram:12345.98765"


def update(ident, body="hello", user=USER, chat_type="private", **extra):
    msg = {"from":{"id":user,"is_bot":False},"chat":{"id":user,"type":chat_type},"text":body}
    msg.update(extra)
    return {"update_id":ident,"message":msg}


class Api:
    def __init__(self):
        self.updates = []
        self.calls = []
        self.fail = False
        self.webhook_url = ""

    def __call__(self, method, params, timeout):
        self.calls.append((method,params))
        if method == "getMe":
            result = {"id":BOT,"is_bot":True}
        elif method == "getWebhookInfo":
            result = {"url":self.webhook_url}
        elif method == "getUpdates":
            result = self.updates
        elif method == "sendMessage":
            if self.fail:
                raise OSError("synthetic secret failure")
            result = {"message_id":100,"chat":{"id":params["chat_id"],"type":"private"}}
        else:
            raise AssertionError("Unexpected method")
        return 200,json.dumps({"ok": True,"result":result}).encode()


class ConfirmingApi(Api):
    """Model the server deleting updates below each requested offset."""
    def __init__(self):
        super().__init__()
        self.confirmed=[]

    def __call__(self,method,params,timeout):
        if method=="getUpdates":
            self.confirmed.extend(u["update_id"] for u in self.updates
                                  if u["update_id"]<params["offset"])
            self.updates=[u for u in self.updates if u["update_id"]>=params["offset"]]
        return super().__call__(method,params,timeout)


class BotTests(unittest.TestCase):
    def test_requires_identity_and_valid_private_result(self):
        api=Api()
        bot=TelegramBot(TOKEN,BOT,_request=api)
        with self.assertRaises(TelegramError):
            bot.get_updates(0)
        bot.identify()
        self.assertEqual(bot.send_text(USER,"hello"),100)
        self.assertEqual(api.calls[-1],("sendMessage",{"chat_id":USER,"text":"hello"}))
        with self.assertRaises(ValueError):
            bot.send_text(-USER,"hello")
        with self.assertRaises(ValueError):
            TelegramBot(TOKEN,BOT+1)

    def test_webhook_read_only_validated_without_exposing_details(self):
        for result,expected in (({"url":""},False),({"url":"https://example.invalid/secret"},True)):
            api=Api()
            def call(method,params,timeout):
                if method=="getWebhookInfo":
                    return 200,json.dumps({"ok":True,"result":result}).encode()
                return api(method,params,timeout)
            bot=TelegramBot(TOKEN,BOT,_request=call)
            with self.assertRaises(TelegramError):bot.webhook_active()
            bot.identify()
            self.assertIs(bot.webhook_active(),expected)
        for value in (None,{}, {"url":None}):
            bot=TelegramBot(TOKEN,BOT,_request=lambda m,p,t:(200,json.dumps({"ok":True,"result":
                       {"id":BOT,"is_bot":True} if m=="getMe" else value}).encode()))
            bot.identify()
            with self.assertRaises(TelegramError):bot.webhook_active()

    def test_only_matching_structured_send_error_is_a_definite_rejection(self):
        for status,raw,definite in (
            (400,b'{"ok":false,"error_code":400,"description":"private details"}',True),
            (403,b'{"ok":false,"error_code":403}',True),
            (400,b'{"ok":false,"error_code":403}',False),
            (403,b'{"ok":false}',False),
            (403,b'{"ok":false,"error_code":true}',False),
            (400,b'<html>gateway failure</html>',False),
            (401,b'{"ok":false,"error_code":401}',False),
            (429,b'{"ok":false,"error_code":429}',False),
        ):
            with self.subTest(status=status,raw=raw):
                api=Api()
                bot=TelegramBot(TOKEN,BOT,_request=api)
                bot.identify()
                with patch.object(bot,"_request",return_value=(status,raw)):
                    with self.assertRaises(TelegramError) as send:
                        bot.send_text(USER,"fixture")
                    self.assertIs(send.exception.send_rejected,definite)
                    self.assertNotIn("private details",str(send.exception))
                    with self.assertRaises(TelegramError) as read:
                        bot.get_updates(0)
                    self.assertFalse(read.exception.send_rejected)

    def test_bad_updates_never_advance(self):
        api=Api()
        bot=TelegramBot(TOKEN,BOT,_request=api)
        bot.identify()
        for updates in ([{"update_id":True}], [{"update_id":1},{"update_id":1}], [{}]):
            api.updates=updates
            with self.assertRaises(TelegramError):
                bot.get_updates(0)

    def test_tls_hostname_and_redirect_not_followed(self):
        import ssl
        with patch("telegram_bot.http.client.HTTPSConnection") as conn:
            response=conn.return_value.getresponse.return_value
            response.status=302
            response.read.return_value=b'{"ok":true,"result":{"id":12345,"is_bot":true}}'
            with self.assertRaises(TelegramError):
                TelegramBot(TOKEN,BOT).identify()
            conn.assert_called_once()
            self.assertEqual(conn.call_args.args,("api.telegram.org",443))
            context=conn.call_args.kwargs["context"]
            self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            conn.return_value.close.assert_called_once()

    def test_http_recovery_classification_and_cooldown(self):
        cases=[
            (503,b"<html>temporary</html>",503,True,0),
            (429,b'{"ok":false,"parameters":{"retry_after":120}}',429,True,120),
            (429,b"not json",429,True,5),
            (429,b'{"ok":false,"parameters":{"retry_after":true}}',429,True,5),
            (409,b'{"ok":false}',409,False,0),
            (401,b'{"ok":false}',401,False,0),
            (403,b'{"ok":false}',403,False,0),
            (403,b"<html>proxy error</html>",0,False,0),
            (200,b"invalid",0,False,0),
            (200,b'{"ok":false}',0,False,0),
            (302,b'{"ok":false}',302,False,0),
        ]
        for status,raw,code,retryable,delay in cases:
            with self.subTest(status=status,raw=raw):
                bot=TelegramBot(TOKEN,BOT,_request=lambda *args:(status,raw))
                with self.assertRaises(TelegramError) as ctx:
                    bot.identify()
                self.assertEqual((ctx.exception.code,ctx.exception.retryable,ctx.exception.retry_after),
                                 (code,retryable,delay))

    def test_tls_error_is_permanent_and_failed_identity_invalidates_bot(self):
        import ssl
        api=Api()
        bot=TelegramBot(TOKEN,BOT,_request=api)
        bot.identify()
        with patch.object(bot,"_request",side_effect=ssl.SSLCertVerificationError(TOKEN)):
            with self.assertRaises(TelegramError) as ctx:
                bot.identify()
        self.assertFalse(ctx.exception.retryable)
        self.assertNotIn(TOKEN,str(ctx.exception))
        calls=len(api.calls)
        with self.assertRaises(TelegramError):
            bot.send_text(USER,"not authorized")
        self.assertEqual(len(api.calls),calls)

    def test_transport_exception_does_not_expose_token(self):
        def failure(*a):
            raise OSError(TOKEN)
        with self.assertRaises(TelegramError) as ctx:
            TelegramBot(TOKEN,BOT,_request=failure).identify()
        self.assertNotIn(TOKEN,str(ctx.exception))
        self.assertTrue(ctx.exception.retryable)


class BridgeClient(Stub):
    def __init__(self,*a,**kw):
        super().__init__(*a,**kw)
        self.ready=False
        self.roster_fixture={PEER:ContactView(PEER,"Nick","NLN",True,True,in_allow_list=True)}
    def contacts(self):
        self.check()
        return tuple(replace(c,allowed=c.account in self.allowed,
                             eligible=c.in_contacts and not c.blocked and c.account in self.allowed)
                     for c in self.roster_fixture.values())
    def change_contact(self,action,peer):
        self.check()
        if not self.online or peer==self.account:
            raise PermissionError()
        c=self.roster_fixture.get(peer,ContactView(peer,peer,"FLN",False,False,False))
        ident=uuid4().hex
        if action=="add" and not c.blocked:
            self.roster_fixture[peer]=replace(c,in_contacts=True,in_allow_list=True,
                                               presence=c.presence if c.in_contacts else "UNK")
        elif action=="block" and peer in self.roster_fixture:
            self.roster_fixture[peer]=replace(c,blocked=True,in_allow_list=False)
        elif action=="unblock" and c.blocked:
            self.roster_fixture[peer]=replace(c,blocked=False,in_allow_list=c.in_contacts)
        elif action=="remove":
            if c.blocked:self.roster_fixture[peer]=replace(c,in_contacts=False,in_allow_list=False)
            else:self.roster_fixture.pop(peer,None)
        else:
            raise PermissionError()
        self.calls.append(("contact",action,peer))
        return ident,[("contact_pending",peer,action,ident),("contact_changed",peer,action,ident)]
    def contact_changes_idle(self):
        self.check()
        return True
    def can_send(self,peer):
        c=self.roster_fixture.get(peer)
        return bool(c and c.in_contacts and not c.blocked and super().can_send(peer))
    def chat_state(self,peer):
        self.check()
        c=self.roster_fixture.get(peer)
        if (peer not in self.allowed or c is None or not c.in_contacts or c.blocked or
                c.changing or c.presence in ("FLN","HDN")):
            return "unavailable"
        return "ready" if self.ready else "idle"
    def open_chat(self,peer):
        super().open_chat(peer)
        self.ready=True


class BridgeTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path=Path(folder.name)/"telegram.sqlite"
        self.clients=[]
        self.runtime=self.new_runtime()
        self.api=Api()
        self.binding=Binding(USER,*DEST,receive=True)

    def new_runtime(self):
        primary,backup=configs()
        def factory(*a,**kw):
            c=BridgeClient(*a,**kw)
            self.clients.append(c)
            return c
        runtime=ClientRuntime(primary,backup,outbox_path=self.path.parent/"outbox.sqlite",
                    _manager_factory=lambda p,b:ConnectionManager(p,b,_client_factory=factory)).start()
        self.addCleanup(runtime.shutdown)
        wait_for(lambda:runtime.snapshot().state=="offline")
        return runtime

    def bridge(self,bindings=None):
        bridge=TelegramBridge(self.runtime,TelegramBot(TOKEN,BOT,_request=self.api),
                              self.path,[self.binding] if bindings is None else bindings)
        self.addCleanup(bridge.close)
        return bridge.start()

    def grant(self):
        self.runtime.grant_actor(ACTOR,*DEST).result(5)

    def online(self):
        ref=self.runtime.connect("crosstalk",password="fixture",allow_legacy_tcp=True).result(5)
        wait_for(lambda:self.runtime.snapshot().state=="online")
        return ref

    def test_pending_dispatch_rotates_bounded_batches(self):
        bindings=[Binding(USER+i,"crosstalk",DEST[1],f"peer{i:02d}@example.invalid")
                  for i in range(35)]
        for b in bindings:
            actor=b.actor(BOT)
            self.runtime.grant_actor(actor,*b.destination).result(5)
            self.runtime.enqueue_job(actor,*b.destination,"fixture","hello").result(5)
        bridge=self.bridge(bindings)
        self.online()
        visited=[]
        def waiting(ref,peer):
            visited.append(peer)
            future=Future()
            future.set_result("waiting")
            return future
        with patch.object(self.runtime,"chat_state",side_effect=waiting), \
             patch.object(self.runtime,"pending_telegram_jobs",wraps=self.runtime.pending_telegram_jobs) as query:
            self.assertEqual(bridge.dispatch_pending(),0)
            self.assertEqual(len(visited),32)
            self.assertEqual(bridge.dispatch_pending(),0)
            self.assertEqual(query.call_count,2)
        peers=[b.peer for b in bindings]
        self.assertEqual(visited,peers[:32]+peers[32:]+peers[:29])
        # A small queue also changes starting point after every full pass.
        for b in bindings[2:]:
            actor=b.actor(BOT)
            job=self.runtime.pending_jobs(actor).result(5)[0]
            self.runtime.cancel_job(actor,job.id).result(5)
        visited.clear()
        with patch.object(self.runtime,"chat_state",side_effect=waiting):
            bridge.dispatch_pending()
            bridge.dispatch_pending()
        self.assertEqual(visited,peers[:2]+list(reversed(peers[:2])))

    def test_cycle_shortens_poll_after_progress_and_restores_idle_timeout(self):
        self.grant()
        bridge=self.bridge()
        self.online()
        self.api.updates=[update(1)]
        bridge.cycle() # Accept and open.
        self.assertTrue(bridge._fast_poll)
        bridge.cycle() # Submit.
        self.assertTrue(bridge._fast_poll)
        bridge.cycle() # No more actionable work.
        self.assertFalse(bridge._fast_poll)
        bridge.cycle()
        self.assertEqual([params["timeout"] for method,params in self.api.calls
                          if method=="getUpdates"],[5,1,1,5])

    def test_authorized_updates_dedup_and_actual_runtime_dispatch(self):
        self.grant()
        b=self.bridge()
        self.api.updates=[update(1)]
        self.assertEqual(b.poll_updates(),1)
        self.assertEqual(b.ledger.offset(),2)
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)
        self.assertFalse(self.clients)
        self.online()
        b.dispatch_pending() # opens chat
        b.dispatch_pending() # sends via durable job
        wait_for(lambda:self.runtime.list_jobs(ACTOR).result(5)[0].status=="sent")
        b.dispatch_pending()
        self.assertEqual([x for x in self.clients[0].calls if x[0]=="send"],[("send",PEER)])
        b.close()
        b=self.bridge()
        self.assertEqual(b.ledger.offset(),2)
        self.assertEqual(b.poll_updates(),0)

    def test_expired_tg_queue_never_invites_or_sends_and_status_is_explicit(self):
        self.grant()
        b=self.bridge()
        self.api.updates=[update(1,"stale message")]
        self.assertEqual(b.poll_updates(),1)
        old=self.runtime.pending_jobs(ACTOR).result(5)[0]
        self.online()
        with patch("outbox.TELEGRAM_OUTBOUND_TTL",0):
            self.assertEqual(b.dispatch_pending(),0)
            self.assertEqual(self.runtime.job_status(ACTOR,old.id).result(5).rejection,"expired")
            self.api.updates=[update(2,"/status")]
            self.assertEqual(b.poll_updates(),0)
            self.assertIn("待发送已过期（未发送）",self.api.calls[-1][1]["text"])
            self.assertFalse(any(c[0] in ("open","send") for c in self.clients[0].calls))
        self.api.updates=[update(3,"fresh message")]
        self.assertEqual(b.poll_updates(),1)
        b.dispatch_pending()
        b.dispatch_pending()
        wait_for(lambda:self.runtime.list_jobs(ACTOR).result(5)[0].status=="sent")
        self.assertEqual(self.runtime.job_status(ACTOR,old.id).result(5).rejection,"expired")
        self.assertEqual([c for c in self.clients[0].calls if c[0]=="send"],[("send",PEER)])

    def test_denied_group_bot_command_and_spoofed_chat(self):
        self.grant()
        b=self.bridge()
        self.api.updates=[update(1,user=USER+1),update(2,chat_type="group"),
                          update(3,**{"from":{"id":USER,"is_bot":True}}),update(4,body="/start"),
                          update(5,**{"chat":{"id":USER+1,"type":"private"}}),
                          update(6,body="x"*1500),update(7,sender_chat={"id":USER})]
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(b.ledger.offset(),8)
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5),())

    def test_no_grant_and_revocation(self):
        b=self.bridge()
        self.api.updates=[update(1)]
        self.assertEqual(b.poll_updates(),0)
        self.grant()
        self.api.updates=[update(2)]
        self.assertEqual(b.poll_updates(),1)
        self.runtime.revoke_actor(ACTOR,*DEST).result(5)
        self.online()
        b.dispatch_pending()
        self.assertFalse(any(c[0]=="send" for c in self.clients[0].calls))
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5)[0].status,"cancelled")

    def test_transient_enqueue_failure_does_not_ack_update(self):
        self.grant()
        b=self.bridge()
        self.api.updates=[update(1)]
        with patch.object(self.runtime,"enqueue_job",side_effect=RuntimeOperationError("runtime_busy")):
            with self.assertRaises(RuntimeOperationError):
                b.poll_updates()
        self.assertEqual(b.ledger.offset(),0)
        self.assertEqual(b.poll_updates(),1)

    def test_supervised_local_queue_saturation_retries_uncommitted_update(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1)]
        original=self.runtime.enqueue_job
        attempts=[]
        def busy_once(*a,**kw):
            attempts.append(b.ledger.offset())
            if len(attempts)==1:
                raise RuntimeOperationError("runtime_busy")
            return original(*a,**kw)
        class Stop:
            def __init__(self): self.waits=[]
            def is_set(self): return len(self.waits)>=2
            def wait(self,delay):
                self.waits.append(delay)
                return self.is_set()
        stop=Stop()
        states=[]
        with patch.object(self.runtime,"enqueue_job",side_effect=busy_once):
            b.run(stop,on_state=states.append)
        self.assertEqual(attempts,[0,0])
        self.assertEqual(b.ledger.offset(),2)
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)
        self.assertEqual(states,["recovering","running"])
        self.assertEqual(stop.waits,[1,0.25])
        self.assertEqual(sum(m=="getMe" for m,_ in self.api.calls),1)

    def test_queue_full_after_http_accept_only_retries_local_result(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("accepted once")
        self.emit("second delivery")
        original=self.runtime.finish_telegram_inbox
        attempts=[]
        def busy_once(ident,status):
            attempts.append((ident,status))
            if len(attempts)==1:
                raise RuntimeOperationError("runtime_busy")
            return original(ident,status)
        class Stop:
            def __init__(self): self.waits=[]
            def is_set(self): return len(self.waits)>=2
            def wait(self,delay):
                self.waits.append(delay)
                return self.is_set()
        stop=Stop()
        states=[]
        with patch.object(self.runtime,"finish_telegram_inbox",side_effect=busy_once):
            b.run(stop,on_state=states.append)
        self.assertEqual(attempts[0],attempts[1])
        self.assertEqual([s for _,s in attempts],["sent","sent","sent"])
        self.assertIsNone(b._pending_inbox_result)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         ["accepted once","second delivery"])
        self.assertEqual([j.status for j in self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)],
                         ["sent","sent"])
        self.assertEqual(states,["recovering","running"])
        self.assertEqual(stop.waits,[1,0.25])
        self.assertEqual(sum(m=="getMe" for m,_ in self.api.calls),1)

    def test_busy_result_commit_preserves_telegram_retry_after_and_never_resends(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("ambiguous send")
        self.emit("next send")
        original_finish=self.runtime.finish_telegram_inbox
        original_send=b.bot.send_text
        attempts=[]; sent=[]
        def busy_once(ident,status):
            attempts.append((ident,status))
            if len(attempts)==1:
                raise RuntimeOperationError("runtime_busy")
            return original_finish(ident,status)
        def send_once(user,body):
            sent.append(body)
            if len(sent)==1:
                raise TelegramError(429,retry_after=73)
            return original_send(user,body)
        class Stop:
            def __init__(self): self.waits=[]
            def is_set(self): return len(self.waits)>=2
            def wait(self,delay):
                self.waits.append(delay)
                return self.is_set()
        stop=Stop()
        with patch.object(self.runtime,"finish_telegram_inbox",side_effect=busy_once), \
             patch.object(b.bot,"send_text",side_effect=send_once):
            b.run(stop)
        self.assertEqual(stop.waits,[73,0.25])
        self.assertEqual(attempts[0],attempts[1])
        self.assertEqual([s for _,s in attempts],["unknown","unknown","sent"])
        self.assertEqual(sent,["ambiguous send","next send"])
        self.assertEqual([j.status for j in self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)],
                         ["sent","unknown"])
        self.assertEqual(sum(m=="getMe" for m,_ in self.api.calls),2)

    def test_local_busy_open_and_new_connection_do_not_inherit_invite_cooldown(self):
        self.grant(); b=self.bridge(); ref=self.online()
        self.api.updates=[update(1)]
        self.assertEqual(b.poll_updates(),1)
        with patch.object(self.runtime,"open_job_chat",side_effect=RuntimeOperationError("runtime_busy")):
            with self.assertRaises(RuntimeOperationError):
                b.dispatch_pending()
        self.assertNotIn(DEST,b._open_at)
        self.assertEqual(b.dispatch_pending(),0)
        self.assertIn(("open",PEER),self.clients[-1].calls)
        self.assertIn(DEST,b._open_at)
        self.runtime.disconnect(ref).result(5)
        self.online()
        self.assertEqual(b.dispatch_pending(),0)
        self.assertIn(("open",PEER),self.clients[-1].calls)
        self.assertEqual(b.dispatch_pending(),1)
        wait_for(lambda:self.runtime.list_jobs(ACTOR).result(5)[0].status=="sent")

    def test_unrelated_local_failure_does_not_enter_recovery(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1)]
        stop=threading.Event()
        with patch.object(self.runtime,"enqueue_job",side_effect=RuntimeOperationError("runtime_closed")):
            with self.assertRaises(RuntimeOperationError) as err:
                b.run(stop)
        self.assertEqual(err.exception.code,"runtime_closed")
        self.assertEqual(b.ledger.offset(),0)

    def emit(self,body):
        self.clients[-1].events=[("message",PEER,"Nickname",body)]
        wait_for(lambda:any(e.kind=="message" and e.data[-1]==body for e in self.runtime.events().records))

    def test_msn_to_telegram_only_authorized_private_binding(self):
        self.grant()
        b=self.bridge()
        self.online()
        self.emit("incoming")
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual([p for m,p in self.api.calls if m=="sendMessage"],
                         [{"chat_id":USER,"text":"incoming"}])
        self.runtime.revoke_actor(ACTOR,*DEST).result(5)
        self.emit("revoked")
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual(len([m for m,p in self.api.calls if m=="sendMessage"]),1)

    def test_grant_never_exposes_pregrant_or_previous_epoch_messages(self):
        b=self.bridge(); self.online()
        self.emit("before authorization")
        self.grant()
        self.assertEqual(b.forward_messages(),0)
        self.emit("old grant epoch")
        self.runtime.revoke_actor(ACTOR,*DEST).result(5)
        self.grant()
        self.assertEqual(b.forward_messages(),0)
        self.emit("allowed new message")
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],["allowed new message"])

    def test_disconnect_between_worker_commands_is_not_a_fatal_error(self):
        self.grant(); b=self.bridge(); ref=self.online()
        self.api.updates=[update(1)]
        b.poll_updates()
        def disconnected(*args):
            self.runtime.disconnect(ref).result(5)
            f=Future(); f.set_exception(RuntimeOperationError("not_allowed")); return f
        with patch.object(self.runtime,"chat_state",side_effect=disconnected):
            self.assertEqual(b.dispatch_pending(),0)
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5)[0].status,"pending")
        ref=self.online()
        self.emit("disconnect while forwarding")
        original=self.runtime.pending_telegram_inbox
        def pending_then_disconnect(*args,**kwargs):
            f=original(*args,**kwargs)
            f.result(5)
            self.runtime.disconnect(ref).result(5)
            return f
        with patch.object(self.runtime,"pending_telegram_inbox",side_effect=pending_then_disconnect):
            self.assertEqual(b.forward_messages(),0)
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"pending")
        self.online()
        self.emit("new connection")
        self.assertEqual(b.forward_messages(),2)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         ["disconnect while forwarding","new connection"])

    def test_oversized_incoming_text_does_not_stop_bridge(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("x"*4097)
        self.emit("😀"*2049)
        self.emit("ordinary")
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],["ordinary"])

    def test_receive_requires_separate_binding_optin(self):
        self.grant(); b=self.bridge([Binding(USER,*DEST,receive=False)]); self.online()
        self.emit("incoming")
        self.assertEqual(b.forward_messages(),0)
        self.assertFalse(any(m=="sendMessage" for m,p in self.api.calls))

    def test_start_does_not_forward_previous_history(self):
        self.grant(); self.online()
        self.emit("old history")
        b=self.bridge()
        self.assertEqual(b.forward_messages(),0)
        self.emit("new message")
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],["new message"])

    def test_web_event_gap_does_not_lose_durable_message(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("durable despite event gap")
        with patch.object(self.runtime,"events",side_effect=EventGap(10,20)):
            self.assertEqual(b.forward_messages(),1)
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         ["durable despite event gap"])

    def test_pending_survives_runtime_restart(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("before restart")
        b.close()
        self.emit("worker offline")
        self.runtime.shutdown()
        self.runtime=self.new_runtime()
        b=self.bridge()
        self.assertEqual(b.forward_messages(),0)
        self.online()
        self.assertEqual(b.forward_messages(),2)
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         ["before restart","worker offline"])
        self.assertEqual([r.status for r in self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)],
                         ["sent","sent"])

    def test_receive_optout_cancels_pending_not_replayed_on_optin(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("opt out pending")
        b.close()
        b=self.bridge([Binding(USER,*DEST,receive=False)])
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"cancelled")
        self.emit("during opt out")
        b.close()
        b=self.bridge()
        self.assertEqual(b.forward_messages(),0)
        self.emit("after opt in")
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],["after opt in"])

    def test_pending_is_cancelled_when_roster_blocks_peer(self):
        self.grant(); b=self.bridge(); ref=self.online()
        self.emit("before block")
        self.runtime.change_contact(ref,"block",PEER).result(5)
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"cancelled")
        self.runtime.change_contact(ref,"unblock",PEER).result(5)
        self.assertEqual(b.forward_messages(),0)

    def test_missing_roster_after_reconnect_cancels_pending(self):
        self.grant(); b=self.bridge(); ref=self.online()
        self.emit("before roster loss")
        self.runtime.disconnect(ref).result(5)
        new=self.online()
        self.clients[-1].roster_fixture.clear()
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"cancelled")

    def test_ambiguous_telegram_send_never_repeated(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("unconfirmed")
        self.api.fail=True
        with self.assertRaises(TelegramError):
            b.forward_messages()
        self.api.fail=False
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"unknown")
        self.assertEqual(len([m for m,p in self.api.calls if m=="sendMessage"]),1)

    def test_cursor_crash_window_receives_same_update_without_duplicate_job(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1)]
        with patch.object(b.ledger,"advance",side_effect=OSError("fixture disk error")):
            with self.assertRaises(OSError):
                b.poll_updates()
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)
        self.assertEqual(b.ledger.offset(),0)
        b.poll_updates()
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)

    def test_status_reports_scoped_live_route_and_queue_counts(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1,"private message")]
        self.assertEqual(b.poll_updates(),1)
        self.runtime.enqueue_job(ACTOR,*DEST,"opaque-private-request","another").result(5)
        # Historical/current jobs in another route for this same actor can
        # never hide the active route's last five records or inflate counts.
        other=("selfhost","backup@example.invalid",PEER)
        self.runtime.grant_actor(ACTOR,*other).result(5)
        for i in range(51):
            self.runtime.enqueue_job(ACTOR,*other,f"other-{i}","other message").result(5)
        status=b._command(USER,"/status")
        self.assertIn("MSN 未连接",status)
        self.assertIn("2 条待发送",status)
        self.assertIn("1：待发送",status)
        for secret in (PEER,ACCOUNT,"backup@example.invalid","private message",
                       "opaque-private-request","other-50","51 条待发送"):
            self.assertNotIn(secret,status)
        backup=self.runtime.connect("selfhost",password="fixture",allow_legacy_tcp=True).result(5)
        wait_for(lambda:self.runtime.snapshot().state=="online")
        self.assertIn("不是本绑定",b._command(USER,"/status"))
        self.runtime.disconnect(backup).result(5)
        self.online()
        self.assertIn("等待建立私聊",b._command(USER,"/status"))
        self.emit("waiting incoming")
        self.assertIn("MSN → TG：1 条待发送",b._command(USER,"/status"))
        c=self.clients[-1]
        contact=c.roster_fixture[PEER]
        c.roster_fixture[PEER]=replace(contact,presence="FLN")
        self.assertIn("联系人离线或隐身",b._command(USER,"/status"))
        c.roster_fixture[PEER]=replace(contact,changing=True)
        self.assertIn("正在修改联系人",b._command(USER,"/status"))
        c.roster_fixture[PEER]=replace(contact,blocked=True)
        self.assertIn("联系人已屏蔽",b._command(USER,"/status"))
        c.roster_fixture.clear()
        self.assertIn("联系人不在好友列表",b._command(USER,"/status"))
        c.roster_fixture[PEER]=contact
        b.dispatch_pending()
        self.assertIn("私聊已就绪",b._command(USER,"/status"))

    def test_send_only_binding_is_revoked_on_explicit_allowlist_removal(self):
        self.grant()
        b=self.bridge([Binding(USER,*DEST,receive=False)])
        ref=self.online()
        self.api.updates=[update(1,"must not revive")]
        self.assertEqual(b.poll_updates(),1)
        job=self.runtime.list_jobs(ACTOR).result(5)[0]
        self.assertIn("未启用收件",b._command(USER,"/status"))
        self.runtime.set_allowed_peers(ref,[]).result(5)
        self.assertFalse(self.runtime.actor_granted(ACTOR,*DEST).result(5))
        self.assertEqual(self.runtime.job_status(ACTOR,job.id).result(5).status,"cancelled")
        self.runtime.set_allowed_peers(ref,[PEER]).result(5)
        self.assertEqual(b.dispatch_pending(),0)
        self.assertFalse(self.runtime.actor_granted(ACTOR,*DEST).result(5))
        self.assertIn("授权未启用",b._command(USER,"/status"))
        self.api.updates=[update(2,"still unauthorized")]
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)
        self.assertFalse(any(c[0] in ("open","send") for c in self.clients[-1].calls))

    def test_private_commands_status_and_stop_no_cross_user_disclosure(self):
        self.grant()
        b=self.bridge()
        self.api.updates=[update(1,"/id",user=USER+1),update(2,"queued")]
        self.assertEqual(b.poll_updates(),1)
        self.assertIn(str(USER+1),self.api.calls[-1][1]["text"])
        self.api.updates=[update(3,"/status")]
        self.assertEqual(b.poll_updates(),0)
        response=self.api.calls[-1][1]["text"]
        self.assertIn("待发送",response)
        self.assertNotIn("queued",response)
        self.assertNotIn(PEER,response)
        self.api.updates=[update(4,"/stop",user=USER+1),update(5,"/stop")]
        self.assertEqual(b.poll_updates(),0)
        self.assertFalse(self.runtime.actor_granted(ACTOR,*DEST).result(5))
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5)[0].status,"cancelled")
        self.assertEqual(b.ledger.offset(),6)

    def test_policy_feedback_only_for_bound_private_sender(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1,"I will kill you",user=USER+1),update(2,"I will kill you")]
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5),())
        notices=[p for m,p in self.api.calls if m=="sendMessage"]
        self.assertEqual(len(notices),1)
        self.assertEqual(notices[0]["chat_id"],USER)
        self.assertIn("未发送",notices[0]["text"])
        self.assertNotIn("kill",notices[0]["text"])

    def test_blocked_telegram_recipient_does_not_kill_bridge(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("rejected delivery")
        with patch.object(b.bot,"send_text",side_effect=TelegramError(403,send_rejected=True)):
            self.assertEqual(b.forward_messages(),0)
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"rejected")
        self.emit("next message")
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual(b.forward_messages(),0)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],["next message"])

    def test_definite_bad_request_is_local_and_other_route_is_delivered(self):
        self.grant()
        other_peer="another@example.invalid"
        other=Binding(USER+1,DEST[0],DEST[1],other_peer,receive=True)
        other_actor=other.actor(BOT)
        self.runtime.grant_actor(other_actor,*other.destination).result(5)
        b=self.bridge([self.binding,other])
        ref=self.online()
        self.clients[-1].roster_fixture[other_peer]=ContactView(
            other_peer,"Another","NLN",True,True,in_allow_list=True)
        self.runtime.set_allowed_peers(ref,[PEER,other_peer]).result(5)
        self.emit("rejected delivery")
        self.clients[-1].events=[("message",other_peer,"Another","other route")]
        wait_for(lambda:bool(self.runtime.telegram_inbox_history(other_actor,*other.destination).result(5)))
        self.emit("next message")
        original=b.bot._request

        def request(method,params,timeout):
            if method=="sendMessage" and params["text"]=="rejected delivery":
                self.api.calls.append((method,params))
                return 400,b'{"ok":false,"error_code":400,"description":"private detail"}'
            return original(method,params,timeout)

        with patch.object(b.bot,"_request",side_effect=request):
            self.assertEqual(b.forward_messages(),2)
            self.assertEqual(b.forward_messages(),0)
        self.assertEqual([r.status for r in self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)],
                         ["sent","rejected"])
        self.assertEqual([r.status for r in self.runtime.telegram_inbox_history(other_actor,*other.destination).result(5)],
                         ["sent"])
        self.assertEqual([(p["chat_id"],p["text"]) for m,p in self.api.calls if m=="sendMessage"],
                         [(USER,"rejected delivery"),(USER+1,"other route"),(USER,"next message")])
        self.assertEqual(self.runtime.snapshot().connection,ref)

    def test_rejected_control_reply_does_not_block_next_update(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1,"/id",user=USER+1),update(2,"ordinary text")]
        original=b.bot._request
        def request(method,params,timeout):
            if method=="sendMessage":
                self.api.calls.append((method,params))
                return 400,b'{"ok":false,"error_code":400}'
            return original(method,params,timeout)
        with patch.object(b.bot,"_request",side_effect=request):
            self.assertEqual(b.poll_updates(),1)
        self.assertEqual(b.ledger.offset(),3)
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)

    def test_malformed_send_error_stops_worker_without_replay(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("ambiguous reply")
        self.emit("later pending")
        with patch.object(b.bot,"_request",return_value=(400,b'{"ok":false}')):
            with self.assertRaises(TelegramError):
                b.forward_messages()
        self.assertEqual([r.status for r in self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)],
                         ["pending","unknown"])
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],["later pending"])

    def test_poll_retry_read_only_and_stop(self):
        self.grant(); b=self.bridge()
        with patch.object(b.bot,"get_updates",side_effect=[TelegramError(429,2),TelegramError(503),[update(1)]]),             patch("telegram_bridge.time.sleep") as sleep:
            self.assertEqual(b.poll_updates(),1)
            self.assertEqual([c.args[0] for c in sleep.call_args_list],[2,2])
        self.assertEqual(b.ledger.offset(),2)
        with patch.object(b.bot,"get_updates",side_effect=TelegramError(409)) as call:
            with self.assertRaises(TelegramError):
                b.poll_updates()
            self.assertEqual(call.call_count,1)
        stop=threading.Event(); stop.set()
        with patch.object(b.bot,"get_updates",side_effect=TelegramError(503)) as call:
            self.assertEqual(b.poll_updates(stop),0)
            self.assertEqual(call.call_count,0)
        self.assertEqual(b.ledger.offset(),2)

    def test_supervised_startup_and_backoff_cap_honor_rate_limit(self):
        self.grant()
        b=TelegramBridge(self.runtime,TelegramBot(TOKEN,BOT,_request=self.api),self.path,[self.binding])
        self.addCleanup(b.close)
        # Synthetic stop records delays rather than making the suite sleep.
        class Stop:
            def __init__(self): self.waits=[]
            def is_set(self): return len(self.waits)>=10
            def wait(self,delay):
                self.waits.append(delay)
                return self.is_set()
        stop=Stop()
        states=[]
        fail=[TelegramError(503)]*8+[TelegramError(429,120)]
        with patch.object(b.bot,"identify",side_effect=fail+[BOT]) as identify, \
                patch.object(b.bot,"webhook_active",return_value=False) as webhook, \
                patch.object(b.bot,"get_updates",return_value=[]) as poll:
            b.run(stop,on_state=states.append)
        self.assertEqual(stop.waits,[1,2,4,8,16,32,60,60,120,0.25])
        self.assertEqual(states,["recovering"]*9+["running"])
        self.assertEqual(identify.call_count,10)
        self.assertEqual(webhook.call_count,1)
        self.assertEqual(poll.call_count,1)
        self.assertTrue(b.started)
        self.assertEqual(b.ledger.offset(),0)

    def test_recovery_never_repeats_an_ambiguous_msn_to_tg_send(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("ambiguous first")
        self.emit("pending second")
        self.api.fail=True
        states=[]
        api=self.api
        class Stop:
            def __init__(self): self.waits=[]
            def is_set(self): return len(self.waits)>=2
            def wait(self,delay):
                self.waits.append(delay)
                api.fail=False
                return self.is_set()
        stop=Stop()
        b.run(stop,on_state=states.append)
        self.assertEqual(stop.waits,[1,0.25])
        self.assertEqual(states,["recovering","running"])
        self.assertEqual([p["text"] for m,p in api.calls if m=="sendMessage"],
                         ["ambiguous first","pending second"])
        self.assertEqual([r.status for r in self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)],
                         ["sent","unknown"])
        self.assertEqual(len([m for m,p in api.calls if m=="getMe"]),2)
        self.assertEqual(b.forward_messages(),0)

    def test_recovery_does_not_repeat_committed_control_reply(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1,"/id"),update(2,"later update")]
        self.api.fail=True
        api=self.api
        class Stop:
            def __init__(self): self.waits=[]
            def is_set(self): return len(self.waits)>=2
            def wait(self,delay):
                self.waits.append(delay)
                api.fail=False
                return self.is_set()
        stop=Stop()
        b.run(stop)
        self.assertEqual(b.ledger.offset(),3)
        self.assertEqual(len([m for m,p in api.calls if m=="sendMessage"]),1)
        self.assertEqual([j.request_id for j in self.runtime.list_jobs(ACTOR).result(5)],["tg:12345:2"])

    def test_poll_revocation_precedes_pending_dispatch(self):
        self.grant(); b=self.bridge(); self.online()
        self.emit("pending MSN text")
        self.api.updates=[update(1,"pending TG text")]
        b.poll_updates()
        self.api.updates=[update(2,"/stop")]
        b.cycle()
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5)[0].status,"cancelled")
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"cancelled")
        self.assertFalse(any(c[0]=="send" for c in self.clients[-1].calls))
        messages=[p["text"] for m,p in self.api.calls if m=="sendMessage"]
        self.assertEqual(len(messages),1)
        self.assertIn("已撤销",messages[0])

    def test_supervised_fatal_error_does_not_retry_and_preserves_offset(self):
        self.grant(); b=self.bridge()
        stop=threading.Event()
        with patch.object(b.bot,"get_updates",side_effect=TelegramError(409)) as poll:
            with self.assertRaises(TelegramError):
                b.run(stop)
            self.assertEqual(poll.call_count,1)
        self.assertEqual(b.ledger.offset(),0)

    def test_inbox_batch_is_bounded_to_allow_control_polling(self):
        self.grant(); b=self.bridge(); self.online()
        for n in range(11):
            self.emit(f"message {n}")
        self.assertEqual(b.forward_messages(),10)
        self.assertEqual(b.forward_messages(),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         [f"message {n}" for n in range(11)])

    def test_full_queue_and_oversized_message_are_nonfatal(self):
        self.grant(); b=self.bridge()
        self.api.updates=[update(1,"queued"),update(2,"queue full")]
        with patch("outbox.MAX_PENDING_PER_ACTOR",1):
            self.assertEqual(b.poll_updates(),1)
        self.assertEqual(b.ledger.offset(),3)
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)
        self.assertIn("队列已满",self.api.calls[-1][1]["text"])
        # Advance the control-reply limiter, not the protocol clock.
        b._control_users.clear()
        self.api.updates=[update(3,"你"*500)]
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(b.ledger.offset(),4)
        self.assertIn("长度限制",self.api.calls[-1][1]["text"])
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)

    def test_legacy_ledger_migration_and_crash_recovery(self):
        from outbox import _private_file
        _private_file(self.path)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA application_id=1397575252")
            db.execute("CREATE TABLE bot_state(bot INTEGER PRIMARY KEY, offset INTEGER NOT NULL)")
            db.execute("INSERT INTO bot_state VALUES(?,17)",(BOT,))
            db.execute("""CREATE TABLE forwards(generation TEXT NOT NULL,sequence INTEGER NOT NULL,
                user_id INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('dispatching','sent','unknown')),
                PRIMARY KEY(generation,sequence))""")
            db.execute("INSERT INTO forwards VALUES('previous',1,?,'dispatching')",(USER,))
        ledger=TelegramLedger(self.path,BOT)
        try:
            self.assertEqual(ledger.offset(),17)
            self.assertEqual(ledger.db.execute("SELECT status FROM forwards").fetchone()[0],"unknown")
            self.assertTrue(ledger.reserve("new",2,USER))
            ledger.finish("new",2,"rejected")
            self.assertEqual(ledger.db.execute("PRAGMA user_version").fetchone()[0],2)
            self.assertEqual(ledger.poll_cursor(),(0,"legacy"))
        finally:ledger.close()

    def test_idle_week_reuses_update_id_without_acknowledging_it_early(self):
        self.api=ConfirmingApi()
        self.grant(); b=self.bridge()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(1000,"old message",date=now),update(1001,"another old message",date=now)]
        self.assertEqual(b.poll_updates(),2)
        self.assertEqual(b.ledger.offset(),1002)
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(self.api.confirmed,[1000,1001])
        # The bot can be absent throughout the entire idle period.
        b.close()
        now+=8*24*60*60
        b=self.bridge()
        b.ledger._clock=lambda:now
        self.api.updates=[update(1000,"new unrelated message",date=now)]
        self.assertEqual(b.poll_updates(),1)
        self.assertEqual([p["offset"] for m,p in self.api.calls if m=="getUpdates"],[0,1002,0])
        self.assertEqual(self.api.confirmed,[1000,1001])
        self.assertEqual(b.ledger.offset(),1001)
        self.assertEqual({j.request_id for j in self.runtime.list_jobs(ACTOR).result(5)},
                         {"tg:12345:1000","tg:12345:1001","tg:12345:1:1000"})
        self.assertIn("第1代/1000",b._command(USER,"/status"))
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),3)

    def test_idle_reset_crash_after_enqueue_preserves_epoch_and_idempotency(self):
        self.grant(); b=self.bridge()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(100,"previous",date=now)]
        b.poll_updates()
        now+=8*24*60*60
        self.api.updates=[update(100,"new message",date=now)]
        with patch.object(b.ledger,"advance",side_effect=OSError("synthetic interruption")):
            with self.assertRaises(OSError):
                b.poll_updates()
        self.assertEqual(b.ledger._cursor(),(0,now,1))
        b.close()
        b=self.bridge()
        b.ledger._clock=lambda:now
        self.assertEqual(b.poll_updates(),1)
        self.assertEqual(b.ledger.offset(),101)
        self.assertEqual({j.request_id for j in self.runtime.list_jobs(ACTOR).result(5)},
                         {"tg:12345:100","tg:12345:1:100"})

    def test_read_retry_rechecks_cursor_after_machine_suspend(self):
        self.grant(); b=self.bridge()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(1000,"previous",date=now)]
        b.poll_updates()
        offsets=[]
        def get_updates(offset, *, timeout=5):
            nonlocal now
            offsets.append(offset)
            if len(offsets)==1:
                now+=8*24*60*60
                raise TelegramError(503)
            return [update(5,"new after suspend",date=now)]
        with patch.object(b.bot,"get_updates",side_effect=get_updates),patch("telegram_bridge.time.sleep"):
            self.assertEqual(b.poll_updates(),1)
        self.assertEqual(offsets,[1001,0])
        self.assertEqual(b.ledger._cursor(),(6,now,1))

    def test_expired_cursor_empty_probe_rotates_only_once(self):
        self.grant(); b=self.bridge()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(5000,date=now)]
        b.poll_updates()
        now+=TelegramLedger.CURSOR_TTL
        self.api.updates=[]
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(b.ledger._cursor(),(0,None,1))
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(b.ledger._cursor(),(0,None,1))
        self.api.updates=[update(1,"new",date=now)]
        self.assertEqual(b.poll_updates(),1)
        self.assertEqual(b.ledger._cursor(),(2,now,1))

    def test_expired_cursor_old_batch_or_clock_jump_does_not_replay_control(self):
        self.grant(); b=self.bridge()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(100,"/id",date=now)]
        b.poll_updates()
        original=b.ledger._cursor()
        # Simulate a forward wall-clock jump, while the old update is still
        # unconfirmed on Telegram. The zero-offset probe will not delete it.
        now+=TelegramLedger.CURSOR_TTL
        with self.assertRaises(TelegramCursorReview):
            b.poll_updates()
        self.assertEqual(b.ledger._cursor(),original)
        self.assertEqual([p["offset"] for m,p in self.api.calls if m=="getUpdates"],[0,0])
        self.assertEqual(len([m for m,p in self.api.calls if m=="sendMessage"]),1)
        now=original[1]-1
        calls=len(self.api.calls)
        with self.assertRaises(TelegramCursorReview):
            b.poll_updates()
        self.assertEqual(len(self.api.calls),calls)
        self.assertEqual(b.ledger._cursor(),original)

    def test_future_server_message_date_pauses_before_enqueue_or_advance(self):
        self.grant(); b=self.bridge()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(20,"not yet",date=now+3600)]
        with self.assertRaises(TelegramCursorReview):
            b.poll_updates()
        self.assertEqual(b.ledger._cursor(),(0,None,0))
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5),())

    def test_new_epoch_stop_cancels_pending_messages_before_dispatch(self):
        self.grant(); b=self.bridge(); self.online()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(1234,"pending TG",date=now)]
        b.poll_updates()
        # A fresh lower-ID revocation must be acted on before dispatch.
        now+=8*24*60*60
        self.emit("pending MSN")
        self.api.updates=[update(1,"/stop",date=now)]
        b.cycle()
        self.assertFalse(self.runtime.actor_granted(ACTOR,*DEST).result(5))
        self.assertEqual(b.ledger._cursor(),(2,now,1))
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5)[0].status,"cancelled")
        self.assertEqual(self.runtime.telegram_inbox_history(ACTOR,*DEST).result(5)[0].status,"cancelled")
        self.assertFalse(any(c[0]=="send" for c in self.clients[-1].calls))
        self.assertEqual(len([m for m,p in self.api.calls if m=="sendMessage"]),1)

    def test_idle_after_enqueue_before_initial_advance_rotates_epoch(self):
        self.grant(); b=self.bridge()
        now=1_800_000_000
        b.ledger._clock=lambda:now
        self.api.updates=[update(100,"first",date=now)]
        with patch.object(b.ledger,"advance",side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                b.poll_updates()
        self.assertEqual(b.ledger._cursor(),(0,now,0))
        now+=8*24*60*60
        self.api.updates=[update(100,"different",date=now)]
        self.assertEqual(b.poll_updates(),1)
        self.assertEqual(b.ledger._cursor(),(101,now,1))
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),2)

    def test_legacy_probe_never_acknowledges_ambiguous_lower_id(self):
        self.api=ConfirmingApi()
        self.grant(); b=self.bridge()
        # Reproduce a migrated v1 ledger with no age information.
        with b.ledger.db:
            b.ledger.db.execute("UPDATE bot_state SET offset=1000,observed_at=NULL")
        self.api.updates=[update(5,"/stop")]
        with self.assertRaises(TelegramCursorReview):
            b.poll_updates()
        self.assertEqual(b.ledger._cursor(),(1000,None,0))
        self.assertEqual(self.api.confirmed,[])
        self.assertTrue(self.runtime.actor_granted(ACTOR,*DEST).result(5))
        self.assertFalse([m for m,p in self.api.calls if m=="sendMessage"])
        # An empty zero-offset probe (e.g. after the queue expires) is safe.
        self.api.updates=[]
        self.assertEqual(b.poll_updates(),0)
        self.assertEqual(b.ledger._cursor(),(0,None,1))

    def test_v1_migration_preserves_idempotency_for_unadvanced_enqueue(self):
        self.grant()
        from outbox import _private_file
        _private_file(self.path)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA application_id=1397575252")
            db.execute("PRAGMA user_version=1")
            db.execute("CREATE TABLE bot_state(bot INTEGER PRIMARY KEY, offset INTEGER NOT NULL)")
            db.execute("INSERT INTO bot_state VALUES(?,100)",(BOT,))
        # A crash in the older build happened after enqueue, before advance.
        self.runtime.enqueue_job(ACTOR,*DEST,"tg:12345:100","already queued").result(5)
        b=self.bridge()
        self.api.updates=[update(100,"already queued")]
        self.assertEqual(b.poll_updates(),1)
        self.assertEqual(b.ledger.offset(),101)
        self.assertEqual(b.ledger._cursor()[2],0)
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),1)

    def test_no_ambiguous_bindings_and_exclusive_ledger(self):
        with self.assertRaises(ValueError):
            self.bridge([self.binding,Binding(USER+1,*DEST)])
        b=self.bridge()
        with self.assertRaises(sqlite3.OperationalError):
            TelegramLedger(self.path,BOT)
        b.close()
        with self.assertRaises(ValueError):
            TelegramLedger(self.path,BOT+1)
        ledger=TelegramLedger(self.path,BOT)
        try:
            self.assertTrue(ledger.reserve("fixture",1,USER))
        finally:
            ledger.close()
        ledger=TelegramLedger(self.path,BOT)
        try:
            self.assertFalse(ledger.reserve("fixture",1,USER))
            self.assertEqual(ledger.db.execute("SELECT status FROM forwards").fetchone()[0],"unknown")
        finally:
            ledger.close()
