"""Full local HTTP/worker lifecycle regression, without real service traffic."""
import http.client
import json
import os
import socket
import sqlite3
from contextlib import closing
from pathlib import Path
import tempfile
from threading import Event,Thread
import time
import unittest
from unittest.mock import patch

from client_config import ClientConfig
from client_runtime import ClientRuntime,RuntimeOperationError
from connection_manager import ConnectionManager
from management_web import ManagementAPI,ManagementServer
from telegram_bot import TelegramBot
from telegram_bridge import Binding
from unified_host import UnifiedHost,TelegramConfig,load_telegram_config
from identity_book import Identity
from test_client_runtime import ACCOUNT,PEER,configs,wait_for
from test_email_adapter import ACTOR as EMAIL_ACTOR,ADMIN,GATEWAY,CONTACT
from test_telegram_bridge import Api,BridgeClient,BOT,USER,TOKEN,ACTOR as TG_ACTOR,DEST,update

KEY="M"*40


class ManagementFixture:
    def __init__(self,host):
        self.server=ManagementServer(ManagementAPI(host,KEY),0)
        self.thread=Thread(target=self.server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        self.thread.start()
        self.post_headers={"Authorization":"Bearer "+KEY,"Content-Type":"application/json",
                           "X-Skyski-Request":"1","Origin":"http://127.0.0.1:"+str(self.server.server_port)}

    def close(self):
        self.server.shutdown()
        self.thread.join(5)
        self.server.server_close()

    def request(self,path,body=None,headers=None,raw=False):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=6)
        try:
            if body is None:
                conn.request("GET",path,headers=headers or {})
            else:
                hdr=dict(self.post_headers,**(headers or {}))
                conn.request("POST",path,body if raw else json.dumps(body),hdr)
            with conn.getresponse() as response:
                data=response.read()
                return response.status,data,dict(response.getheaders())
        finally:
            conn.close()

    def post(self,path,body=None,**kwargs):
        status,data,_=self.request(path,body if body is not None else {},**kwargs)
        return status,json.loads(data)


class UnifiedTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path=Path(folder.name)/"state"
        self.config=ClientConfig(*configs())
        self.telegram=TelegramConfig(BOT,(Binding(USER,*DEST,receive=True),))
        self.api=Api()
        self.clients=[]
        self.gate=None
        self.persisted_roster={}

    def runtime_factory(self,*a,**kw):
        def factory(*args,**kwargs):
            c=BridgeClient(*args,**kwargs,gate=self.gate)
            self.clients.append(c)
            if c.provider=="crosstalk":c.roster_fixture.update(self.persisted_roster)
            return c
        return ClientRuntime(*a,**kw,_manager_factory=lambda p,b:ConnectionManager(p,b,_client_factory=factory))

    def host(self,email=True,telegram=True,*,recovering=False):
        h=UnifiedHost(self.config,self.path,email_keys=(GATEWAY,ADMIN) if email else None,email_port=0,
                      telegram=self.telegram if telegram else None,telegram_token=TOKEN if telegram else None,
                      _runtime_factory=self.runtime_factory,_bot_factory=lambda token,bot:TelegramBot(token,bot,_request=self.api))
        h.start()
        self.addCleanup(h.close)
        if email:
            wait_for(lambda:h.adapter_status()["email"]=="running")
        if telegram:
            expected=("running","failed","recovering","cursor_review") if recovering else ("running","failed","cursor_review")
            wait_for(lambda:h.adapter_status()["telegram"] in expected)
        web=ManagementFixture(h)
        self.addCleanup(web.close)
        return h,web

    def email(self,h,path,body,key=GATEWAY):
        conn=http.client.HTTPConnection(*h.email_address,timeout=6)
        try:
            conn.request("POST",path,json.dumps(body),{"Authorization":"Bearer "+key,"Content-Type":"application/json"})
            with conn.getresponse() as response:
                return response.status,json.loads(response.read())
        finally:
            conn.close()

    def connect(self,h,w,provider="crosstalk"):
        self.assertEqual(w.post("/api/connect",{"provider":provider,"password":"fixture","confirm_legacy_tcp":True})[0],202)
        wait_for(lambda:h.runtime.snapshot().state=="online")
        return h.runtime.snapshot().connection.generation

    def grant_email(self,h):
        _,s=self.email(h,"/v1/admin/grant-snapshot",{},ADMIN)
        _,v=self.email(h,"/v1/admin/grant-version",{"actor":EMAIL_ACTOR},ADMIN)
        self.assertEqual(self.email(h,"/v1/admin/grant",dict(CONTACT,actor=EMAIL_ACTOR,allowed=True,
            expected_version=v["version"],expected_revision=s["revision"]),ADMIN)[0],200)

    def grant_telegram(self,w):
        _,s=w.post("/api/telegram")
        b=s["bindings"][0]
        self.assertEqual(w.post("/api/telegram/grant",{"user_id":USER,"allowed":True,"version":b["version"]})[0],200)
        self.assertEqual(w.post("/api/telegram/grant",{"user_id":USER,"allowed":True,"version":b["version"]})[0],409)

    def test_defaults_stay_offline_no_adapters(self):
        h,w=self.host(False,False)
        status=w.post("/api/status")[1]
        self.assertEqual(status["state"],"offline")
        self.assertEqual(status["adapters"],{"email":"disabled","telegram":"disabled"})
        self.assertEqual(self.api.calls,[])
        self.assertFalse(self.clients)
        self.assertIsNone(h.email_address)
        self.assertEqual(w.request("/healthz")[0],200)

    def test_web_auth_origin_and_static_csp(self):
        h,w=self.host(False,False)
        self.assertEqual(w.request("/")[0],200)
        self.assertIn("frame-ancestors 'none'",w.request("/")[2]["Content-Security-Policy"])
        self.assertEqual(w.request("/app.js")[0],200)
        self.assertEqual(w.request("/style.css")[0],200)
        self.assertEqual(w.request("/../outbox.sqlite")[0],404)
        self.assertEqual(w.post("/api/status",headers={"Authorization":"Bearer "+ADMIN})[0],401)
        self.assertEqual(w.post("/api/status",headers={"Origin":"https://example.invalid"})[0],403)
        self.assertEqual(w.post("/api/status",headers={"Host":"example.invalid"})[0],403)
        self.assertEqual(w.post("/api/status",headers={"X-Skyski-Request":"no"})[0],403)
        self.assertEqual(w.request("/api/status")[0],404)
        self.assertEqual(w.post("/api/status",body='{"x":1,"x":2}',raw=True)[0],400)
        self.assertEqual(w.post("/api/connect",{"provider":"escargot","password":"fixture","confirm_legacy_tcp":True})[0],400)
        self.assertEqual(w.post("/api/connect",{"provider":"crosstalk","password":"fixture","confirm_legacy_tcp":False})[0],400)
        self.assertFalse(self.clients)

    def test_rejected_small_body_is_drained_without_parsing(self):
        # Delay the body until after the headers arrive, so it cannot happen
        # to be buffered by the header parser. Unauthorized data is not parsed.
        h,w=self.host(True,False)
        for port,path,headers in [
            (w.server.server_port,"/api/status",dict(w.post_headers,Authorization="Bearer invalid")),
            (h.email_address[1],"/v1/im/contacts",{"Authorization":"Bearer invalid","Content-Type":"application/json"}),
        ]:
            with self.subTest(port=port):
                conn=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                try:
                    conn.putrequest("POST",path)
                    for key,value in headers.items(): conn.putheader(key,value)
                    conn.putheader("Content-Length","4")
                    conn.endheaders()
                    time.sleep(0.08)
                    conn.send(b"NONE")  # intentionally invalid JSON
                    with conn.getresponse() as response:
                        self.assertEqual(response.status,401)
                        response.read()
                finally:
                    conn.close()
        self.assertEqual(w.request("/healthz")[0],200)

    def test_loopback_slow_headers_and_body_have_absolute_deadline(self):
        # Single synthetic request at a time, exclusively local; no load test.
        h,w=self.host(True,False)
        with patch("local_http.LocalHTTPHandler.request_deadline",0.6):
            for port,headers in [
                (w.server.server_port, b"GET /healthz HTTP/1.1\r\nHost: "),
                (h.email_address[1], ("POST /v1/im/contacts HTTP/1.1\r\nHost: 127.0.0.1:"+str(h.email_address[1])+
                    "\r\nAuthorization: Bearer "+GATEWAY+"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n").encode()),
            ]:
                with self.subTest(port=port), socket.create_connection(("127.0.0.1",port),timeout=2) as client:
                    client.sendall(headers)
                    deadline=time.monotonic()+1.8
                    # Keep sending before the original 3-second inactivity deadline.
                    while time.monotonic()<deadline:
                        try:
                            client.sendall(b" ")
                        except OSError:
                            break
                        time.sleep(0.1)
                    client.settimeout(0.5)
                    try:
                        data=client.recv(1)
                    except (ConnectionResetError,ConnectionAbortedError):
                        data=b""
                    self.assertEqual(data,b"")
            self.assertEqual(w.request("/healthz")[0],200)
            self.assertEqual(self.email(h,"/v1/im/contacts",{"actor":EMAIL_ACTOR})[0],200)

    def test_contact_web_changes_and_independent_grant_revocation(self):
        h,w=self.host(False,False)
        provider,account,peer=DEST
        # Seed independent grants directly through the trusted runtime before
        # connecting, without starting either real bridge.
        for actor in (EMAIL_ACTOR,TG_ACTOR):
            h.runtime.grant_actor(actor,*DEST).result(5)
        jobs=[h.runtime.enqueue_job(actor,*DEST,"fixture-"+str(i),"pending").result(5)
              for i,actor in enumerate((EMAIL_ACTOR,TG_ACTOR))]
        gen=self.connect(h,w)
        payload={"generation":gen,"peer":peer,"action":"block"}
        self.assertEqual(w.post("/api/contact/change",payload,headers={"Authorization":"Bearer "+ADMIN})[0],401)
        self.assertEqual(w.post("/api/contact/change",dict(payload,generation="stale"))[0],403)
        self.assertEqual(w.post("/api/contact/change",dict(payload,action="unknown"))[0],400)
        self.assertEqual(w.post("/api/contact/change",dict(payload,peer=ACCOUNT))[0],403)
        for actor in (EMAIL_ACTOR,TG_ACTOR):
            self.assertTrue(h.runtime.actor_granted(actor,*DEST).result(5))
        status,result=w.post("/api/contact/change",payload)
        self.assertEqual(status,202)
        self.assertTrue(result["operation"])
        self.assertTrue(w.post("/api/contacts",{"generation":gen})[1]["contacts"][0]["blocked"])
        for actor,job in zip((EMAIL_ACTOR,TG_ACTOR),jobs):
            self.assertFalse(h.runtime.actor_granted(actor,*DEST).result(5))
            self.assertEqual(h.runtime.job_status(actor,job.id).result(5).status,"cancelled")
        self.assertEqual(w.post("/api/contact/change",dict(payload,action="unblock"))[0],202)
        for actor in (EMAIL_ACTOR,TG_ACTOR):
            self.assertFalse(h.runtime.actor_granted(actor,*DEST).result(5))
        self.assertEqual(w.post("/api/contact/change",dict(payload,action="remove"))[0],202)
        self.assertEqual(w.post("/api/contacts",{"generation":gen})[1]["contacts"],[])
        self.assertEqual(w.post("/api/contact/change",dict(payload,action="add"))[0],202)
        self.assertTrue(w.post("/api/contacts",{"generation":gen})[1]["contacts"][0]["in_contacts"])
        ref=h.runtime.snapshot().connection
        self.assertEqual(w.post("/api/disconnect",{"generation":gen})[0],200)
        backup_gen=self.connect(h,w,"selfhost")
        self.assertNotEqual(backup_gen,ref.generation)
        self.assertEqual(w.post("/api/contact/change",payload)[0],403)
        self.assertFalse(any(call[0]=="contact" for call in self.clients[-1].calls))

    def test_connect_is_one_attempt_and_stale_ref_rejected(self):
        self.gate=Event()
        self.addCleanup(self.gate.set)
        h,w=self.host(False,False)
        payload={"provider":"crosstalk","password":"fixture","confirm_legacy_tcp":True}
        try:
            self.assertEqual(w.post("/api/connect",payload)[0],202)
            self.assertEqual(w.post("/api/connect",payload)[0],409)
        finally:
            self.gate.set()
        wait_for(lambda:h.runtime.snapshot().state=="online")
        ref=h.runtime.snapshot().connection.generation
        self.assertEqual(w.post("/api/contacts",{"generation":ref})[1]["contacts"][0]["account"],PEER)
        self.assertEqual(w.post("/api/open",{"generation":ref,"peer":PEER})[0],202)
        self.assertEqual(w.post("/api/send",{"generation":ref,"peer":PEER,"body":"web message"})[0],202)
        wait_for(lambda:any(e.kind=="sent" for e in h.runtime.events().records))
        event=w.post("/api/events",{"after":0})[1]
        self.assertTrue(any(e["kind"]=="sent" for e in event["records"]))
        self.assertEqual(w.post("/api/disconnect",{"generation":ref})[0],200)
        backup_ref=self.connect(h,w,"selfhost")
        self.assertNotEqual(backup_ref,ref)
        self.assertEqual(w.post("/api/send",{"generation":ref,"peer":PEER,"body":"wrong route"})[0],403)
        self.assertEqual([c.provider for c in self.clients],["crosstalk","selfhost"])

    def test_one_runtime_shared_by_email_and_telegram(self):
        h,w=self.host()
        self.grant_email(h)
        self.grant_telegram(w)
        self.api.updates=[update(7,"Telegram message")]
        job=self.email(h,"/v1/im/send",dict(CONTACT,actor=EMAIL_ACTOR,body="Email message"))[1]["job"]
        wait_for(lambda:len(h.runtime.list_jobs(TG_ACTOR).result(3))==1)
        self.assertFalse(self.clients)
        self.connect(h,w)
        wait_for(lambda:h.runtime.job_status(EMAIL_ACTOR,job).result(3).status=="sent")
        wait_for(lambda:h.runtime.list_jobs(TG_ACTOR).result(3)[0].status=="sent")
        self.assertEqual(len(self.clients),1)
        self.assertEqual(len([x for x in self.clients[0].calls if x[0]=="send"]),2)
        self.assertEqual(self.email(h,"/v1/im/history",dict(CONTACT,actor=EMAIL_ACTOR))[1]["outgoing"][0]["status"],"sent")
        h.close()
        self.assertEqual(h.runtime.snapshot().state,"stopped")
        self.assertEqual(h.adapter_status(),{"email":"stopped","telegram":"stopped"})
        h2,w2=self.host()
        self.assertEqual(h2.runtime.job_status(EMAIL_ACTOR,job).result(3).status,"sent")

    def test_telegram_failure_does_not_break_email_or_trigger_fallback(self):
        self.api.updates=[{"update_id":True}]
        h,w=self.host()
        wait_for(lambda:h.adapter_status()["telegram"]=="failed")
        self.assertEqual(w.request("/healthz")[0],503)
        self.assertEqual(h.adapter_status()["email"],"running")
        self.grant_email(h)
        job=self.email(h,"/v1/im/send",dict(CONTACT,actor=EMAIL_ACTOR,body="still works"))[1]["job"]
        self.connect(h,w)
        wait_for(lambda:h.runtime.job_status(EMAIL_ACTOR,job).result(3).status=="sent")
        self.assertEqual([c.provider for c in self.clients],["crosstalk"])

    def test_owner_retries_telegram_conflict_without_reconnecting_msn_or_replaying(self):
        conflict=Event()
        class ConflictApi(Api):
            def __call__(self,method,params,timeout):
                if method=="getUpdates" and conflict.is_set():
                    self.calls.append((method,params))
                    return 409,b'{"ok":false,"description":"private webhook URL / secret fixture"}'
                return super().__call__(method,params,timeout)
        self.api=ConflictApi()
        h,w=self.host(False,True)
        self.grant_telegram(w)
        generation=self.connect(h,w)
        self.assertEqual(w.post("/api/telegram/retry")[0],409)
        self.assertEqual(w.post("/api/telegram/retry",headers={"Authorization":"Bearer "+ADMIN})[0],401)
        conflict.set()
        wait_for(lambda:h.telegram_diagnostic()["retryable"])
        status=w.post("/api/status")[1]
        self.assertEqual(status["telegram_diagnostic"],{"reason":"polling_conflict","retryable":True})
        self.assertNotIn("secret fixture",str(status))
        self.assertEqual(w.request("/healthz")[0],503)
        self.clients[-1].events=[("message",PEER,"Fixture","queued during polling conflict")]
        wait_for(lambda:bool(h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)))
        self.assertEqual(h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status,"pending")
        self.assertEqual(w.post("/api/telegram/retry",{"force":True})[0],400)
        conflict.clear()
        self.assertEqual(w.post("/api/telegram/retry")[0],202)
        self.assertEqual(w.post("/api/telegram/retry")[0],409)
        wait_for(lambda:h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status=="sent")
        self.assertEqual(h.runtime.snapshot().connection.generation,generation)
        self.assertEqual(len(self.clients),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"], ["queued during polling conflict"])
        self.assertEqual(w.post("/api/status")[1]["telegram_diagnostic"],{"reason":None,"retryable":False})
        self.assertEqual(w.request("/healthz")[0],200)
        self.assertEqual(len(h._workers),1)

    def test_webhook_is_read_only_startup_blocker_and_retry_preserves_msn(self):
        self.api.webhook_url="https://example.invalid/private-hook"
        h,w=self.host(False,True)
        wait_for(lambda:h.telegram_diagnostic()["retryable"])
        self.assertEqual(self.api.calls,[("getMe",{}),("getWebhookInfo",{})])
        status=w.post("/api/status")[1]
        self.assertEqual(status["telegram_diagnostic"],{"reason":"webhook_active","retryable":True})
        self.assertNotIn("private-hook",str(status))
        self.assertEqual(w.request("/healthz")[0],503)
        self.grant_telegram(w)
        generation=self.connect(h,w)
        self.clients[-1].events=[("message",PEER,"Fixture","queued with webhook active")]
        wait_for(lambda:bool(h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)))
        self.assertEqual(h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status,"pending")
        # The bridge must not remove a webhook, even on owner retry.
        self.assertEqual(w.post("/api/telegram/retry")[0],202)
        wait_for(lambda:h.telegram_diagnostic()["retryable"])
        self.assertEqual([m for m,p in self.api.calls],["getMe","getWebhookInfo"]*2)
        self.api.webhook_url=""
        self.assertEqual(w.post("/api/telegram/retry")[0],202)
        wait_for(lambda:h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status=="sent")
        self.assertEqual(h.runtime.snapshot().connection.generation,generation)
        self.assertEqual(len(self.clients),1)
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         ["queued with webhook active"])
        self.assertFalse(any(m in ("deleteWebhook","setWebhook") for m,p in self.api.calls))
        self.assertEqual(w.request("/healthz")[0],200)

    def test_disabled_telegram_cannot_start_from_web(self):
        h,w=self.host(False,False)
        self.assertEqual(w.post("/api/telegram/retry")[0],409)
        self.assertEqual(h.telegram_diagnostic(),{"reason":None,"retryable":False})
        self.assertEqual(self.api.calls,[])

    def test_ambiguous_legacy_cursor_pauses_telegram_and_reports_safe_status(self):
        from outbox import _private_file
        self.path.mkdir(mode=0o700)
        dbpath=self.path/"telegram.sqlite"
        _private_file(dbpath)
        with closing(sqlite3.connect(dbpath)) as db, db:
            db.execute("PRAGMA application_id=1397575252")
            db.execute("PRAGMA user_version=1")
            db.execute("CREATE TABLE bot_state(bot INTEGER PRIMARY KEY, offset INTEGER NOT NULL)")
            db.execute("INSERT INTO bot_state VALUES(?,1000)",(BOT,))
        self.api.updates=[update(5,"synthetic private text")]
        h,w=self.host(False,True)
        wait_for(lambda:h.adapter_status()["telegram"]=="cursor_review")
        self.assertEqual(w.request("/healthz")[0],503)
        status=w.post("/api/status")[1]
        self.assertEqual(status["adapters"]["telegram"],"cursor_review")
        self.assertNotIn("synthetic private text",str(status))
        self.assertEqual([p["offset"] for m,p in self.api.calls if m=="getUpdates"],[0])
        self.assertFalse([m for m,p in self.api.calls if m=="sendMessage"])
        self.connect(h,w)
        self.assertEqual([c.provider for c in self.clients],["crosstalk"])
        self.assertEqual(h.runtime.list_jobs(TG_ACTOR).result(5),())

    def test_telegram_startup_recovers_without_restarting_host(self):
        available=Event()
        class RecoveryApi(Api):
            def __call__(self,method,params,timeout):
                if method=="getMe" and not available.is_set():
                    self.calls.append((method,params))
                    return 503,b"temporary gateway failure"
                return super().__call__(method,params,timeout)
        self.api=RecoveryApi()
        h,w=self.host(True,True,recovering=True)
        self.assertEqual(h.adapter_status()["telegram"],"recovering")
        self.assertEqual(w.request("/healthz")[0],503)
        self.assertEqual(w.post("/api/status")[1]["adapters"]["telegram"],"recovering")
        self.assertEqual(h.adapter_status()["email"],"running")
        self.grant_telegram(w)
        gen=self.connect(h,w)
        self.clients[-1].events=[("message",PEER,"Fixture","queued while Telegram unavailable")]
        wait_for(lambda:bool(h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)))
        self.assertEqual(h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status,"pending")
        available.set()
        wait_for(lambda:h.adapter_status()["telegram"]=="running",timeout=10)
        wait_for(lambda:h.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status=="sent")
        self.assertEqual(w.request("/healthz")[0],200)
        self.assertEqual(h.runtime.snapshot().connection.generation,gen)
        self.assertEqual([c.provider for c in self.clients],["crosstalk"])
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         ["queued while Telegram unavailable"])

    def test_shutdown_interrupts_long_telegram_rate_limit(self):
        class ThrottleApi(Api):
            def __call__(self,method,params,timeout):
                if method=="getMe":
                    self.calls.append((method,params))
                    return 429,b'{"ok":false,"parameters":{"retry_after":3600}}'
                return super().__call__(method,params,timeout)
        self.api=ThrottleApi()
        h,w=self.host(False,True,recovering=True)
        self.assertEqual(h.adapter_status()["telegram"],"recovering")
        self.assertEqual(w.request("/healthz")[0],503)
        closer=Thread(target=h.close)
        closer.start()
        closer.join(5)
        self.assertFalse(closer.is_alive(),"shutdown must interrupt recovery wait")
        self.assertEqual(h.adapter_status()["telegram"],"stopped")
        self.assertEqual(len(self.api.calls),1)
        self.assertEqual(self.clients,[])

    def test_telegram_worker_failure_preserves_inbox_until_host_restart(self):
        class IdentifyFailure(Api):
            def __call__(self,method,params,timeout):
                if method=="getMe":
                    return 200,b'{"ok":true,"result":{"id":1,"is_bot":true}}'
                return super().__call__(method,params,timeout)
        # Authorize through the management path while Telegram is healthy,
        # then simulate a failed Bot identification on the following startup.
        h,w=self.host(False,True)
        self.grant_telegram(w)
        h.close()
        self.api=IdentifyFailure()
        h2,w2=self.host(False,True)
        self.assertEqual(h2.adapter_status()["telegram"],"failed")
        self.connect(h2,w2)
        self.clients[-1].events=[("message",PEER,"Fixture","received while Bot unavailable")]
        wait_for(lambda:bool(h2.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)))
        self.assertEqual(h2.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status,"pending")
        self.assertEqual(self.api.calls,[])
        h2.close()
        self.api=Api()
        h3,w3=self.host(False,True)
        self.connect(h3,w3)
        wait_for(lambda:h3.runtime.telegram_inbox_history(TG_ACTOR,*DEST).result(3)[0].status=="sent")
        self.assertEqual([p["text"] for m,p in self.api.calls if m=="sendMessage"],
                         ["received while Bot unavailable"])

    def test_failed_email_dispatcher_rejects_new_sends_but_allows_revoke(self):
        with patch("unified_host.EmailDispatcher.cycle",side_effect=RuntimeError("fixture failure")):
            h=UnifiedHost(self.config,self.path,email_keys=(GATEWAY,ADMIN),email_port=0,
                          _runtime_factory=self.runtime_factory).start()
            self.addCleanup(h.close)
            wait_for(lambda:h.adapter_status()["email"]=="failed")
            self.grant_email(h)
            self.assertEqual(self.email(h,"/v1/im/send",dict(CONTACT,actor=EMAIL_ACTOR,body="not queued"))[0],503)
            self.assertEqual(h.runtime.list_jobs(EMAIL_ACTOR).result(3),())
            self.assertEqual(self.email(h,"/v1/admin/revoke-actor",{"actor":EMAIL_ACTOR},ADMIN)[0],200)
            self.assertFalse(h.runtime.actor_granted(EMAIL_ACTOR,*DEST).result(3))

    def test_server_login_diagnostics_are_sanitized_and_do_not_fallback(self):
        from msnp_login import LoginRejected
        from passport_twn import TicketError
        h,w=self.host(False,False)
        for error,expected in ((LoginRejected(926),"account_verification_required"),
                               (TicketError("synthetic-private-info",reason="auth_tls_error"),"auth_tls_error"),
                               (LoginRejected(800),"server_rate_limited")):
            with patch.object(BridgeClient,"login",side_effect=error):
                self.assertEqual(w.post("/api/connect",{"provider":"crosstalk",
                     "password":"synthetic-password","confirm_legacy_tcp":True})[0],202)
                wait_for(lambda:w.post("/api/status")[1]["login"]==expected)
            status=w.post("/api/status")[1]
            self.assertEqual(status["state"],"offline")
            self.assertEqual(status["error"],expected)
            self.assertNotIn("synthetic-private-info",json.dumps(w.post("/api/events",{"after":0})[1]))
            self.assertNotIn("synthetic-password",json.dumps(status))
        self.assertEqual([c.provider for c in self.clients],["crosstalk"]*3)

    def test_failed_login_never_tries_backup_or_leaks_password(self):
        h,w=self.host(False,False)
        self.assertEqual(w.post("/api/connect",{"provider":"crosstalk","password":"bad-test-password",
                                                "confirm_legacy_tcp":True})[0],202)
        wait_for(lambda:w.post("/api/status")[1]["login"]=="authentication_failed")
        status=w.post("/api/status")[1]
        self.assertEqual(status["state"],"offline")
        self.assertNotIn("bad-test-password",json.dumps(status))
        self.assertNotIn("secret error",json.dumps(w.post("/api/events",{"after":0})[1]))
        self.assertEqual([c.provider for c in self.clients],["crosstalk"])

    def test_removed_telegram_binding_cancels_pending(self):
        h,w=self.host()
        self.grant_telegram(w)
        self.api.updates=[update(5)]
        wait_for(lambda:len(h.runtime.list_jobs(TG_ACTOR).result(3))==1)
        job=h.runtime.list_jobs(TG_ACTOR).result(3)[0]
        h.close()
        self.telegram=TelegramConfig(BOT,())
        h2,w2=self.host()
        self.assertEqual(h2.runtime.job_status(TG_ACTOR,job.id).result(3).status,"cancelled")
        self.assertFalse(h2.runtime.actor_granted(TG_ACTOR,*DEST).result(3))
        self.assertEqual(w2.post("/api/telegram")[1]["bindings"],[])

    def test_identity_http_targeted_two_sided_binding_and_names(self):
        h,w=self.host(False,True)
        tg=Identity.telegram(BOT,USER)
        msn=Identity.msn(*DEST)
        self.assertEqual(w.post("/api/identities",headers={"Authorization":"Bearer invalid"})[0],401)
        self.assertEqual(w.post("/api/identity/challenge",{"platform":"mc","subject":"fixture"})[0],400)
        self.assertEqual(w.post("/api/identity/challenge",{"platform":"msn","subject":"unknown@example.invalid","provider":"crosstalk"})[0],403)
        status,result=w.post("/api/identity/challenge",{"platform":"telegram","subject":str(USER)})
        self.assertEqual(status,201)
        code=result["command"]
        self.assertEqual(w.post("/api/identities")[1]["contacts"],[])
        self.api.updates=[update(1,code,user=USER+1),update(2,code,chat_type="group"),
                          update(3,code,**{"from":{"id":USER,"is_bot":False,"first_name":"TG Name"}})]
        wait_for(lambda:h.identities.find(tg) is not None)
        view=h.identities.find(tg)
        self.assertEqual(view.display_name,"TG Name")
        self.assertFalse(h.runtime.actor_granted(TG_ACTOR,*DEST).result(3))
        self.assertEqual(h.runtime.list_jobs(TG_ACTOR).result(3),())
        gen=self.connect(h,w)
        source={"contact_id":view.id,"revision":view.revision,"platform":"telegram"}
        status,result=w.post("/api/identity/challenge",{"platform":"msn","provider":"crosstalk","subject":PEER,"source":source})
        self.assertEqual(status,201)
        self.assertTrue(result["source_first"])
        code2=result["command"]
        self.clients[-1].events=[("message",PEER,"MSN Name",code2)]
        wait_for(lambda:any(x.kind=="binding_rejected" for x in h.runtime.events().records))
        self.assertIsNone(h.identities.find(msn))
        self.api.updates=[update(4,code2,**{"from":{"id":USER,"is_bot":False,"first_name":"TG Updated"}})]
        wait_for(lambda:any(m=="sendMessage" and "源身份" in p["text"] for m,p in self.api.calls))
        self.clients[-1].events=[("message",PEER,"MSN Name",code2)]
        wait_for(lambda:h.identities.find(msn) is not None)
        wait_for(lambda:any(x.kind=="binding_linked" for x in h.runtime.events().records))
        self.assertEqual(h.identities.find(msn).id,view.id)
        result=w.post("/api/contacts",{"generation":gen})[1]["contacts"][0]
        self.assertEqual((result["display_name"],result["display_source"]),("TG Updated","telegram"))
        # Binding proof is not an MSN message or a grant; it cannot be replayed,
        # leaked to adapter queues or sent to the remote MSN contact.
        self.assertFalse(h.runtime.actor_granted(TG_ACTOR,*DEST).result(3))
        self.assertEqual(h.runtime.list_jobs(TG_ACTOR).result(3),())
        self.assertNotIn(code2,str(w.post("/api/events",{"after":0})[1]))
        self.assertNotIn(code,str(w.post("/api/identities")[1]))
        self.assertFalse(any(c[0]=="send" for c in self.clients[-1].calls))
        self.api.updates=[update(5,"normal text",**{"from":{"id":USER,"is_bot":False,"first_name":"Renamed"}})]
        wait_for(lambda:h.identities.find(tg).display_name=="Renamed")
        self.assertEqual(w.post("/api/contacts",{"generation":gen})[1]["contacts"][0]["display_name"],"Renamed")
        # Future authenticated MC/Email adapters use the trusted identity API;
        # this test supplies synthetic verified profiles, not actual MC login.
        mc=Identity("mc","java","912aeefb-f408-4eb0-a6a1-c10af0189e97")
        mail=Identity("email","suite","mail@example.invalid")
        h.identities.redeem(mail,h.identities.issue(tg,mail),"Never display email")
        v=h.identities.redeem(mc,h.identities.issue(tg,mc),"MC_Name").contact
        self.assertEqual(w.post("/api/contacts",{"generation":gen})[1]["contacts"][0]["display_name"],"MC_Name")
        self.assertEqual(w.post("/api/identities")[1]["contacts"][0]["display_name"],"MC_Name")
        self.clients[-1].events=[("message",PEER,"Original MSN Nick","Fixture ordinary message")]
        wait_for(lambda:any(x.kind=="message" for x in h.runtime.events().records))
        h.identities.unlink(mc,expected_revision=v.revision)
        self.assertEqual(w.post("/api/contacts",{"generation":gen})[1]["contacts"][0]["display_name"],"Renamed")
        event=next(x for x in w.post("/api/events",{"after":0})[1]["records"] if x["kind"]=="message")
        self.assertEqual(event["display_name"],"MC_Name")
        self.assertEqual(event["data"][-1],"Fixture ordinary message")
        # Existing owner grant/revocation logic remains independent.
        self.grant_telegram(w)
        self.assertTrue(h.runtime.actor_granted(TG_ACTOR,*DEST).result(3))
        w.post("/api/contact/change",{"generation":gen,"peer":PEER,"action":"block"})
        wait_for(lambda:not h.runtime.actor_granted(TG_ACTOR,*DEST).result(3))
        self.assertEqual(h.identities.find(msn).id,view.id)

    def test_auto_msn_http_dynamic_grant_restart_and_revoke(self):
        # Actual management HTTP API, persistent databases and background
        # Telegram worker; the remote roster and transport are synthetic.
        self.telegram=TelegramConfig(BOT,())
        h,w=self.host(False,True)
        gen=self.connect(h,w)
        peer="new-auto@example.invalid"
        dest=("crosstalk",ACCOUNT,peer)
        tg=Identity.telegram(BOT,USER)
        view=h.identities.register(tg,"Verified TG")
        target={"platform":"msn","provider":"crosstalk","subject":peer,"auto_add":True,
                "source":{"contact_id":view.id,"revision":view.revision,"platform":"telegram"}}
        status,body=w.post("/api/identity/challenge",target)
        self.assertEqual(status,201)
        self.assertTrue(body["auto_add"])
        self.api.updates=[update(1,body["command"])]
        wait_for(lambda:h.identities.pending_msn_offer(*dest) is not None)
        digest=h.identities.pending_msn_offer(*dest)
        self.clients[-1].events=[("binding_message",peer,"Nick",body["command"],digest)]
        wait_for(lambda:any(e.kind=="binding_chat_enabled" for e in h.runtime.events().records))
        rows=w.post("/api/contacts",{"generation":gen})[1]["contacts"]
        self.assertTrue(next(c for c in rows if c["account"]==peer)["eligible"])
        binding=w.post("/api/telegram")[1]["bindings"][0]
        self.assertTrue(binding["dynamic"] and binding["granted"])
        self.assertEqual(binding["peer"],peer)
        self.assertNotIn(body["command"],str(w.post("/api/events",{"after":0})[1]))
        self.persisted_roster={peer:self.clients[-1].roster_fixture[peer]}
        h.close()
        h2,w2=self.host(False,True)
        offline=w2.post("/api/telegram")[1]["bindings"]
        self.assertEqual(len(offline),1)
        self.assertFalse(offline[0]["online"])
        self.assertTrue(offline[0]["granted"])
        self.api.updates=[update(2,"queued while CrossTalk is offline")]
        wait_for(lambda:len(h2.runtime.list_jobs(TG_ACTOR).result(3))==1)
        job=h2.runtime.list_jobs(TG_ACTOR).result(3)[0]
        self.assertEqual(job.status,"pending")
        self.assertFalse(h2.runtime.automatic_bindings().result(3))
        self.connect(h2,w2)
        wait_for(lambda:h2.runtime.job_status(TG_ACTOR,job.id).result(3).status=="sent")
        wait_for(lambda:h2.runtime.automatic_bindings().result(3)==((TG_ACTOR,*dest),))
        binding=w2.post("/api/telegram")[1]["bindings"][0]
        self.assertEqual(w2.post("/api/telegram/grant",{"user_id":USER,"allowed":False,"version":binding["version"]})[0],200)
        self.assertFalse(h2.runtime.actor_granted(TG_ACTOR,*dest).result(3))
        self.assertEqual(w2.post("/api/telegram")[1]["bindings"],[])
        self.assertEqual(w2.post("/api/telegram/grant",{"user_id":USER,"allowed":True,"version":binding["version"]})[0],403)
        # Loss of the remote roster cannot resurrect the auto route.
        h2.close()
        self.persisted_roster={}
        h3,w3=self.host(False,True)
        self.connect(h3,w3)
        self.assertEqual(h3.runtime.automatic_bindings().result(3),())
        self.assertFalse(h3.runtime.actor_granted(TG_ACTOR,*dest).result(3))

    def test_offline_dynamic_revoke_and_missing_roster_never_send(self):
        self.telegram=TelegramConfig(BOT,())
        h,w=self.host(False,True)
        gen=self.connect(h,w)
        peer="offline-dynamic@example.invalid"
        dest=("crosstalk",ACCOUNT,peer)
        source=h.identities.register(Identity.telegram(BOT,USER),"TG")
        token=h.identities.prepare(Identity.msn(*dest),contact_id=source.id,
                                   revision=source.revision,source_platform="telegram",auto_add=True)
        h.identities.redeem(Identity.telegram(BOT,USER),token)
        self.clients[-1].events=[("binding_message",peer,"Nick","绑定 "+token,
                                  h.identities.pending_msn_offer(*dest))]
        wait_for(lambda:h.runtime.automatic_bindings().result(3)==((TG_ACTOR,*dest),))
        w.post("/api/disconnect",{"generation":gen})
        self.api.updates=[update(1,"pending while disconnected")]
        wait_for(lambda:len(h.runtime.list_jobs(TG_ACTOR).result(3))==1)
        job=h.runtime.list_jobs(TG_ACTOR).result(3)[0]
        self.assertEqual(job.status,"pending")
        self.connect(h,w)  # new server roster deliberately omits the peer
        wait_for(lambda:h.runtime.job_status(TG_ACTOR,job.id).result(3).status=="cancelled")
        self.assertEqual(h.runtime.verified_telegram_bindings().result(3),())
        self.assertFalse(any(x[0]=="send" for c in self.clients for x in c.calls))
        # Re-verification creates a new epoch. Revoking offline must be
        # possible through the same management HTTP endpoint.
        view=h.identities.find(Identity.telegram(BOT,USER))
        token=h.identities.prepare(Identity.msn(*dest),contact_id=view.id,
                                   revision=view.revision,source_platform="telegram",auto_add=True)
        h.identities.redeem(Identity.telegram(BOT,USER),token)
        self.clients[-1].events=[("binding_message",peer,"Nick","绑定 "+token,
                                 h.identities.pending_msn_offer(*dest))]
        wait_for(lambda:h.runtime.automatic_bindings().result(3)==((TG_ACTOR,*dest),))
        gen=h.runtime.snapshot().connection.generation
        w.post("/api/disconnect",{"generation":gen})
        self.api.updates=[update(2,"pending before offline revoke")]
        wait_for(lambda:len(h.runtime.list_jobs(TG_ACTOR).result(3))==2)
        job2=h.runtime.list_jobs(TG_ACTOR).result(3)[0]
        self.assertEqual(job2.status,"pending")
        binding=w.post("/api/telegram")[1]["bindings"][0]
        self.assertFalse(binding["online"])
        self.assertEqual(w.post("/api/telegram/grant",{"user_id":USER,"allowed":False,
                                                      "version":binding["version"]})[0],200)
        self.assertEqual(h.runtime.job_status(TG_ACTOR,job2.id).result(3).status,"cancelled")
        self.assertEqual(w.post("/api/telegram")[1]["bindings"],[])

    def test_identity_challenge_never_authorizes_or_logs_secret_without_bridge(self):
        h,w=self.host(False,False)
        self.assertEqual(w.post("/api/identity/challenge",{"platform":"telegram","subject":str(USER)})[0],403)
        status,result=w.post("/api/identity/challenge",{"platform":"msn","provider":"crosstalk","subject":PEER})
        self.assertEqual(status,201)
        self.assertEqual(h.identities.contacts(),())
        gen=self.connect(h,w)
        code=result["command"]
        self.clients[-1].events=[("message",PEER,"MSN Test",code)]
        wait_for(lambda:h.identities.find(Identity.msn(*DEST)) is not None)
        self.assertNotIn(code,str(w.post("/api/events",{"after":0})[1]))
        self.assertFalse(h.runtime.actor_granted(EMAIL_ACTOR,*DEST).result(3))
        self.assertEqual(w.post("/api/contacts",{"generation":gen})[1]["contacts"][0]["display_source"],"msn")

    def test_bad_config_never_contacts_bot(self):
        self.telegram=TelegramConfig(BOT,(Binding(USER,"crosstalk",ACCOUNT,"unlisted@example.invalid"),))
        with self.assertRaises(ValueError):
            self.host()
        self.assertEqual(self.api.calls,[])

    def test_no_second_owner_and_no_connection_after_failure(self):
        h,w=self.host(False,False)
        second=UnifiedHost(self.config,self.path,_runtime_factory=self.runtime_factory)
        with self.assertRaises(RuntimeOperationError):
            second.start()
        self.assertEqual(h.runtime.snapshot().state,"offline")
        self.assertEqual(self.clients,[])

    def test_stop_during_long_poll_no_new_enqueue(self):
        entered,release=Event(),Event()
        self.addCleanup(release.set)
        original=self.api
        class BlockApi(Api):
            def __call__(self,method,params,timeout):
                if method=="getUpdates":
                    entered.set()
                    if not release.wait(5):
                        raise RuntimeError("fixture gate")
                    self.updates=[update(10)]
                return super().__call__(method,params,timeout)
        self.api=BlockApi()
        h,w=self.host()
        self.grant_telegram(w)
        self.assertTrue(entered.wait(5))
        closer=Thread(target=h.close)
        closer.start()
        try:
            wait_for(lambda:h._stop.is_set())
            self.assertTrue(closer.is_alive())
        finally:
            release.set()
            closer.join(5)
        self.assertFalse(closer.is_alive())
        self.api=original
        h2,w2=self.host()
        self.assertEqual(h2.runtime.list_jobs(TG_ACTOR).result(3),())


class TelegramConfigTests(unittest.TestCase):
    def test_load_password_free_config_and_reject_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"telegram.json"
            b={"user_id":USER,"provider":"crosstalk","account":ACCOUNT,"peer":PEER,"receive":False}
            obj={"bot_id":BOT,"bindings":[b]}
            path.write_text(json.dumps(obj),encoding="utf-8")
            self.assertEqual(load_telegram_config(path).bindings[0].destination,DEST)
            for bad in (dict(obj,token=TOKEN),dict(obj,bindings=[b,b]),dict(obj,bot_id=True)):
                path.write_text(json.dumps(bad),encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_telegram_config(path)

    @unittest.skipIf(os.name=="nt","POSIX permissions only")
    def test_nonprivate_state_dir_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"state";p.mkdir(mode=0o755);p.chmod(0o755)
            with self.assertRaises(PermissionError):
                UnifiedHost(ClientConfig(*configs()),p)
