"""Local rules and actual runtime/bridge gates; no public services or real data."""
from contextlib import closing
import hashlib
import http.client
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from client_config import ClientConfig,parse_config
from client_runtime import ClientRuntime
from connection_manager import ConnectionManager
from msnp_wire import text_payload
from outbound_policy import DEFAULT_POLICY,OutboundPolicy,PolicyRejected,SendBudget
from outbox import DurableOutbox,_SCHEMA,_EMAIL_SCHEMA
from test_client_config import good
from test_client_runtime import configs,ACCOUNT,PEER,wait_for
from test_email_adapter import ACTOR as EMAIL_ACTOR,ADMIN,GATEWAY,CONTACT
from test_telegram_bridge import Api,BridgeClient,ACTOR as TG_ACTOR,BOT,USER,DEST,TOKEN,update
from test_unified_host import ManagementFixture
from telegram_bot import TelegramBot
from telegram_bridge import Binding
from unified_host import UnifiedHost,TelegramConfig


class PolicyTests(unittest.TestCase):
    def test_high_risk_default_and_unicode_normalization(self):
        for text in ("I WILL KILL YOU", "I’m going to kill you", "我\u200b要殺了你", "ＳＥＮＤ　ＭＥ　ＮＵＤＥＳ",
                     "-----BEGIN PRIVATE KEY-----", "javascript:alert(0)",
                     "https://fixture:fixture@example.invalid/"):
            with self.subTest(text=text),self.assertRaises(PolicyRejected) as ctx:
                DEFAULT_POLICY.check(text)
            self.assertEqual(str(ctx.exception),"policy_blocked")

    def test_normal_discussion_is_not_blanket_blocked(self):
        for text in ("你好吗？","今天看医生，讨论性健康","I read about copyright and elections.",
                     "my email is example@example.invalid","https://example.invalid/info",
                     "the word kill is a verb","hello 👋","I will see you"):
            DEFAULT_POLICY.check(text)

    def test_owner_phrase_and_domain_rules(self):
        p=OutboundPolicy(("test blocked phrase",),("blocked.example.invalid",))
        for text in ("TEST  BLOCKED PHRASE","https://blocked.example.invalid.",
                     "https://child.blocked.example.invalid/path","www.blocked.example.invalid",
                     "https://%62locked.example.invalid/x","https://blocked.example.invalid\\path"):
            # www prefix on the configured domain, not on an unrelated domain
            if text.startswith("www."):
                self.assertTrue(text.endswith("blocked.example.invalid"))
            with self.assertRaises(PolicyRejected):
                p.check(text)
        p.check("https://blocked.example.invalid.good.example.invalid/")
        p.check("https://notblocked.example.invalid/")
        p.check("ordinary phrase")

    def test_config_no_disable_or_injected_regex(self):
        value=good()
        value["outbound_policy"]={"blocked_phrases":["operator fixture"],"blocked_domains":["blocked.example.invalid"]}
        cfg=parse_config(json.dumps(value).encode())
        with self.assertRaises(PolicyRejected):
            cfg.outbound_policy.check("operator fixture")
        for bad in ({"disabled":True},{"blocked_phrases":[""]},{"blocked_domains":["https://example.invalid/"]},
                    {"blocked_phrases":"string"},{"blocked_domains":[123]}):
            value["outbound_policy"]=bad
            with self.assertRaises(ValueError):
                parse_config(json.dumps(value).encode())
        # Configured phrase is literal, not attacker-controlled regex.
        p=OutboundPolicy(("a.*b",),())
        p.check("apple banana")
        with self.assertRaises(PolicyRejected):
            p.check("a.*b")

    def test_budget_per_peer_duplicate_and_account_bounds(self):
        class Clock:
            now=0
            def __call__(self):return self.now
        clock=Clock();b=SendBudget(clock=clock)
        for text in ("Hi","hi"," HI "):
            b.claim("crosstalk",ACCOUNT,PEER,text)
        with self.assertRaises(PolicyRejected) as ctx:
            b.claim("crosstalk",ACCOUNT,PEER,"HI")
        self.assertEqual(ctx.exception.code,"rate_limited")
        b.claim("selfhost","backup@example.invalid",PEER,"hi")
        clock.now=31
        b.claim("crosstalk",ACCOUNT,PEER,"hi")
        for i in range(6):
            b.claim("crosstalk",ACCOUNT,PEER,"different "+str(i))
        with self.assertRaises(PolicyRejected):
            b.claim("crosstalk",ACCOUNT,PEER,"another")
        for i in range(20):
            b.claim("crosstalk",ACCOUNT,f"person{i}@example.invalid","unique")
        with self.assertRaises(PolicyRejected):
            b.claim("crosstalk",ACCOUNT,"new@example.invalid","unique")
        clock.now=92
        b.claim("crosstalk",ACCOUNT,PEER,"hi")


class StorePolicyTests(unittest.TestCase):
    def test_migrate_old_db_and_cancel_unsafe_pending_before_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"old.sqlite";path.touch(mode=0o600)
            con=sqlite3.connect(path)
            try:
                for statement in (*_SCHEMA,*_EMAIL_SCHEMA):
                    con.execute(statement)
                con.execute("PRAGMA user_version=2")
                con.execute("INSERT INTO grants VALUES(?,?,?,?,1,1)",(EMAIL_ACTOR,*DEST))
                body="I will kill you"
                job_id="a"*32
                con.execute("""INSERT INTO jobs(id,actor,provider,account,peer,request_id,grant_epoch,body,
                    body_digest,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,'pending',1,1)""",
                    (job_id,EMAIL_ACTOR,*DEST,"old-request",1,body,hashlib.sha256(text_payload(body)).hexdigest()))
                con.commit()
            finally:con.close()
            store=DurableOutbox(path)
            try:
                job=store.status(EMAIL_ACTOR,job_id)
                self.assertEqual((job.status,job.rejection),("cancelled","policy_blocked"))
                self.assertIsNone(store.pending_body(EMAIL_ACTOR,job_id))
            finally:store.close()
            with closing(sqlite3.connect(path)) as con:
                self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0],6)
                self.assertIsNone(con.execute("SELECT body FROM jobs").fetchone()[0])

    def test_rule_change_does_not_resurrect_old_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"outbox.sqlite"
            with closing(DurableOutbox(path)) as store:
                store.grant(EMAIL_ACTOR,*DEST)
                job=store.enqueue(EMAIL_ACTOR,*DEST,"req","new operator phrase")
            with closing(DurableOutbox(path,outbound_policy=OutboundPolicy(("operator phrase",)))) as store:
                self.assertEqual(store.status(EMAIL_ACTOR,job.id).rejection,"policy_blocked")
            with closing(DurableOutbox(path)) as store:
                self.assertEqual(store.enqueue(EMAIL_ACTOR,*DEST,"req","new operator phrase").status,"cancelled")

    def test_legacy_invalid_control_body_is_cancelled_before_reservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"outbox.sqlite"
            with closing(DurableOutbox(path)) as store:
                store.grant(EMAIL_ACTOR,*DEST)
                job=store.enqueue(EMAIL_ACTOR,*DEST,"req","fixture")
            # Simulate a legacy release that allowed a C1 control byte.
            with closing(sqlite3.connect(path)) as db:
                with db:
                    db.execute("UPDATE jobs SET body=? WHERE id=?",("hello\x85world",job.id))
            with closing(DurableOutbox(path)) as store:
                self.assertEqual(store.status(EMAIL_ACTOR,job.id).rejection,"policy_blocked")
                self.assertIsNone(store.pending_body(EMAIL_ACTOR,job.id))

    def test_new_rejected_body_not_persisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            with closing(DurableOutbox(Path(tmp)/"outbox.sqlite")) as store:
                store.grant(EMAIL_ACTOR,*DEST)
                with self.assertRaises(PolicyRejected):
                    store.enqueue(EMAIL_ACTOR,*DEST,"req","我要杀了你")
                self.assertEqual(store.list_jobs(EMAIL_ACTOR),())


class CrossSourcePolicyTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.api=Api()
        self.clients=[]
        config=ClientConfig(*configs(),outbound_policy=OutboundPolicy(("operator forbidden fixture",)))
        def factory(*a,**kw):
            c=BridgeClient(*a,**kw);self.clients.append(c);return c
        def runtime(*a,**kw):
            return ClientRuntime(*a,**kw,_manager_factory=lambda p,b:ConnectionManager(p,b,_client_factory=factory))
        self.host=UnifiedHost(config,Path(folder.name)/"state",email_keys=(GATEWAY,ADMIN),email_port=0,
            telegram=TelegramConfig(BOT,(Binding(USER,*DEST),)),telegram_token=TOKEN,
            _runtime_factory=runtime,_bot_factory=lambda token,bot:TelegramBot(token,bot,_request=self.api)).start()
        self.addCleanup(self.host.close)
        wait_for(lambda:self.host.adapter_status()=={"email":"running","telegram":"running"})
        self.web=ManagementFixture(self.host);self.addCleanup(self.web.close)
        self.runtime=self.host.runtime
        self.runtime.grant_actor(EMAIL_ACTOR,*DEST).result(5)
        self.runtime.grant_actor(TG_ACTOR,*DEST).result(5)

    def email(self,body):
        conn=http.client.HTTPConnection(*self.host.email_address,timeout=5)
        try:
            conn.request("POST","/v1/im/send",json.dumps(dict(CONTACT,actor=EMAIL_ACTOR,body=body)),
                         {"Authorization":"Bearer "+GATEWAY,"Content-Type":"application/json"})
            with conn.getresponse() as res:
                return res.status,json.loads(res.read())
        finally:conn.close()

    def connect(self):
        self.web.post("/api/connect",{"provider":"crosstalk","password":"fixture","confirm_legacy_tcp":True})
        wait_for(lambda:self.runtime.snapshot().state=="online")
        ref=self.runtime.snapshot().connection
        self.runtime.open_chat(ref,PEER).result(5)
        return ref

    def test_all_sources_block_and_telegram_worker_keeps_running(self):
        ref=self.connect()
        bad="operator forbidden fixture"
        self.assertEqual(self.web.post("/api/send",{"generation":ref.generation,"peer":PEER,"body":bad}),
                         (403,{"error":"policy_blocked"}))
        self.assertEqual(self.email(bad),(403,{"error":"policy_blocked"}))
        self.api.updates=[update(1,bad),update(2,"ordinary Telegram text")]
        wait_for(lambda:len(self.runtime.list_jobs(TG_ACTOR).result(5))==1)
        wait_for(lambda:self.runtime.list_jobs(TG_ACTOR).result(5)[0].status=="sent")
        self.assertEqual(self.runtime.list_jobs(EMAIL_ACTOR).result(5),())
        self.assertEqual(self.host.adapter_status()["telegram"],"running")
        self.assertEqual(len([c for c in self.clients[0].calls if c[0]=="send"]),1)
        records=self.web.post("/api/events",{"after":0})[1]["records"]
        self.assertNotIn(bad,json.dumps(records))
        self.assertTrue(any(e["error"]=="policy_blocked" for e in records))

    def test_duplicate_budget_is_shared_between_web_email_telegram(self):
        ref=self.connect()
        msg="same fixture text"
        self.assertEqual(self.web.post("/api/send",{"generation":ref.generation,"peer":PEER,"body":msg})[0],202)
        wait_for(lambda:any(e.kind=="sent" for e in self.runtime.events().records))
        email_id=self.email(msg)[1]["job"]
        wait_for(lambda:self.runtime.job_status(EMAIL_ACTOR,email_id).result(5).status=="sent")
        self.api.updates=[update(1,msg)]
        wait_for(lambda:len(self.runtime.list_jobs(TG_ACTOR).result(5))==1)
        wait_for(lambda:self.runtime.list_jobs(TG_ACTOR).result(5)[0].status=="sent")
        self.assertEqual(self.web.post("/api/send",{"generation":ref.generation,"peer":PEER,"body":msg}),
                         (429,{"error":"rate_limited"}))
        queued=self.email(msg)[1]["job"]
        wait_for(lambda:self.runtime.job_status(EMAIL_ACTOR,queued).result(5).status=="cancelled")
        self.assertEqual(self.runtime.job_status(EMAIL_ACTOR,queued).result(5).rejection,"rate_limited")
        self.assertEqual(len([c for c in self.clients[0].calls if c[0]=="send"]),3)
        self.assertEqual(self.host.adapter_status()["email"],"running")
