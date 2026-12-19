"""Real IPv4 HTTP + actual runtime/SQLite using only synthetic MSN accounts."""
from dataclasses import replace
import http.client
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from client_config import ClientConfig
from client_runtime import ClientRuntime
from connection_manager import ConnectionManager
from email_adapter import EmailAPI,EmailDispatcher,EmailServer
from outbox import DurableOutbox,_SCHEMA
from test_client_runtime import ACCOUNT,PEER,configs,wait_for
from test_telegram_bridge import BridgeClient

GATEWAY = "G"*40
ADMIN = "A"*40
CONTACT = {"platform":"crosstalk","address":PEER}
ACTOR = "email:42"
OTHER = "email:43"
DEST = ("crosstalk",ACCOUNT,PEER)


class HTTPFixture:
    def __init__(self,runtime,config):
        self.server = EmailServer(EmailAPI(runtime,config,GATEWAY,ADMIN),0)
        self.thread = threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":0.01},daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join(5)
        self.server.server_close()

    def post(self,path,body,token=GATEWAY,*,raw=False,headers=None):
        conn = http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=6)
        try:
            hdr = {"Content-Type":"application/json"}
            if token is not None:
                hdr["Authorization"] = "Bearer "+token
            hdr.update(headers or {})
            conn.request("POST",path,body if raw else json.dumps(body),headers=hdr)
            with conn.getresponse() as response:
                self_status = response.status
                content = json.loads(response.read())
                assert response.getheader("Cache-Control") == "no-store"
                return self_status,content
        finally:
            conn.close()

    def grant_payload(self,actor=ACTOR,**contact):
        status,revision = self.post("/v1/admin/grant-snapshot",{},ADMIN)
        assert status == 200
        status,version = self.post("/v1/admin/grant-version",{"actor":actor},ADMIN)
        assert status == 200
        return dict(contact or CONTACT,actor=actor,allowed=True,expected_revision=revision["revision"],
                    expected_version=version["version"])


class EmailTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"outbox.sqlite"
        self.config = ClientConfig(*configs())
        self.clients = []
        self.runtime,self.http = self.make(self.config)

    def make(self,config):
        def factory(*a,**kw):
            c = BridgeClient(*a,**kw)
            self.clients.append(c)
            return c
        runtime = ClientRuntime(config.primary,config.backup,outbox_path=self.path,
                      _manager_factory=lambda p,b:ConnectionManager(p,b,_client_factory=factory)).start()
        self.addCleanup(runtime.shutdown)
        wait_for(lambda:runtime.snapshot().state=="offline")
        http = HTTPFixture(runtime,config)
        self.addCleanup(http.close)
        return runtime,http

    def grant(self,actor=ACTOR,**contact):
        payload = self.http.grant_payload(actor,**contact)
        self.assertEqual(self.http.post("/v1/admin/grant",payload,ADMIN)[0],200)
        return payload

    def send(self,actor=ACTOR,body="hello",**kw):
        return self.http.post("/v1/im/send",dict(CONTACT,actor=actor,body=body,**kw))

    def history(self,actor=ACTOR):
        return self.http.post("/v1/im/history",dict(CONTACT,actor=actor,limit=50))

    def online(self,provider="crosstalk"):
        ref = self.runtime.connect(provider,password="fixture",allow_legacy_tcp=True).result(5)
        wait_for(lambda:self.runtime.snapshot().state=="online")
        return ref

    def test_real_http_contract_send_and_ack(self):
        self.assertEqual(self.http.post("/v1/im/contacts",{"actor":ACTOR}),(200,{"contacts":[]}))
        self.assertEqual(self.send()[0],403)
        self.grant()
        self.assertEqual(self.http.post("/v1/im/contacts",{"actor":ACTOR}),(200,{"contacts":[CONTACT]}))
        status,job = self.send()
        self.assertEqual(status,202)
        self.assertEqual(job["status"],"pending")
        self.assertFalse(self.clients)
        self.assertEqual(self.history()[1]["outgoing"][0]["job"],job["job"])
        self.online()
        dispatcher = EmailDispatcher(self.runtime)
        self.assertEqual(dispatcher.cycle(),0)
        self.assertEqual(dispatcher.cycle(),1)
        wait_for(lambda:self.runtime.job_status(ACTOR,job["job"]).result(5).status=="sent")
        self.assertEqual(self.history()[1]["outgoing"][0]["status"],"sent")
        self.assertEqual(dispatcher.cycle(),0)
        self.assertEqual([c for c in self.clients[0].calls if c[0]=="send"],[("send",PEER)])

    def test_role_separation_and_bad_origin(self):
        for token in (None,"wrong",ADMIN):
            self.assertIn(self.send_with_token(token)[0],(401,403))
        self.assertEqual(self.http.post("/v1/admin/grant-snapshot",{},GATEWAY)[0],403)
        self.assertEqual(self.http.post("/v1/im/contacts",{"actor":ACTOR},headers={"Host":"example.invalid"})[0],403)
        self.assertEqual(self.http.post("/v1/im/contacts",{"actor":ACTOR},headers={"Origin":"https://example.invalid"})[0],403)
        with self.assertRaises(ValueError):
            EmailAPI(self.runtime,self.config,GATEWAY,GATEWAY)
        self.assertEqual(self.http.server.server_address[0],"127.0.0.1")

    def send_with_token(self,token):
        return self.http.post("/v1/im/send",dict(CONTACT,actor=ACTOR,body="hello"),token)

    def test_actor_and_provider_isolation(self):
        self.grant()
        self.assertEqual(self.send(actor=OTHER)[0],403)
        self.assertEqual(self.history(OTHER)[0],403)
        self.assertEqual(self.send(actor="telegram:42")[0],400)
        self.assertEqual(self.http.post("/v1/im/send",dict(CONTACT,actor=ACTOR,body="hello",platform="selfhost"))[0],403)
        self.assertEqual(self.http.post("/v1/im/send",dict(CONTACT,actor=ACTOR,body="hello",platform="escargot"))[0],400)
        self.grant(OTHER)
        self.send()
        self.assertEqual(self.history(OTHER)[1]["outgoing"],[])
        self.online("selfhost")
        self.assertEqual(EmailDispatcher(self.runtime).cycle(),0)
        self.assertFalse(any(c[0]=="send" for c in self.clients[0].calls))

    def test_stale_grant_and_whole_actor_revocation(self):
        old = self.grant()
        job = self.send()[1]["job"]
        stale = self.http.grant_payload()
        self.assertEqual(self.http.post("/v1/admin/revoke-actor",{"actor":ACTOR},ADMIN),
                         (200,{"revoked":1,"cancelled":1}))
        self.assertEqual(self.http.post("/v1/admin/grant",stale,ADMIN)[0],409)
        self.assertEqual(self.http.post("/v1/admin/grant",old,ADMIN)[0],409)
        self.assertEqual(self.history()[0],403)
        self.assertEqual(self.runtime.job_status(ACTOR,job).result(5).status,"cancelled")
        self.assertEqual(self.http.post("/v1/admin/revoke-actor",{"actor":ACTOR},ADMIN),
                         (200,{"revoked":0,"cancelled":0}))
        self.grant()
        self.online()
        self.assertEqual(EmailDispatcher(self.runtime).cycle(),0)

    def test_revocation_before_invitation_prevents_network_side_effect(self):
        self.grant()
        ref = self.online()
        job = self.send()[1]["job"]
        self.http.post("/v1/admin/revoke-actor",{"actor":ACTOR},ADMIN)
        self.assertFalse(self.runtime.open_job_chat(ref,ACTOR,job).result(5))
        self.assertFalse(any(c[0] in ("open","send") for c in self.clients[0].calls))

    def test_request_id_conflict_and_legacy_non_dedup(self):
        self.grant()
        a = self.send(request_id="fixed")
        b = self.send(request_id="fixed")
        self.assertEqual(a,b)
        self.assertEqual(self.send(body="changed",request_id="fixed")[0],409)
        self.assertNotEqual(self.send()[1]["job"],self.send()[1]["job"])
        self.assertEqual(len(self.runtime.list_jobs(ACTOR).result(5)),3)
        self.http.post("/v1/admin/revoke-actor",{"actor":ACTOR},ADMIN)
        self.assertEqual(self.send(request_id="fixed")[0],403)

    def test_malformed_requests_are_rejected(self):
        self.grant()
        for body in (" "*4,"x"*1200,"x\x00y","\ud800",123):
            self.assertEqual(self.send(body=body)[0],400)
        for raw in ('{"actor":"email:42","actor":"email:43"}','{"actor":NaN}', '[]', '{'):
            self.assertEqual(self.http.post("/v1/im/contacts",raw,raw=True)[0],400)
        self.assertEqual(self.http.post("/v1/im/contacts",{"actor":ACTOR,"unexpected":1})[0],400)
        self.assertEqual(self.http.post("/v1/im/contacts","x"*17000,raw=True)[0],400)
        self.assertEqual(self.runtime.list_jobs(ACTOR).result(5),())

    def test_removed_catalog_revokes_and_does_not_restore(self):
        self.grant()
        job = self.send()[1]["job"]
        stale = self.http.grant_payload()
        self.runtime.shutdown()
        reduced = ClientConfig(replace(self.config.primary,allowed_peers=frozenset()),self.config.backup)
        next_runtime,next_http = self.make(reduced)
        self.assertEqual(next_runtime.job_status(ACTOR,job).result(5).status,"cancelled")
        self.assertEqual(next_http.post("/v1/admin/grant",stale,ADMIN)[0],409)
        next_runtime.shutdown()
        next_runtime,next_http = self.make(self.config)
        self.assertEqual(next_http.post("/v1/im/contacts",{"actor":ACTOR})[1]["contacts"],[])
        self.assertEqual(next_http.post("/v1/im/send",dict(CONTACT,actor=ACTOR,body="hello"))[0],403)

    def test_revocation_fences_other_grant_changes(self):
        first = self.http.grant_payload()
        self.grant(OTHER)
        self.assertEqual(self.http.post("/v1/admin/grant",first,ADMIN)[0],409)
        # A zero-grant actor's revocation must still fence a stale request.
        first = self.http.grant_payload()
        self.http.post("/v1/admin/revoke-actor",{"actor":ACTOR},ADMIN)
        self.assertEqual(self.http.post("/v1/admin/grant",first,ADMIN)[0],409)

    def test_shutdown_fails_closed(self):
        self.grant()
        self.runtime.shutdown()
        self.assertEqual(self.send()[0],503)


class MigrationTests(unittest.TestCase):
    def test_version_one_db_migrates_and_keeps_existing_jobs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"old.sqlite"
            path.touch(mode=0o600)
            db = sqlite3.connect(path)
            try:
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute("PRAGMA user_version=1")
                db.execute("INSERT INTO grants VALUES(?,?,?,?,1,1)",(ACTOR,*DEST))
                db.commit()
            finally:
                db.close()
            store = DurableOutbox(path)
            try:
                store.configure_email_routes([DEST])
                self.assertTrue(store.granted(ACTOR,*DEST))
                job = store.email_enqueue(ACTOR,*DEST,"fixture","hello")
                self.assertEqual(job.status,"pending")
                self.assertEqual(store.email_contacts(ACTOR),(DEST,))
            finally:
                store.close()
