import http.client
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from skyski_msn.core import Router
from skyski_msn.web import AdminServer

KEY="synthetic-admin-key-"+"x"*40


class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.r=Router(Path(self.tmp.name)/"data.sqlite");self.addCleanup(self.r.close)
        self.server=AdminServer(self.r,KEY,0)
        self.t=Thread(target=self.server.serve_forever,kwargs={"poll_interval":0.01});self.t.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown();self.t.join(3);self.server.server_close()

    def request(self,path,body=None,auth=True,origin=None):
        headers={}
        if auth:
            headers={"Authorization":"Bearer "+KEY,"X-Skyski-Request":"1"}
        if body is not None:
            headers["Content-Type"]="application/json"
            headers["Origin"]=origin or self.server.origin
        c=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=3)
        try:
            c.request("POST" if body is not None else "GET",path,json.dumps(body) if body is not None else None,headers)
            with c.getresponse() as r:return r.status,r.read(),dict(r.getheaders())
        finally:
            c.close()

    def test_shell_and_admin_api_auth(self):
        status,body,headers=self.request("/",auth=False)
        self.assertEqual(status,200)
        self.assertIn("Content-Security-Policy",headers)
        self.assertIn(b'data-page="dashboard"',body)
        self.assertEqual(self.request("/api/status",auth=False)[0],401)
        status,body,_=self.request("/api/status")
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body)["crosstalk"],"not_connected")

    def test_room_save_and_secret_not_disclosed(self):
        room=dict(key="private",name="Private",chat=-100,mode="hidden",code="secret1",
                  enabled=True,replay_seconds=60,replay_limit=2)
        self.assertEqual(self.request("/api/room",room,origin="http://external.invalid")[0],401)
        self.assertEqual(self.request("/api/room",room)[0],200)
        status,body,_=self.request("/api/rooms")
        self.assertEqual(status,200)
        self.assertNotIn(b"secret1",body)
        self.assertNotIn(b"codehash",body)
        self.assertEqual(json.loads(body)[0]["mode"],"hidden")

    def test_private_reply_queue_and_history(self):
        self.r.register_contact("a@example.invalid","A",eligible=True,online=True)
        self.r.receive_msn("1","a@example.invalid","private <script>")
        status,body,_=self.request("/api/private-reply",{"peer":"a@example.invalid","text":"reply"})
        self.assertEqual(status,200);self.assertEqual(json.loads(body)["status"],"queued")
        status,body,_=self.request("/api/history?kind=private&key=a%40example.invalid")
        self.assertEqual(status,200)
        self.assertEqual([x["body"] for x in json.loads(body)],["private <script>","reply"])


    def test_contact_actions_are_authenticated_queued_and_not_falsely_confirmed(self):
        body={"peer":"new@example.invalid","operation":"add"}
        self.assertEqual(self.request("/api/contact-action",body,auth=False)[0],401)
        self.assertEqual(self.request("/api/contact-action",body,origin="http://external.invalid")[0],401)
        status,raw,_=self.request("/api/contact-action",body)
        self.assertEqual(status,200)
        self.assertEqual(json.loads(raw)["status"],"queued")
        status,raw,_=self.request("/api/contact-actions")
        self.assertEqual(json.loads(raw)[0]["state"],"pending")
        self.assertEqual(self.request("/api/contact-action",body)[0],400)
        self.assertEqual(self.request("/api/contact-action",{**body,"verified":True})[0],400)


    def test_identity_unlink_authenticated_no_admin_forced_binding(self):
        import re
        peer="a@example.invalid"
        self.r.register_contact(peer,"A",eligible=True,online=True)
        reply=self.r.receive_msn_identity("1",peer,"/bind telegram 777")
        token=re.search(r"/bind accept ([A-Za-z0-9_-]{32})",reply)[1]
        self.r.receive_telegram_identity(bot=123,update=1,actor=777,name="TG",text="/bind accept "+token)
        rows=json.loads(self.request("/api/identities")[1])
        self.assertEqual(len({x["person"] for x in rows}),1)
        body={"platform":"telegram","identity":"777"}
        self.assertEqual(self.request("/api/identity-unlink",body,auth=False)[0],401)
        self.assertEqual(self.request("/api/identity-unlink",body,origin="http://external.invalid")[0],401)
        self.assertEqual(self.request("/api/identity-bind",body)[0],404)
        status,raw,_=self.request("/api/identity-unlink",body)
        self.assertEqual(status,200);self.assertTrue(json.loads(raw)["unlinked"])
        rows=json.loads(self.request("/api/identities")[1])
        self.assertEqual(len({x["person"] for x in rows}),2)
        self.assertNotIn(token,str(rows))
