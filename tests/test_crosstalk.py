"""Protocol integration fixtures use real socketpairs; no live service is contacted."""
import json
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path

from skyski_msn.core import Router
from skyski_msn.crosstalk import EndpointPolicy,EndpointRejected,Notification,CrossTalkDriver
from skyski_msn.msnp import Wire,WireError,decode_text,encode_text
from skyski_msn.passport import Passport
from skyski_msn.telegram import TelegramBot,GroupAdapter
from skyski_msn.transport import MSNAdapter,DeliveryNotAttempted

BOT="robot@example.invalid"
PEER="peer@example.invalid"
OTHER="other@example.invalid"
IP="93.184.216.34"  # Fixture; never contacted.


class ScriptedEndpoints:
    def __init__(self,test,scripts):
        self.test=test
        self.scripts=list(scripts)
        self.errors=[]
        self.threads=[]
        self.sockets=[]
        self.endpoints=[]
        test.addCleanup(self.finish)
        self.policy=EndpointPolicy(resolve=lambda *args:[(None,None,None,None,(IP,1863))],connect=self.connect)

    def connect(self,endpoint,timeout):
        self.test.assertIn(endpoint,((IP,1863),(IP,1864),(IP,1865)))
        self.endpoints.append(endpoint)
        script=self.scripts.pop(0)
        client,server=socket.socketpair()
        self.sockets.extend((client,server))
        def run():
            try:
                script(Wire(server))
            except BaseException as exc:
                self.errors.append(exc)
            finally:
                server.close()
        worker=threading.Thread(target=run,daemon=True)
        worker.start()
        self.threads.append(worker)
        return client

    def finish(self):
        for sock in self.sockets:
            sock.close()
        for worker in self.threads:
            worker.join(6)
            self.test.assertFalse(worker.is_alive())
        self.test.assertFalse(self.errors,self.errors)
        self.test.assertFalse(self.scripts)


class TestPassport(unittest.TestCase):
    def test_twn_https_nexus_auth_and_encode(self):
        calls=[]
        def request(url,headers):
            calls.append((url,headers))
            if len(calls)==1:
                return 200,[("PassportURLs","DALogin=pp.login.ugnet.xyz/login2.srf")]
            if len(calls)==2:
                return 302,[("Location","/login")]
            return 200,[("Authentication-Info","Passport1.4 da-status=success,from-PP='t=fixture&p=fixture'")]
        p=Passport(request=request)
        self.assertEqual(p.ticket(BOT,"a,b % / 中文","lc=1033,id=507"),"t=fixture&p=fixture")
        self.assertEqual(calls[0][1],{})
        header=calls[1][1]["Authorization"]
        self.assertIn("sign-in=robot%40example.invalid",header)
        self.assertIn("pwd=a%2Cb%20%25%20%2F%20%E4%B8%AD%E6%96%87",header)
        self.assertEqual(calls[1][1],calls[2][1])

    def test_authentication_info_variant_requires_valid_opaque_ticket(self):
        for header in (
            "from-PP='t=fixture&p=fixture'",
            "da-status=success,from-PP=t=fixture&p=fixture",
            "Passport1.4,da-status=success,from-PP='t=fixture&p=fixture'",
            '"Passport1.4 da-status=success,from-PP=\'t=fixture&p=fixture\'"',
            '"Passport1.4": da-status = success, from-PP = "t=fixture&p=fixture"',
            "Passport 1.4 da-status=success,tname=auth,tname=profile,from-PP=t=fixture&p=fixture",
            'Passport1.4 da-status=success,from-PP="t=fixture&p=fixture"',
        ):
            with self.subTest(header=header):
                def req(url,headers):
                    return (200,[("Authentication-Info",header)]) if headers else (200,[("PassportURLs","DALogin=pp.login.ugnet.xyz/login")])
                self.assertEqual(Passport(request=req).ticket(BOT,"fixture","lc=1033"),"t=fixture&p=fixture")
        for header in (
            "Basic from-PP=t=fixture",
            "da-status=failed,from-PP=t=fixture",
            "da-status=success",
            "from-PP='wrong",
            "from-PP=t=fixture,FROM-PP=t=other",
        ):
            with self.subTest(header=header):
                def req(url,headers):
                    return (200,[("Authentication-Info",header)]) if headers else (200,[("PassportURLs","DALogin=pp.login.ugnet.xyz/login")])
                with self.assertRaises(WireError):
                    Passport(request=req).ticket(BOT,"fixture","lc=1033")

    def test_schema_diagnostic_never_prints_unknown_prefix_or_opaque_ticket(self):
        from skyski_msn.passport import auth_fields,PassportResponseError
        with self.assertRaises(PassportResponseError) as caught:
            auth_fields("PRIVATEIDENTITY x from-PP='t=VERYSECRET'")
        self.assertNotIn("privateidentity",caught.exception.safe_description.lower())
        self.assertNotIn("verysecret",caught.exception.safe_description.lower())
        self.assertIn("from-pp",caught.exception.safe_description)

    def test_real_discovered_login_host_uses_distinct_tls_connection(self):
        from skyski_msn.passport import Passport
        received=[]
        def request(url,headers):
            received.append((url,headers))
            if not headers:
                return 200,[("PassportURLs","DALogin=ctas.login.ugnet.xyz/login2.srf")]
            return 200,[("Authentication-Info","Passport1.4 da-status=success,from-PP='t=fixture&p=fixture'")]
        self.assertEqual(Passport(request=request).ticket(BOT,"fixture","lc=1033"),"t=fixture&p=fixture")
        self.assertEqual(received[0],("https://pp.login.ugnet.xyz/rdr/pprdr.asp",{}))
        self.assertEqual(received[1][0],"https://ctas.login.ugnet.xyz/login2.srf")
        self.assertIn("pwd=fixture",received[1][1]["Authorization"])
        response=MagicMock()
        response.status=401;response.getheaders.return_value=[]
        with patch("skyski_msn.passport.http.client.HTTPSConnection") as connection:
            connection.return_value.getresponse.return_value=response
            Passport()._https("https://ctas.login.ugnet.xyz/login2.srf",{})
            self.assertEqual(connection.call_args.args,("ctas.login.ugnet.xyz",443))
            self.assertEqual(connection.return_value.request.call_args.args,("GET","/login2.srf"))
        for endpoint in ("https://ctas.login.ugnet.xyz.evil.invalid/login2.srf",
                         "http://ctas.login.ugnet.xyz/login2.srf",
                         "https://another.login.ugnet.xyz/login2.srf"):
            with self.assertRaisesRegex(WireError,"passport_untrusted_url"):
                Passport()._safe_url(endpoint)

    def test_no_password_to_untrusted_hosts_or_insecure_urls(self):
        for endpoint in ("https://other.invalid/login","http://pp.login.ugnet.xyz/login",
                         "https://pp.login.ugnet.xyz@other.invalid/login","https://pp.login.ugnet.xyz:444/login"):
            with self.subTest(endpoint=endpoint):
                calls=[]
                def req(url,headers):
                    calls.append(headers)
                    return 200,[("PassportURLs","DALogin="+endpoint)]
                with self.assertRaisesRegex(WireError,"passport_untrusted_url"):
                    Passport(request=req).ticket(BOT,"secret","lc=1033")
                self.assertEqual(calls,[{}])

    def test_challenge_cannot_override_credentials_or_inject(self):
        for challenge in ("lc=1033,pwd=bad","lc=1033,LC=999","lc=1033\r\nX-Injected: yes"):
            with self.subTest(challenge=challenge):
                with self.assertRaises(WireError):
                    Passport(request=lambda *_:self.fail("must not connect")).ticket(BOT,"secret",challenge)

    def test_redirect_to_other_host_is_rejected_without_second_auth(self):
        calls=[]
        def req(url,headers):
            calls.append(url)
            return (200,[("PassportURLs","DALogin=pp.login.ugnet.xyz/login")]) if len(calls)==1 else (302,[("Location","https://evil.invalid/")])
        with self.assertRaisesRegex(WireError,"passport_untrusted_url"):
            Passport(request=req).ticket(BOT,"a-password","lc=1033")
        self.assertEqual(len(calls),2)


class TestCrossTalk(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.router=Router(Path(self.tmp.name)/"state.sqlite")
        self.addCleanup(self.router.close)
        self.router.save_room("main","Test group",-100)
        self.auth_calls=[]

    def passport(self):
        def req(url,headers):
            self.auth_calls.append((url,headers))
            if not headers:
                return 200,[("PassportURLs","DALogin=pp.login.ugnet.xyz/login2.srf")]
            return 200,[("Authentication-Info","Passport1.4 da-status=success,from-PP='t=mock&p=mock'")]
        return Passport(request=req)

    def handshake(self,wire,redirect=False):
        ver=wire.read();self.assertEqual(ver.command,"VER")
        wire.send("VER",ver.args[0],"MSNP9","CVR0")
        cvr=wire.read();self.assertEqual(cvr.command,"CVR")
        self.assertEqual(cvr.args[-1],BOT)
        wire.send("CVR",cvr.args[0],"6.0.0602")
        usr=wire.read()
        self.assertEqual(usr.args[1:],("TWN","I",BOT))
        if redirect:
            wire.send("XFR",usr.args[0],"NS",IP+":1864","0",IP+":1863")
            return
        wire.send("USR",usr.args[0],"TWN","S","lc=1033,id=507")
        auth=wire.read()
        self.assertEqual(auth.args[1:],("TWN","S","t=mock&p=mock"))
        self.assertNotIn("PASSWORD_FIXTURE",str(auth))
        wire.send("USR",auth.args[0],"OK",BOT,"Robot","1","0")
        syn=wire.read();self.assertEqual(syn.command,"SYN")
        wire.send("SYN",syn.args[0],17,3,1)
        wire.send("GTC","A")
        wire.send("LSG",0,"Contacts",0)
        wire.send("LST",PEER,"Peer%20Name",3,0)
        wire.send("LST",OTHER,"Blocked",7,0)
        wire.send("LST","reverse@example.invalid","Reverse",8)
        chg=wire.read();self.assertEqual(chg.command,"CHG")
        wire.send("ILN",chg.args[0],"NLN",PEER,"Peer%20Name",0)
        wire.send("CHG",chg.args[0],"NLN",0)

    def test_login_roster_presence_inbound_and_bidirectional_group(self):
        release=threading.Event()
        self.addCleanup(release.set)
        def ns(wire):
            self.handshake(wire)
            wire.send("CHL",0,"15570131571988941333")
            qry=wire.read()
            self.assertEqual(qry.command,"QRY")
            self.assertEqual(qry.payload,b"8f2f5a91b72102cd28355e9fc9000d6e")
            wire.send("QRY",qry.args[0])
            # Reverse-only and blocked users never create a switchboard.
            wire.send("RNG",1,IP+":1863","CKI","blocked-ticket",OTHER,"Blocked")
            wire.send("RNG",2,IP+":1863","CKI","private-ticket",PEER,"Peer")
            release.wait(10)

        ready=threading.Event()
        def sb(wire):
            ans=wire.read()
            self.assertEqual(ans.args,("1",BOT,"private-ticket","2"))
            wire.send("IRO",1,1,1,PEER,"Peer")
            wire.send("ANS",1,"OK")
            wire.send("MSG",PEER,"Peer",payload=encode_text("/join main"))
            msg=wire.read();self.assertIn("main",decode_text(msg.payload))
            wire.send("ACK",msg.args[0])
            wire.send("MSG",PEER,"Peer",payload=encode_text("来自MSN的消息 😀"))
            msg=wire.read();self.assertEqual(decode_text(msg.payload),"[TELEGRAM] Telegram Friend: reply")
            wire.send("ACK",msg.args[0])
            ready.set()
            release.wait(10)

        fixture=ScriptedEndpoints(self,[lambda w:self.handshake(w,redirect=True),ns,sb])
        # Stale entries were eligible before this fresh authoritative snapshot.
        self.router.register_contact("deleted@example.invalid","Old",eligible=True,online=True)
        driver=CrossTalkDriver(self.router,BOT,fixture.policy,self.passport())
        self.addCleanup(driver.close)
        driver.login("PASSWORD_FIXTURE")
        self.assertEqual(fixture.endpoints[:2],[(IP,1863),(IP,1864)])
        roster={r["address"]:r for r in self.router.contacts()}
        self.assertEqual(roster[PEER]["online"],1)
        self.assertEqual(roster[OTHER]["eligible"],0)
        self.assertEqual(roster["reverse@example.invalid"]["eligible"],0)
        self.assertEqual(roster["deleted@example.invalid"]["eligible"],0)

        adapter=MSNAdapter(self.router,driver)
        for _ in range(40):
            driver.poll()
            if any(r["address"]==PEER and r["room"]=="main" for r in self.router.contacts()):
                break
        self.assertTrue(adapter.send_one())
        for _ in range(30):
            driver.poll()
            if self.router.admin_history("room","main"):
                break

        class FixtureTelegram:
            def __init__(self):
                self.sent=[]
            def __call__(self,method,params,timeout):
                if method=="getMe": result={"id":123,"is_bot":True,"can_read_all_group_messages":True}
                elif method=="getWebhookInfo": result={"url":""}
                elif method=="getChat": result={"id":-100,"type":"supergroup"}
                elif method=="getChatMember": result={"user":{"id":123},"status":"member"}
                elif method=="sendMessage":
                    self.sent.append(params)
                    result={"message_id":101,"chat":{"id":-100,"type":"supergroup"}}
                elif method=="getUpdates":
                    result=[{"update_id":7,"message":{"message_id":102,"chat":{"type":"supergroup","id":-100},
                        "from":{"id":456,"is_bot":False,"first_name":"Telegram Friend"},"text":"reply"}}]
                else:raise AssertionError(method)
                return 200,json.dumps({"ok":True,"result":result}).encode()
        api=FixtureTelegram()
        telegram=TelegramBot("123:synthetic",123,request=api)
        telegram.preflight([-100])
        tg=GroupAdapter(telegram,self.router)
        self.assertTrue(tg.send_one())
        self.assertEqual(api.sent[0]["chat_id"],-100)
        self.assertEqual(api.sent[0]["text"],"[MSN] Peer Name: 来自MSN的消息 😀")
        self.assertEqual(tg.poll_once(timeout=0),1)
        self.assertTrue(adapter.send_one())
        self.assertTrue(ready.wait(2))
        self.assertEqual([r["body"] for r in self.router.admin_history("room","main")],["来自MSN的消息 😀","reply"])
        self.assertEqual(self.router.status()["deliveries"].get("sent"),3)
        release.set()

    def test_outbound_switchboard_and_list_server_mutation(self):
        release=threading.Event()
        self.addCleanup(release.set)
        def ns(wire):
            self.handshake(wire)
            fl=wire.read()
            self.assertEqual(fl.command,"ADD")
            self.assertEqual(fl.args[1:],("FL","new@example.invalid","new%40example.invalid","0"))
            wire.send("ADD",fl.args[0],"FL",18,"new@example.invalid","New",0)
            add=wire.read()
            self.assertEqual(add.command,"ADD")
            self.assertEqual(add.args[1:3],("BL",PEER))
            wire.send("ADD",add.args[0],"BL",18,PEER,"Peer")
            rem=wire.read()
            self.assertEqual(rem.args[1:],("BL",PEER))
            wire.send("REM",rem.args[0],"BL",19,PEER)
            wire.send("NLN","NLN",PEER,"Peer",0)
            xfr=wire.read()
            self.assertEqual(xfr.args[1:],("SB",))
            wire.send("XFR",xfr.args[0],"SB",IP+":1865","CKI","outbound-ticket")
            release.wait(10)
        def sb(wire):
            usr=wire.read();self.assertEqual(usr.args,("1",BOT,"outbound-ticket"))
            wire.send("USR",1,"OK",BOT,"Robot")
            cal=wire.read();self.assertEqual(cal.args,("2",PEER))
            wire.send("CAL",2,"RINGING",3)
            wire.send("JOI",PEER,"Peer",0)
            msg=wire.read();self.assertEqual(decode_text(msg.payload),"one")
            wire.send("ACK",msg.args[0])
            release.wait(10)
        fixture=ScriptedEndpoints(self,[ns,sb])
        driver=CrossTalkDriver(self.router,BOT,fixture.policy,self.passport())
        self.addCleanup(driver.close)
        driver.login("PASSWORD_FIXTURE")
        with self.assertRaisesRegex(WireError,"invalid_list_group"):
            driver.ns.modify_list("ADD","FL","new@example.invalid",group=999)
        driver.ns.modify_list("ADD","FL","new@example.invalid",group=0)
        self.assertTrue(driver.ns.contacts["new@example.invalid"].eligible)
        driver.ns.modify_list("ADD","BL",PEER)
        self.assertFalse(driver.ns.contacts[PEER].eligible)
        driver.ns.modify_list("REM","BL",PEER)
        self.assertTrue(driver.ns.contacts[PEER].eligible)
        driver.poll()
        self.assertTrue(driver.send_private(PEER,"one"))
        release.set()

    def test_snapshot_incomplete_does_not_erase_existing_memberships(self):
        self.router.register_contact(PEER,"Peer",eligible=True,online=True)
        self.router.receive_msn("old",PEER,"/join main")
        def ns(wire):
            ver=wire.read();wire.send("VER",ver.args[0],"MSNP9")
            cvr=wire.read();wire.send("CVR",cvr.args[0],"6.0.0602")
            usr=wire.read();wire.send("USR",usr.args[0],"TWN","S","lc=1033")
            auth=wire.read();wire.send("USR",auth.args[0],"OK",BOT)
            syn=wire.read();wire.send("SYN",syn.args[0],5,2,0)
            wire.send("LST",PEER,"Peer",3)
            # Close before second contact. Must not publish partial roster.
        fixture=ScriptedEndpoints(self,[ns])
        driver=CrossTalkDriver(self.router,BOT,fixture.policy,self.passport())
        self.addCleanup(driver.close)
        with self.assertRaises(WireError):
            driver.login("PASSWORD_FIXTURE")
        self.assertEqual(self.router.contacts()[0]["room"],"main")

    def test_rejected_redirect_reports_only_public_service_metadata(self):
        policy=EndpointPolicy(resolve=lambda *_:[(None,None,None,None,(IP,1863))],
                              connect=lambda *_args,**_kwargs:self.fail("must never connect"))
        policy.initialize()
        with self.assertRaises(EndpointRejected) as caught:
            policy.open("ms.msgrsvcs.ctsrv.xyz:1865")
        self.assertEqual(caught.exception.public_host,"ms.msgrsvcs.ctsrv.xyz")
        self.assertEqual(caught.exception.public_port,"1865")
        with self.assertRaises(EndpointRejected) as caught:
            policy.open("person@example.invalid:12345")
        self.assertEqual(caught.exception.public_host,"(unrecognized hostname)")

    def test_verified_dispatch_address_failover_and_alternate_port(self):
        seen=[]
        a,b=socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        def connect(endpoint,timeout):
            seen.append(endpoint)
            if endpoint[0]=="8.8.8.8":
                raise OSError("fixture unavailable")
            return a
        policy=EndpointPolicy(resolve=lambda *_:[
            (None,None,None,None,("8.8.8.8",1863)),
            (None,None,None,None,(IP,1863))],connect=connect)
        policy.initialize()
        wire=policy.open("ms.msgrsvcs.ctsrv.xyz:1864")
        self.assertEqual(seen,[("8.8.8.8",1864),(IP,1864)])
        wire.close()

    def test_legacy_redirect_not_trusted_by_default(self):
        policy=EndpointPolicy(resolve=lambda *_:[(None,None,None,None,(IP,1863))],
                              connect=lambda *_args,**_kwargs:self.fail("must never connect"))
        policy.initialize()
        with self.assertRaises(WireError):
            policy.open("1.1.1.1:1865",switchboard=True)
        for endpoint in ("127.0.0.1:1863","other.invalid:1863","1.1.1.1:1863","1.1.1.1:1864",IP+":443"):
            with self.assertRaises(WireError):
                policy.open(endpoint)

    def test_known_unsent_returns_to_queue(self):
        self.router.register_contact(PEER,"Peer",eligible=True,online=True)
        self.router.admin_reply(PEER,"unsent")
        class Driver:
            def send_private(self,peer,text):
                raise DeliveryNotAttempted("not_open")
        with self.assertRaises(DeliveryNotAttempted):
            MSNAdapter(self.router,Driver()).send_one()
        self.assertIsNone(self.router.claim("msn"))
        now=self.router.now()
        self.router.clock=lambda:now+5
        self.assertEqual(self.router.claim("msn").body,"unsent")
