"""Identity controls: independently authenticated transport fixtures, never live accounts."""
import hashlib
import json
import re
import tempfile
from pathlib import Path
import unittest
from skyski_msn.core import Router, RuleError
from skyski_msn.telegram import TelegramBot, GroupAdapter
from skyski_msn.crosstalk import CrossTalkDriver, Contact
from test_telegram import FakeAPI, update

ALICE="alice@example.invalid"
BOB="bob@example.invalid"
BOT=123
MC="1de3acd0-35f4-458e-a4e4-123456789abc"


def code(reply):
    return re.search(r"/bind accept ([A-Za-z0-9_-]{32})",reply)[1]


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock=100000
        self.path=Path(self.tmp.name)/"state.sqlite"
        self.r=Router(self.path,clock=lambda:self.clock)
        self.addCleanup(lambda:self.r.close())
        self.r.save_room("a","A",-100)
        for peer in (ALICE,BOB):
            self.r.register_contact(peer,peer.split("@")[0],eligible=True,online=True,flags=3)
        self.serial=0

    def msn(self,text,peer=ALICE):
        self.serial+=1
        return self.r.receive_msn_identity("msn"+str(self.serial),peer,text)

    def tg(self,text,actor=777):
        self.serial+=1
        return self.r.receive_telegram_identity(bot=BOT,update=self.serial,actor=actor,name="TG "+str(actor),text=text)

    def persons(self):
        return {(x["platform"],x["identity"]):x["person"] for x in self.r.identities()}

    def test_exact_target_single_use_and_no_secret_at_rest(self):
        token=code(self.msn("/bind telegram 777"))
        rows=self.r.db.execute("SELECT * FROM identity_requests").fetchall()
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["digest"],hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token,str([dict(x) for x in rows]))
        self.assertIn("Invalid",self.tg("/bind accept "+token,888))
        self.assertNotEqual(self.persons()["msn",ALICE],self.persons()["telegram","888"])
        self.assertIn("Identity bound",self.tg("/bind accept "+token))
        self.assertEqual(self.persons()["msn",ALICE],self.persons()["telegram","777"])
        self.assertIn("Invalid",self.tg("/bind accept "+token))
        self.assertEqual(self.r.db.execute("SELECT count(*) FROM messages").fetchone()[0],0)
        self.assertEqual(self.r.db.execute("SELECT count(*) FROM outbox").fetchone()[0],0)
        self.assertEqual(self.r.db.execute("SELECT count(*) FROM identity_requests").fetchone()[0],0)

    def test_expiry_replacement_restart_cancel(self):
        old=code(self.msn("/bind telegram 777"))
        final=code(self.msn("/bind telegram 777"))
        self.assertIn("Invalid",self.tg("/bind accept "+old))
        self.r.close()
        self.r=Router(self.path,clock=lambda:self.clock)
        self.assertIn("Identity bound",self.tg("/bind accept "+final))
        self.msn("/unbind")
        exp=code(self.msn("/bind telegram 777"))
        self.clock+=300
        self.assertIn("Invalid",self.tg("/bind accept "+exp))
        fresh=code(self.msn("/bind telegram 777"))
        self.msn("/bind cancel")
        self.assertIn("Invalid",self.tg("/bind accept "+fresh))

    def test_conflicting_platforms_and_group_change_cancel(self):
        token=code(self.msn("/bind telegram 777"))
        self.tg("/bind accept "+token)
        conflict=code(self.msn("/bind telegram 888"))
        self.assertIn("conflict",self.tg("/bind accept "+conflict,888))
        self.assertNotEqual(self.persons()["msn",ALICE],self.persons()["telegram","888"])
        other=code(self.tg("/bind msn "+BOB,888))
        self.assertIn("Identity bound",self.msn("/bind accept "+other,BOB))
        self.assertIn("conflict",self.msn("/bind accept "+code(self.tg("/bind msn "+BOB)),BOB))
        self.assertEqual(self.msn("/unbind"),"Identity unlinked.")
        self.assertNotEqual(self.persons()["msn",ALICE],self.persons()["telegram","777"])

    def test_block_and_delete_cannot_complete_pending_proof(self):
        first=code(self.msn("/bind telegram 777"))
        self.r.queue_contact_action(ALICE,"block")
        self.assertIn("Invalid",self.tg("/bind accept "+first))
        with self.assertRaises(RuleError):
            self.msn("/bind telegram 777")

    def test_unlink_cancels_pending_requests_and_preserves_history(self):
        token=code(self.msn("/bind telegram 777"))
        self.tg("/bind accept "+token)
        self.r.receive_msn("private",ALICE,"private message")
        self.r.minecraft_binding_enabled=True
        pending=code(self.tg("/bind minecraft "+MC))
        self.assertTrue(self.r.unlink_identity("msn",ALICE))
        self.assertIn("Invalid",self.r.minecraft_identity_control(MC,"MC","/bind accept "+pending))
        self.assertEqual(self.r.admin_history("private",ALICE)[0]["body"],"private message")
        self.assertFalse(self.r.unlink_identity("msn",ALICE))

    def test_minecraft_disabled_and_no_group_proof(self):
        self.assertIn("not enabled",self.msn("/bind minecraft "+MC))
        with self.assertRaises(RuleError):
            self.r.minecraft_identity_control(MC,"MC","/identity")
        token=code(self.msn("/bind telegram 777"))
        self.assertEqual(self.r.receive_telegram(bot=BOT,update=1,chat=-100,message=1,actor=777,
                    name="TG",text="/bind accept "+token),"ignored")
        self.assertNotIn(("telegram","777"),self.persons())
        self.assertEqual(self.r.admin_history("room","a"),[])

    def test_rate_limits_and_invalid_input(self):
        for _ in range(8):
            self.assertIn("Invalid",self.tg("/bind accept x"))
        self.assertIn("Too many",self.tg("/identity"))
        self.clock+=60
        self.assertIn("Your telegram ID",self.tg("/identity"))
        self.assertIn("Invalid",self.tg("/bind telegram "+"8"*300))
        self.assertIn("Invalid",self.tg("/bind minecraft playername"))

    def test_telegram_adapter_private_controls_never_group_or_chat_relay(self):
        class PrivateAPI(FakeAPI):
            def __call__(self,method,params,timeout):
                if method=="sendMessage" and params["chat_id"]>0:
                    self.calls.append((method,params))
                    return 200,json.dumps({"ok":True,"result":{"message_id":99,"chat":{"id":params["chat_id"],"type":"private"}}}).encode()
                return super().__call__(method,params,timeout)
        api=PrivateAPI()
        bot=TelegramBot("123:fixture",BOT,bridge_bot_ids=[888],request=api)
        bot.preflight([-100])
        token=code(self.msn("/bind telegram 777"))
        def direct(n,actor=777,**kw):
            return update(n,chat=777,actor=actor,chat_type="private",text="/bind accept "+token,**kw)
        api.batch=[update(1,actor=777,text="/bind accept "+token),
                   direct(2,actor=888),direct(3,bot=True),direct(4,forward_origin={"type":"user"}),
                   update(5,chat=777,actor=777,chat_type="private",text="ordinary private message"),
                   direct(6)]
        adapter=GroupAdapter(bot,self.r)
        self.assertEqual(adapter.poll_once(),0)
        sends=[p for m,p in api.calls if m=="sendMessage"]
        self.assertEqual(len(sends),1)
        self.assertEqual(sends[0]["chat_id"],777)
        self.assertIn("Identity bound",sends[0]["text"])
        self.assertEqual(self.persons()["msn",ALICE],self.persons()["telegram","777"])
        self.assertEqual(adapter.poll_once(),0)
        self.assertEqual(len([1 for m,p in api.calls if m=="sendMessage"]),1)
        self.assertEqual(self.r.db.execute("SELECT count(*) FROM messages").fetchone()[0],0)

    def test_driver_identity_command_private_reply_only(self):
        class Session:
            def __init__(self): self.sent=[]
            def send_text(self,text): self.sent.append(text);return True
        driver=CrossTalkDriver(self.r,"robot@example.invalid",None,None)
        driver.ns.contacts[ALICE]=Contact(ALICE,"Alice",3,True)
        session=Session()
        driver.sessions[ALICE]=session
        driver._incoming(ALICE,"/bind telegram 777")
        token=code(session.sent[0])
        self.assertIn("Identity bound",self.tg("/bind accept "+token))
        driver._incoming(ALICE,"/identity")
        self.assertIn("telegram",session.sent[-1])
        self.assertEqual(self.r.db.execute("SELECT count(*) FROM outbox").fetchone()[0],0)

    def test_live_request_selector_rejects_unrelated_group_or_old_command(self):
        from tools.check_identity_live import select_request
        from tools.check_crosstalk_private import AcceptanceError
        bot=TelegramBot("123:fixture",BOT,request=FakeAPI())
        def req(n,**kw):
            return update(n,chat=777,actor=777,chat_type="private",text="/bind msn "+ALICE,**kw)
        recent=req(1,date=self.clock)
        wrong=update(2,actor=777,text="/bind msn "+ALICE,date=self.clock)
        old=req(3,date=self.clock-3601)
        self.assertEqual(select_request(bot,[recent,wrong,old],{ALICE},self.clock)[0],recent)
        for rows in ([wrong,old],[recent,req(4,date=self.clock)]):
            with self.assertRaises(AcceptanceError):
                select_request(bot,rows,{ALICE},self.clock)
