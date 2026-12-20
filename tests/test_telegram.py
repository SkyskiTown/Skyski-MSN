import json
import tempfile
import unittest
from pathlib import Path
from skyski_msn.core import Router
from skyski_msn.telegram import TelegramBot,GroupAdapter,TelegramFailure


class FakeAPI:
    def __init__(self):
        self.calls=[]
        self.batch=[]
        self.webhook=""
        self.forum=False
        self.result_chat=-100
        self.failure=None

    def __call__(self,method,params,timeout):
        self.calls.append((method,params))
        if method=="getMe": result={"id":123,"is_bot":True,"can_read_all_group_messages":True}
        elif method=="getWebhookInfo": result={"url":self.webhook}
        elif method=="getChat": result={"id":params["chat_id"],"type":"supergroup","is_forum":self.forum}
        elif method=="getChatMember": result={"user":{"id":123},"status":"member"}
        elif method=="getUpdates": result=self.batch
        elif method=="sendMessage":
            if self.failure:
                return self.failure
            result={"message_id":9,"chat":{"id":self.result_chat,"type":"supergroup"}}
        else: raise AssertionError(method)
        return 200,json.dumps({"ok":True,"result":result}).encode()


def update(ident,chat=-100,actor=999,bot=False,chat_type="supergroup",**extra):
    return {"update_id":ident,"message":{"message_id":ident,"chat":{"type":chat_type,"id":chat},
              "from":{"id":actor,"is_bot":bot,"first_name":"Name"},"text":"hello",**extra}}


class TelegramTests(unittest.TestCase):
    def setUp(self):
        self.api=FakeAPI()
        self.bot=TelegramBot("123:synthetic",123,bridge_bot_ids=[777],request=self.api)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.r=Router(Path(self.tmp.name)/"data.sqlite");self.addCleanup(self.r.close)
        self.r.save_room("a","A",-100)
        self.r.register_contact("a@example.invalid","A",eligible=True,online=True)
        self.r.receive_msn("1","a@example.invalid","/join a")
        j=self.r.claim("msn");self.r.finish(j.id,"sent")

    def test_preflight_no_messages_and_active_webhook_fault(self):
        self.api.webhook="https://private.invalid"
        with self.assertRaisesRegex(TelegramFailure,"telegram_webhook_active"):
            self.bot.preflight([-100])
        self.assertEqual([m for m,_ in self.api.calls],["getMe","getWebhookInfo"])
        self.api.webhook="";self.api.forum=True
        with self.assertRaisesRegex(TelegramFailure,"telegram_not_plain_group"):
            self.bot.preflight([-100])
        self.assertFalse(self.bot.ready)

    def test_only_normal_group_messages_and_explicit_bridge_bot(self):
        self.bot.preflight([-100])
        self.api.batch=[
            update(1),update(2,999,chat_type="private"),update(3,actor=123,bot=True),
            update(4,actor=888,bot=True),update(5,actor=777,bot=True),
            update(6,message_thread_id=1,is_topic_message=True),
            update(7,chat=-999),update(8,chat_type="channel"),
            update(9,sender_chat={"id":-100}),update(10)]
        adapter=GroupAdapter(self.bot,self.r)
        self.assertEqual(adapter.poll_once(),3)
        self.assertEqual(self.r.cursor_plan(123),11)
        self.assertEqual([r["source"] for r in self.r.admin_history("room","a")],
                         ["telegram","minecraft-relay","telegram"])
        self.assertEqual(self.r.admin_history("private","a@example.invalid"),[])
        self.assertEqual(adapter.poll_once(),0)

    def test_send_to_negative_group_only_no_thread(self):
        self.bot.preflight([-100]); self.r.receive_msn("2","a@example.invalid","hello")
        self.assertTrue(GroupAdapter(self.bot,self.r).send_one())
        sent=[p for m,p in self.api.calls if m=="sendMessage"]
        self.assertEqual(sent,[{"chat_id":-100,"text":"[MSN] A: hello","link_preview_options":{"is_disabled":True}}])
        with self.assertRaises(TelegramFailure):
            self.bot.send(999,"private")

    def test_ambiguous_result_not_retried(self):
        self.bot.preflight([-100]);self.r.receive_msn("2","a@example.invalid","hello")
        self.api.result_chat=-200
        with self.assertRaises(TelegramFailure):
            GroupAdapter(self.bot,self.r).send_one()
        self.assertEqual(self.r.status()["deliveries"]["unknown"],1)
        self.assertIsNone(self.r.claim("telegram"))

    def test_structured_rejection_is_local(self):
        self.bot.preflight([-100]);self.r.receive_msn("2","a@example.invalid","hello")
        self.api.failure=(403,b'{"ok":false,"error_code":403,"description":"private detail"}')
        self.assertTrue(GroupAdapter(self.bot,self.r).send_one())
        self.assertEqual(self.r.status()["deliveries"]["rejected"],1)

    def test_bad_update_does_not_advance(self):
        self.bot.preflight([-100]);self.api.batch=[update(1),update(1)]
        with self.assertRaises(TelegramFailure):
            GroupAdapter(self.bot,self.r).poll_once()
        self.assertEqual(self.r.cursor_plan(123),0)

    def test_unapproved_group_and_changed_forum_never_sent(self):
        self.bot.preflight([-100])
        with self.assertRaises(TelegramFailure):
            self.bot.send(-999,"unapproved")
        self.r.receive_msn("2","a@example.invalid","queued")
        self.api.forum=True
        with self.assertRaisesRegex(TelegramFailure,"telegram_not_plain_group"):
            GroupAdapter(self.bot,self.r).send_one()
        self.assertFalse(any(m=="sendMessage" for m,_ in self.api.calls))
        self.assertEqual(self.r.status()["deliveries"]["pending"],1)

    def test_explicit_rate_limit_requeues_not_ambiguous(self):
        self.bot.preflight([-100])
        self.r.receive_msn("2","a@example.invalid","queued")
        self.api.failure=(429,b'{"ok":false,"error_code":429,"parameters":{"retry_after":12}}')
        adapter=GroupAdapter(self.bot,self.r)
        with self.assertRaises(TelegramFailure) as caught:
            adapter.send_one()
        self.assertEqual(caught.exception.retry_after,12)
        self.assertEqual(self.r.status()["deliveries"]["pending"],1)
        self.api.failure=None
        self.assertFalse(adapter.send_one())
        now=self.r.now()
        self.r.clock=lambda:now+12
        self.assertTrue(adapter.send_one())
        self.assertEqual(self.r.status()["deliveries"]["sent"],2)
