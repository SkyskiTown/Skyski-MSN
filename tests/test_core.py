import sqlite3
import tempfile
import unittest
from pathlib import Path
from skyski_msn.core import Router,RuleError
from skyski_msn.transport import MSNAdapter

ALICE="alice@example.invalid"
BOB="bob@example.invalid"
CHARLIE="charlie@example.invalid"
BOT=12345


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock=100000
        self.db=Path(self.tmp.name)/"state.sqlite"
        self.r=Router(self.db,clock=lambda:self.clock)
        self.addCleanup(lambda:self.r.close())
        self.r.save_room("a","Room A",-10001)
        self.r.save_room("b","Room B",-10002)
        self.r.save_room("hidden","Hidden",-10003,"hidden","secret1")
        self.r.save_room("protected","Protected",-10004,"protected","secret2")
        for actor,name in ((ALICE,"Alice"),(BOB,"Bob"),(CHARLIE,"Charlie")):
            self.r.register_contact(actor,name,eligible=True,online=True)
        self.event=0

    def msn(self,peer,text):
        self.event+=1
        return self.r.receive_msn(str(self.event),peer,text)

    def group(self,update,chat,message,actor,text):
        return self.r.receive_telegram(bot=BOT,update=update,chat=chat,message=message,actor=actor,name="TG user",text=text)

    def drain(self,platform):
        rows=[]
        while (row:=self.r.claim(platform)) is not None:
            rows.append((row.target,row.body))
            self.r.finish(row.id,"sent")
        return rows

    def join(self,peer,key):
        self.assertEqual(self.msn(peer,"/join "+key),"control")
        self.drain("msn")

    def test_groups_only_and_room_isolation_msn_fanout_no_echo(self):
        self.join(ALICE,"a");self.join(BOB,"a");self.join(CHARLIE,"b")
        self.assertEqual(self.msn(ALICE,"你好 😀"),"room")
        self.assertEqual(self.drain("telegram"),[("-10001","[MSN] Alice: 你好 😀")])
        self.assertEqual(self.drain("msn"),[(BOB,"[MSN] Alice: 你好 😀")])
        self.assertEqual(self.group(1,-10001,100,456,"hello"),"room")
        self.assertEqual(self.drain("telegram"),[])
        self.assertEqual(self.drain("msn"),[(ALICE,"[TELEGRAM] TG user: hello"),(BOB,"[TELEGRAM] TG user: hello")])
        self.assertEqual(self.group(2,-199999,1,456,"outside"),"ignored")
        self.assertEqual(self.group(3,456,1,456,"private tg"),"ignored")
        self.assertEqual(self.r.admin_history("room","b"),[])

    def test_protected_hidden_and_code_never_saved_in_history(self):
        self.msn(ALICE,"/rooms")
        rooms=self.drain("msn")[0][1]
        self.assertIn("protected",rooms);self.assertNotIn("hidden",rooms)
        self.join(ALICE,"hidden wrong")
        self.assertIsNone(next(x for x in self.r.contacts() if x["address"]==ALICE)["room"])
        self.join(ALICE,"hidden secret1")
        self.assertEqual(next(x for x in self.r.contacts() if x["address"]==ALICE)["room"],"hidden")
        self.assertEqual(self.r.admin_history("private",ALICE),[])
        self.assertNotIn("secret1",str(self.r.rooms()))

    def test_one_active_room_switch_atomic(self):
        self.join(ALICE,"a")
        self.join(ALICE,"b")
        self.assertEqual(self.r.contacts()[0]["room"],"a")
        self.msn(ALICE,"/switch hidden badcode")
        self.assertEqual(self.r.contacts()[0]["room"],"a")
        self.msn(ALICE,"/switch b")
        self.assertEqual(self.r.contacts()[0]["room"],"b")
        self.assertEqual(self.r.db.execute("SELECT count(*) FROM memberships WHERE account=? AND through_id IS NULL",(ALICE,)).fetchone()[0],1)

    def test_history_only_participation_periods(self):
        self.group(1,-10001,1,456,"before")
        self.join(ALICE,"a")
        self.group(2,-10001,2,456,"during 1")
        self.msn(ALICE,"/leave")
        self.group(3,-10001,3,456,"gap")
        self.join(ALICE,"a")
        self.group(4,-10001,4,456,"during 2")
        self.msn(ALICE,"/leave")
        self.group(5,-10001,5,456,"after")
        self.assertEqual([r["body"] for r in self.r.participant_history(ALICE,"a")],["during 1","during 2"])
        self.assertEqual(self.r.participant_history(BOB,"a"),[])

    def test_private_while_joined_and_admin_reply_never_relay(self):
        self.join(ALICE,"a")
        self.join(BOB,"a")
        self.msn(ALICE,"/private private hello")
        self.msn(CHARLIE,"not in room")
        self.r.admin_reply(ALICE,"admin response")
        self.assertEqual(self.drain("telegram"),[])
        self.assertEqual(self.r.admin_history("room","a"),[])
        self.assertEqual([r["body"] for r in self.r.participant_history(ALICE,"private")],
                         ["private hello","admin response"])
        self.assertEqual([r["body"] for r in self.r.participant_history(BOB,"private")],[])
        deliveries=self.drain("msn")
        self.assertTrue(all(target!=BOB for target,_ in deliveries))
        self.assertIn((ALICE,"admin response"),deliveries)

    def test_dedup_update_message_id_and_msn_event(self):
        self.join(ALICE,"a")
        self.r.receive_msn("fixed",ALICE,"once")
        self.assertEqual(self.r.receive_msn("fixed",ALICE,"again"),"duplicate")
        self.group(1,-10001,10,444,"first")
        self.assertEqual(self.group(1,-10001,10,444,"first"),"duplicate")
        self.group(2,-10001,10,444,"duplicate")
        self.assertEqual([m["body"] for m in self.r.admin_history("room","a")],["once","first"])
        self.assertEqual(self.r.cursor_plan(BOT),3)

    def test_offline_replay_bounds_and_expiry(self):
        self.r.save_room("a","Room A",-10001,replay_limit=2,replay_seconds=60)
        self.join(ALICE,"a")
        self.r.register_contact(ALICE,"Alice",eligible=True,online=False)
        self.group(1,-10001,1,444,"dropped")
        self.group(2,-10001,2,444,"keep 1")
        self.group(3,-10001,3,444,"keep 2")
        self.assertIsNone(self.r.claim("msn"))
        self.r.register_contact(ALICE,"Alice",eligible=True,online=True)
        self.assertEqual(self.drain("msn"),[(ALICE,"[TELEGRAM] TG user: keep 1"),(ALICE,"[TELEGRAM] TG user: keep 2")])
        self.r.register_contact(ALICE,"Alice",eligible=True,online=False)
        self.group(4,-10001,4,444,"expired")
        self.clock+=61
        self.r.register_contact(ALICE,"Alice",eligible=True,online=True)
        self.assertEqual(self.drain("msn"),[])
        self.assertEqual(len(self.r.admin_history("room","a")),4)

    def test_leave_block_and_room_disable_cancel_queued_messages(self):
        self.join(ALICE,"a");self.join(BOB,"a")
        self.group(1,-10001,1,444,"queued")
        self.r.register_contact(ALICE,"Alice",eligible=False,online=False)
        self.r.save_room("a","A",-10001,enabled=False)
        self.r.save_room("a","A",-10001,enabled=True)
        self.r.register_contact(ALICE,"Alice",eligible=True,online=True)
        self.assertEqual(self.drain("msn"),[])
        self.assertIsNone(self.r.contacts()[0]["room"])
        self.assertEqual(len(self.r.admin_history("room","a")),1)
        with self.assertRaises(RuleError):
            self.r.save_room("new","New",-10001)
        with self.assertRaises(RuleError):
            self.r.save_room("a","A",-999)

    def test_crash_recovery_does_not_repeat_claimed_send(self):
        self.join(ALICE,"a")
        self.msn(ALICE,"persist after crash")
        claimed=self.r.claim("telegram")
        self.r.close()
        self.r=Router(self.db,clock=lambda:self.clock)
        self.assertIsNone(self.r.claim("telegram"))
        self.assertEqual(self.r.status()["deliveries"]["unknown"],1)
        self.assertEqual(self.r.admin_history("room","a")[0]["body"],"persist after crash")

    def test_exclusive_router_owner(self):
        with self.assertRaises(sqlite3.OperationalError):
            Router(self.db)

    def test_cursor_elapsed_empty_probe_only(self):
        self.group(7,-10001,1,444,"hello")
        self.assertEqual(self.r.cursor_plan(BOT),8)
        self.clock+=48*3600
        with self.assertRaises(RuleError):
            self.r.cursor_plan(BOT)
        self.r.rotate_empty_cursor(BOT)
        self.assertEqual(self.r.cursor_plan(BOT),0)
        self.group(1,-10001,2,444,"new epoch")
        self.assertEqual(self.r.cursor_plan(BOT),2)

    def test_identity_verification_both_sides_and_priority(self):
        self.r.minecraft_binding_enabled=True  # trusted adapter fixture, not live Minecraft
        reply=self.r.receive_msn_identity("m1",ALICE,"/bind telegram 777")
        code=reply.split("/bind accept ")[1].split()[0]
        self.assertEqual(self.r.receive_telegram_identity(bot=BOT,update=1,actor=888,name="Intruder",text="/bind accept "+code),"Invalid or expired binding code.")
        self.assertEqual(self.r.observe_identity("msn",ALICE,"MSN Alice"),"MSN Alice")
        self.assertIn("Identity bound",self.r.receive_telegram_identity(bot=BOT,update=2,actor=777,name="Telegram Alice",text="/bind accept "+code))
        self.assertEqual(self.r.observe_identity("msn",ALICE,"MSN Alice"),"Telegram Alice")
        mc="1de3acd0-35f4-458e-a4e4-123456789abc"
        reply=self.r.receive_telegram_identity(bot=BOT,update=3,actor=777,name="Telegram Alice",text="/bind minecraft "+mc)
        code=reply.split("/bind accept ")[1].split()[0]
        self.assertIn("Identity bound",self.r.minecraft_identity_control(mc,"Minecraft Alice","/bind accept "+code))
        self.join(ALICE,"a")
        self.msn(ALICE,"hello")
        self.assertEqual(self.drain("telegram"),[("-10001","[MSN] Minecraft Alice: hello")])
        self.assertEqual(self.group(4,-10001,1,777,"from Telegram"),"room")
        self.assertEqual(self.drain("msn"),[(ALICE,"[TELEGRAM] Minecraft Alice: from Telegram")])
        self.assertEqual(self.r.receive_msn_identity("m2",ALICE,"/unbind"),"Identity unlinked.")
        self.assertEqual(self.r.observe_identity("msn",ALICE,"MSN Alice"),"MSN Alice")
        self.assertEqual(self.r.observe_identity("telegram","777","Telegram Alice"),"Minecraft Alice")

    def test_msn_adapter_records_actual_driver_result(self):
        self.join(ALICE,"a")
        self.group(1,-10001,1,444,"hello")
        class Failure:
            def send_private(self,peer,text):
                raise OSError("connection lost")
        with self.assertRaises(OSError):
            MSNAdapter(self.r,Failure()).send_one()
        self.assertEqual(self.r.status()["deliveries"]["unknown"],1)
        self.assertIsNone(self.r.claim("msn"))


    def test_deferred_target_does_not_starve_others_and_keeps_order(self):
        self.r.admin_reply(ALICE,"first")
        self.r.admin_reply(ALICE,"second")
        self.r.admin_reply(BOB,"other")
        first=self.r.claim("msn")
        self.assertEqual(first.body,"first")
        self.r.defer(first,delay_seconds=30)
        other=self.r.claim("msn")
        self.assertEqual(other.body,"other")
        self.r.finish(other.id,"sent")
        self.assertIsNone(self.r.claim("msn"))
        self.r.close()
        self.r=Router(self.db,clock=lambda:self.clock)
        self.r.register_contact(ALICE,"Alice",eligible=True,online=True)
        self.assertIsNone(self.r.claim("msn"))
        self.clock+=30
        self.assertEqual([body for _,body in self.drain("msn")],["first","second"])

    def test_migrate_v1_database_preserves_existing_messages(self):
        self.r.admin_reply(ALICE,"keep")
        self.r.close()
        db=sqlite3.connect(self.db)
        try:
            db.execute("ALTER TABLE outbox DROP COLUMN retry_at")
            db.execute("PRAGMA user_version=1")
            db.commit()
        finally:
            db.close()
        self.r=Router(self.db,clock=lambda:self.clock)
        self.assertEqual(self.r.db.execute("PRAGMA user_version").fetchone()[0],4)
        self.assertEqual(self.r.admin_history("private",ALICE)[0]["body"],"keep")
        self.r.register_contact(ALICE,"Alice",eligible=True,online=True)
        self.assertEqual(self.r.claim("msn").body,"keep")


if __name__=="__main__":
    unittest.main()
