"""Contact management, privacy gating and verified onboarding; no live network."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock

from skyski_msn.core import Router, RuleError
from skyski_msn.crosstalk import Contact, CrossTalkDriver, Rejected, WireError

PEER="peer@example.invalid"
ROBOT="robot@example.invalid"


class ContactTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"state.sqlite"
        self.r=Router(self.path)
        self.addCleanup(lambda:self.r.close())
        self.r.save_room("a","Test",-100)

    def roster(self,flags,online=True):
        self.r.register_contact(PEER,"Peer",eligible=bool(flags&1 and not flags&4),
                                online=online,flags=flags)

    def row(self):
        return next(x for x in self.r.contacts() if x["address"]==PEER)

    def test_block_revokes_membership_and_queued_room_delivery_before_network(self):
        self.roster(11)
        self.r.receive_msn("1",PEER,"/join a")
        self.r.receive_telegram(bot=1,update=1,chat=-100,message=1,actor=9,name="TG",text="pending")
        ident=self.r.queue_contact_action(PEER,"block")
        self.assertEqual(self.row()["policy"],"blocked")
        self.assertFalse(self.row()["eligible"])
        self.assertIsNone(self.row()["room"])
        self.assertIsNone(self.r.claim("msn"))
        with self.assertRaises(RuleError):
            self.r.receive_msn("2",PEER,"not relayed")
        self.assertEqual(self.r.claim_contact_action()["id"],ident)
        self.roster(13,False)
        self.r.finish_contact_action(ident,"succeeded")
        self.assertEqual(self.r.contact_actions()[0]["state"],"succeeded")
        self.assertFalse(self.row()["eligible"])
        with self.assertRaisesRegex(RuleError,"unblock_before_add"):
            self.r.queue_contact_action(PEER,"add")
        ident=self.r.queue_contact_action(PEER,"unblock")
        self.r.claim_contact_action()
        self.roster(11)
        self.assertFalse(self.row()["eligible"])
        self.r.finish_contact_action(ident,"succeeded")
        self.assertTrue(self.row()["eligible"])
        self.assertIsNone(self.row()["room"])
        self.assertEqual(len(self.r.admin_history("room","a")),1)

    def test_new_add_pending_until_server_confirms(self):
        ident=self.r.queue_contact_action(PEER,"add")
        self.assertEqual(self.row()["policy"],"pending")
        self.r.claim_contact_action()
        self.roster(3)
        self.assertFalse(self.row()["eligible"])
        self.r.finish_contact_action(ident,"succeeded")
        self.assertTrue(self.row()["eligible"])
        self.assertEqual(self.r.contact_actions()[0]["state"],"succeeded")

    def test_interrupted_action_reconciled_only_from_complete_roster(self):
        self.roster(11)
        ident=self.r.queue_contact_action(PEER,"delete")
        self.r.claim_contact_action()
        self.r.close()
        self.r=Router(self.path)
        self.assertEqual(self.r.contact_actions()[0]["state"],"unknown")
        self.assertIsNone(self.r.claim_contact_action())
        self.r.replace_roster([(PEER,"Peer",False,False,8)])
        self.r.reconcile_contact_actions()
        self.assertEqual(self.r.contact_actions()[0]["state"],"succeeded")
        self.assertEqual(self.row()["policy"],"deleted")
        self.assertFalse(self.r.can_verify_contact(PEER))

    def test_unknown_partial_change_requires_review_not_blind_retry(self):
        self.roster(11)
        ident=self.r.queue_contact_action(PEER,"block")
        self.r.claim_contact_action()
        self.r.finish_contact_action(ident,"unknown","server_216")
        self.r.replace_roster([(PEER,"Peer",True,True,9)])
        self.r.reconcile_contact_actions()
        self.assertEqual(self.r.contact_actions()[0]["state"],"review")
        self.assertFalse(self.r.can_relay_contact(PEER))
        self.assertIsNone(self.r.claim_contact_action())

    def test_reverse_contact_verification_only_and_one_time_challenge(self):
        driver=CrossTalkDriver(self.r,ROBOT,Mock(),Mock())
        driver.ns.contacts[PEER]=Contact(PEER,"Peer",8,True)
        driver._contact(driver.ns.contacts[PEER])
        sb=Mock();sb.send_text.return_value=True
        driver.sessions[PEER]=sb
        self.assertTrue(self.r.can_verify_contact(PEER))
        driver._incoming(PEER,"private secret or /join a")
        self.assertFalse(sb.send_text.called)
        self.assertEqual(self.r.admin_history("private",PEER),[])
        driver._incoming(PEER,"/verify")
        proof=driver.verifications[PEER][0]
        self.assertIn(proof,sb.send_text.call_args.args[0])
        driver._incoming(PEER,"/verify 0000000000000000" if proof!="0000000000000000" else "/verify 1111111111111111")
        self.assertEqual(driver.verifications[PEER][2],2)
        driver._incoming(PEER,"/verify "+proof)
        self.assertEqual(self.r.contact_actions()[0]["source"],"verified")
        driver._incoming(PEER,"/verify "+proof)
        self.assertEqual(len(self.r.contact_actions()),1)
        self.assertEqual(self.r.admin_history("private",PEER),[])
        self.assertFalse(self.r.can_relay_contact(PEER))
        driver.ns.ready=True
        def mutate(operation,name,peer,group=None):
            flags=driver.ns.contacts[peer].flags
            bit={"FL":1,"AL":2,"BL":4}[name]
            flags=flags|bit if operation=="ADD" else flags&~bit
            row=Contact(peer,"Peer",flags,True)
            driver.ns.contacts[peer]=row
            driver._contact(row)
        driver.ns.modify_list=Mock(side_effect=mutate)
        self.assertTrue(driver.process_contact_action())
        self.assertEqual(self.r.contact_actions()[0]["state"],"succeeded")
        self.assertTrue(self.r.can_relay_contact(PEER))
        self.assertEqual(self.r.admin_history("private",PEER),[])

    def test_admin_deleted_contact_cannot_auto_verify_or_relay_even_when_server_flags_return(self):
        self.roster(11)
        ident=self.r.queue_contact_action(PEER,"delete")
        self.r.claim_contact_action()
        self.roster(8)
        self.r.finish_contact_action(ident,"succeeded")
        self.roster(11)
        self.assertFalse(self.r.can_verify_contact(PEER))
        self.assertFalse(self.r.can_relay_contact(PEER))
        with self.assertRaisesRegex(RuleError,"verification_not_allowed"):
            self.r.queue_contact_action(PEER,"add",verified=True)

    def test_server_216_requires_resync(self):
        driver=CrossTalkDriver(self.r,ROBOT,Mock(),Mock())
        driver.ns.ready=True
        driver.ns.modify_list=Mock(side_effect=Rejected("216"))
        self.r.queue_contact_action(PEER,"add")
        with self.assertRaisesRegex(WireError,"requires_sync"):
            driver.process_contact_action()
        self.assertEqual(self.r.contact_actions()[0]["state"],"unknown")
        self.assertFalse(self.r.can_relay_contact(PEER))


    def test_216_partial_add_resumes_only_after_exact_step_confirmed(self):
        ident=self.r.queue_contact_action(PEER,"add")
        self.r.claim_contact_action()
        self.r.finish_contact_action(ident,"unknown","server_216_add_fl")
        self.r.replace_roster([(PEER,"Peer",True,False,9)])
        self.r.reconcile_contact_actions()
        job=self.r.claim_contact_action()
        self.assertEqual(job["id"],ident)
        self.assertEqual(job["recovery_attempts"],1)
        self.assertFalse(self.r.can_relay_contact(PEER))
        self.roster(11)
        self.r.finish_contact_action(ident,"succeeded")
        self.assertTrue(self.r.can_relay_contact(PEER))
