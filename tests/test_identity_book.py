"""Identity and proof regression; no real credentials or public traffic."""
from contextlib import closing
import sqlite3
import tempfile
from pathlib import Path
from threading import Barrier,Thread
import unittest
from unittest.mock import patch

from identity_book import Identity, IdentityBook, BindingDenied, UNNAMED, binding_token

MSN=Identity.msn("crosstalk","owner@example.invalid","peer@example.invalid")
TG=Identity.telegram(123,456)
EMAIL=Identity("email","suite","User@example.invalid")
MC=Identity("mc","java","912aeefb-f408-4eb0-a6a1-c10af0189e97")


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"identity.sqlite"
        self.now=1000
        self.book=IdentityBook(self.path,_clock=lambda:self.now)
        self.addCleanup(self.book.close)

    def link(self,source,target,name=None):
        return self.book.redeem(target,self.book.issue(source,target),name).contact

    def test_scope_and_canonical_keys(self):
        self.assertEqual(MSN,Identity.msn("crosstalk","OWNER@EXAMPLE.INVALID","PEER@EXAMPLE.INVALID"))
        self.assertNotEqual(MSN,Identity.msn("selfhost","owner@example.invalid","peer@example.invalid"))
        self.assertNotEqual(MSN,Identity.msn("crosstalk","another@example.invalid","peer@example.invalid"))
        self.assertEqual(MC,Identity("mc","java",MC.subject.upper().replace("-","")))
        self.assertNotEqual(MC,Identity("mc","yggdrasil:local",MC.subject))
        self.assertNotEqual(TG,Identity.telegram(789,456))
        self.assertEqual(EMAIL,Identity("email","suite","User@EXAMPLE.INVALID"))
        self.assertNotEqual(EMAIL,Identity("email","suite","user@example.invalid"))
        self.assertEqual(Identity("mc","bedrock",str(2**64-1)).subject,str(2**64-1))
        invalid=[("mc","offline",MC.subject),("mc","java","0"*32),("mc","bedrock","01"),
                 ("mc","bedrock",str(2**64)),("mc","yggdrasil:",MC.subject),
                 ("telegram","123","123"),("telegram","123","0"),("telegram","123","9007199254740992"),
                 ("msn","crosstalk:owner@example.invalid","OWNER@example.invalid"),
                 ("email","bad space","User@example.invalid"),("email","suite","not-email"),
                 ("msn","wrong:owner@example.invalid","peer@example.invalid")]
        for args in invalid:
            with self.subTest(args=args),self.assertRaises(ValueError):
                Identity(*args)

    def test_name_order_rename_unlink_email_never_name(self):
        c=self.book.register(EMAIL,"Email Name")
        self.assertEqual((c.display_name,c.display_source),(UNNAMED,None))
        c=self.link(EMAIL,MSN,"Messenger")
        self.assertEqual((c.display_name,c.display_source),("Messenger","msn"))
        c=self.link(MSN,TG,"Telegram Name")
        self.assertEqual((c.id,c.display_name,c.display_source),(self.book.find(EMAIL).id,"Telegram Name","telegram"))
        c=self.link(TG,MC,"Minecraft_ID")
        self.assertEqual((c.display_name,c.display_source),("Minecraft_ID","mc"))
        c=self.book.update_name(MC,"Rename")
        self.assertEqual(c.display_name,"Rename")
        self.assertEqual(c.revision,4)
        c=self.book.unlink(MC,expected_revision=4)
        self.assertEqual(c.display_name,"Telegram Name")
        c=self.book.unlink(TG,expected_revision=5)
        self.assertEqual(c.display_name,"Messenger")
        c=self.book.unlink(MSN,expected_revision=6)
        self.assertEqual(c.display_name,UNNAMED)
        self.assertIsNone(self.book.unlink(EMAIL,expected_revision=7))
        self.assertEqual(self.book.contacts(),())
        self.assertIsNone(self.book.update_name(MSN,"not registered"))

    def test_names_unusable_plain_text_and_scoped_live_roster(self):
        self.book.register(MSN,"MSN Name")
        self.link(MSN,TG,"<img id=x>")
        self.assertEqual(self.book.msn_display("crosstalk","owner@example.invalid","peer@example.invalid","Live"),("<img id=x>","telegram"))
        self.assertEqual(self.book.msn_display("selfhost","owner@example.invalid","peer@example.invalid","Backup"),("Backup","msn"))
        self.assertEqual(self.book.msn_display("crosstalk","other@example.invalid","peer@example.invalid","Other"),("Other","msn"))
        for invalid in ("","  ","\u202eabc","abc\nxyz","\ud800","x"*129,"test@example.invalid","\u200d"):
            self.book.update_name(TG,invalid)
            self.assertEqual(self.book.find(TG).display_name,"Live")
        self.assertEqual(self.book.msn_display("crosstalk","owner@example.invalid","peer@example.invalid","peer@example.invalid"),(UNNAMED,None))
        self.assertEqual(self.book.find(TG).display_name,UNNAMED)

    def test_prepared_enrollment_requires_exact_target(self):
        token=self.book.prepare(TG)
        self.assertEqual(self.book.contacts(),())
        for wrong in (Identity.telegram(123,457),Identity.telegram(124,456),MSN):
            with self.assertRaises(BindingDenied):
                self.book.redeem(wrong,token,"Forged")
        r=self.book.redeem(TG,token,"Actual")
        self.assertEqual(r.status,"enrolled")
        self.assertEqual(r.contact.display_name,"Actual")
        with self.assertRaises(BindingDenied):
            self.book.redeem(TG,token,"Replay")

    def test_owner_link_requires_fresh_source_approval(self):
        c=self.book.register(TG,"Original")
        token=self.book.prepare(MSN,contact_id=c.id,revision=c.revision,source_platform="telegram")
        with self.assertRaises(BindingDenied):
            self.book.redeem(MSN,token,"Target before source")
        with self.assertRaises(BindingDenied):
            self.book.redeem(Identity.telegram(123,457),token,"Impostor")
        r=self.book.redeem(TG,token,"New Name")
        self.assertEqual(r.status,"source_verified")
        self.assertIsNone(self.book.find(MSN))
        r=self.book.redeem(MSN,token,"MSN")
        self.assertEqual((r.status,r.contact.id,r.contact.display_name),("linked",c.id,"New Name"))
        with self.assertRaises(BindingDenied):
            self.book.prepare(MC,contact_id=c.id,revision=c.revision,source_platform="telegram")

    def test_duplicate_names_not_merged_and_conflicting_existing_identity_denied(self):
        a=self.book.register(TG,"Same")
        b=self.book.register(MSN,"Same")
        self.assertNotEqual(a.id,b.id)
        with self.assertRaises(BindingDenied):
            self.book.issue(TG,MSN)
        with self.assertRaises(BindingDenied):
            self.book.prepare(MSN)
        with self.assertRaises(BindingDenied):
            self.book.issue(TG,Identity.telegram(123,789))

    def test_replacement_expiry_restart_and_unlink_invalidate_proofs(self):
        self.book.register(TG,"Source")
        token=self.book.issue(TG,MSN)
        new=self.book.issue(TG,MSN)
        with self.assertRaises(BindingDenied):
            self.book.redeem(MSN,token)
        self.now+=600
        with self.assertRaises(BindingDenied):
            self.book.redeem(MSN,new)
        token=self.book.issue(TG,MSN)
        self.now-=1
        with self.assertRaises(BindingDenied):
            self.book.redeem(MSN,token)
        token=self.book.issue(TG,MSN)
        self.book.close()
        with IdentityBook(self.path,_clock=lambda:self.now) as reopened:
            self.assertEqual(reopened.find(TG).display_name,"Source")
            with self.assertRaises(BindingDenied):
                reopened.redeem(MSN,token)
            code=reopened.issue(TG,MSN)
            reopened.unlink(TG,expected_revision=1)
            with self.assertRaises(BindingDenied):
                reopened.redeem(MSN,code)

    def test_link_invalidates_other_pending_proofs_and_stale_unlink(self):
        self.book.register(TG,"Source")
        m=self.book.issue(TG,MSN)
        e=self.book.issue(TG,EMAIL)
        self.book.redeem(MSN,m)
        with self.assertRaises(BindingDenied):
            self.book.redeem(EMAIL,e)
        with self.assertRaises(BindingDenied):
            self.book.unlink(TG,expected_revision=1)

    def test_target_pending_collision_across_contacts(self):
        self.book.register(TG,"A")
        self.book.register(EMAIL,"B")
        token=self.book.issue(TG,MSN)
        with self.assertRaises(BindingDenied):
            self.book.issue(EMAIL,MSN)
        with self.assertRaises(BindingDenied):
            self.book.prepare(MSN)
        self.book.redeem(MSN,token)
        self.assertEqual(self.book.find(TG).id,self.book.find(MSN).id)

    def test_atomic_redeem_concurrent_and_secret_not_stored(self):
        token=self.book.prepare(TG)
        with closing(sqlite3.connect(self.path)) as db:
            digest=db.execute("SELECT digest FROM challenges").fetchone()[0]
        self.assertNotIn(token,self.path.read_bytes().decode("latin1"))
        self.assertEqual(len(digest),64)
        gate=Barrier(3); statuses=[]
        def try_redeem():
            gate.wait()
            try: statuses.append(self.book.redeem(TG,token).status)
            except BindingDenied: statuses.append("denied")
        threads=[Thread(target=try_redeem) for _ in range(2)]
        for t in threads:t.start()
        gate.wait()
        for t in threads:t.join(3)
        self.assertCountEqual(statuses,["enrolled","denied"])
        self.assertEqual(len(self.book.contacts()),1)

    def test_pagination_limits_owner_lock_and_wrong_database(self):
        self.book.register(TG);self.book.register(MSN)
        first=self.book.contacts(limit=1)
        second=self.book.contacts(after=first[0].id,limit=1)
        self.assertNotEqual(first[0].id,second[0].id)
        self.assertEqual(self.book.contacts(after=second[0].id),())
        with self.assertRaises(BindingDenied):
            IdentityBook(self.path)
        with patch("identity_book.MAX_CONTACTS",2):
            token=self.book.prepare(EMAIL)
            with self.assertRaises(BindingDenied):
                self.book.redeem(EMAIL,token)
        with patch("identity_book.MAX_CHALLENGES",0):
            with self.assertRaises(BindingDenied):
                self.book.prepare(MC)
        other=Path(self.temp.name)/"other.sqlite"
        from outbox import _private_file
        _private_file(other)
        with closing(sqlite3.connect(other)) as db:
            db.execute("CREATE TABLE unknown (id INTEGER)")
        with self.assertRaises(ValueError):
            IdentityBook(other)

    def test_command_parser(self):
        token="A"*43
        self.assertEqual(binding_token(" 绑定 "+token+" "), (True,token))
        self.assertEqual(binding_token("绑定 invalid"),(True,None))
        self.assertEqual(binding_token("绑定"),(True,None))
        self.assertEqual(binding_token("绑定关系"),(False,None))
        self.assertEqual(binding_token("普通消息"),(False,None))
