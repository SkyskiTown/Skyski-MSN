import unittest
from msnp_roster import Roster,Contact
from msnp_login import ServerProfile
from msnp_dispatch import Dispatch
from msnp_wire import Frame,ProtocolError

class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.peer="peer@example.invalid"
        self.roster=Roster("test","test")
        self.roster.state="online"
        self.roster.contacts[self.peer]=Contact(self.peer,"Peer",3,(),"NLN")
        self.profile=ServerProfile("selfhost",frozenset({"sb.example.invalid"}))
        self.d=Dispatch("selfhost",self.roster,self.profile,lambda p:p==self.peer)
    def f(self,c,*a):
        return self.d.handle(Frame(c,a))
    def test_outgoing(self):
        self.assertEqual(self.d.request(self.peer),b"XFR 5 SB\r\n")
        kind,i=self.f("XFR","5","SB","sb.example.invalid:1863","CKI","ticket")[0]
        self.assertEqual((kind,i.peer,i.session_id),("outgoing",self.peer,None))
        self.assertNotIn("ticket",repr(i))
    def test_incoming(self):
        kind,i=self.f("RNG","123","sb.example.invalid:1863","CKI","secret",self.peer,"Peer")[0]
        self.assertEqual((kind,i.session_id),("incoming","123"))
        self.assertEqual(self.f("RNG","124","sb.example.invalid:1863","CKI","secret","unknown@example.invalid","Other"),[("ignored",)])
    def test_redirect_isolation(self):
        self.d.request(self.peer)
        with self.assertRaises(ProtocolError):
            self.f("XFR","5","SB","evil.example.invalid:1863","CKI","ticket")
        with self.assertRaises(ValueError):
            Dispatch("crosstalk",self.roster,self.profile,lambda p:True)
    def test_blocked_and_stale(self):
        self.roster.contacts[self.peer]=Contact(self.peer,"Peer",5,(),"NLN")
        with self.assertRaises(PermissionError):
            self.d.request(self.peer)
        self.assertEqual(self.f("RNG","123","sb.example.invalid:1863","CKI","secret",self.peer,"Peer"),[("ignored",)])
    def test_unconfirmed_requires_both_memberships_and_local_authorization(self):
        for lists in (1,5,7):
            self.roster.contacts[self.peer]=Contact(self.peer,"Peer",lists,(),"UNK")
            with self.assertRaises(PermissionError):
                self.d.request(self.peer)
        self.roster.contacts[self.peer]=Contact(self.peer,"Peer",3,(),"UNK")
        self.d.allowed=lambda p:False
        with self.assertRaises(PermissionError):
            self.d.request(self.peer)
        self.d.allowed=lambda p:True
        self.assertEqual(self.d.request(self.peer),b"XFR 5 SB\r\n")
        self.assertEqual(self.f("217","5"),[("rejected",)])
        with self.assertRaises(PermissionError):
            self.d.request(self.peer)
        self.assertEqual(self.f("NLN","AWY",self.peer,"Peer","0"),[("presence",self.peer,"AWY")])
        self.assertEqual(self.d.request(self.peer),b"XFR 6 SB\r\n")
