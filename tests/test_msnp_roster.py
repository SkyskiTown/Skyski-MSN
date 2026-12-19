import unittest
import hashlib
from msnp_roster import Roster
from msnp_wire import Decoder, Frame, ProtocolError

class RosterTests(unittest.TestCase):
    def setUp(self):
        self.r=Roster("test-product","test-key")
        self.assertEqual(self.r.start(),b"SYN 5 0\r\n")
    def f(self,c,*a):
        return self.r.handle(Frame(c,a))
    def sync(self):
        self.f("SYN","5","17","2","1")
        self.f("LSG","0","Friends","0")
        self.f("LST","a@example.invalid","A%20B","3","0")
        self.assertEqual(self.f("LST","b@example.invalid","B","5","0"),[("synced",)])
    def test_snapshot_and_blocked(self):
        self.sync()
        self.assertEqual(self.r.contacts["a@example.invalid"].nickname,"A B")
        self.assertTrue(self.r.contacts["a@example.invalid"].eligible)
        self.assertFalse(self.r.contacts["b@example.invalid"].eligible)
    def test_presence_and_ping(self):
        self.sync()
        self.assertEqual(self.r.set_online(),b"CHG 6 NLN 0\r\n")
        self.f("CHG","6","NLN","0")
        self.f("ILN","6","AWY","a@example.invalid","Alice","0")
        self.assertEqual(self.r.contacts["a@example.invalid"].presence,"AWY")
        self.f("NLN","BSY","a@example.invalid","Alice","0")
        self.f("FLN","a@example.invalid")
        self.assertEqual(self.r.contacts["a@example.invalid"].presence,"FLN")
        self.assertEqual(self.r.ping(),b"PNG\r\n")
        self.assertEqual(self.f("QNG","50"),[("pong",50)])
    def test_challenge_reply_and_ack_framing(self):
        events=self.f("CHL","0","12345")
        digest=hashlib.md5(b"12345test-key",usedforsecurity=False).hexdigest().encode()
        self.assertEqual(events,[("send",b"QRY 6 test-product 32\r\n"+digest)])
        d=Decoder()
        frames=d.feed(b"QRY 6\r\nSYN 5 1 0 0\r\n")
        self.assertEqual(len(frames),2)
        self.assertEqual(self.r.handle(frames[0]),[])
        self.assertEqual(self.r.handle(frames[1]),[("synced",)])
    def test_reject_duplicate_contact(self):
        self.f("SYN","5","1","2","0")
        self.f("LST","a@example.invalid","A","3")
        with self.assertRaises(ProtocolError):
            self.f("LST","a@example.invalid","A","3")
        self.assertEqual(self.r.contacts,{})
        self.assertEqual(self.r.state,"stale")
    def test_unknown_group_rejected(self):
        self.f("SYN","5","1","1","0")
        with self.assertRaises(ProtocolError):
            self.f("LST","a@example.invalid","A","3","99")
    def test_roster_change_invalidates(self):
        self.sync()
        self.assertEqual(self.f("REM","8","FL","18","a@example.invalid"),[("resync_required",)])
        self.assertEqual(self.r.contacts,{})
    def test_unconfirmed_is_local_only_and_not_an_initial_snapshot_state(self):
        self.sync()
        self.r.set_online()
        self.f("CHG","6","NLN","0")
        self.assertEqual(self.r.contacts["a@example.invalid"].presence,"FLN")
        peer="fresh@example.invalid"
        self.r.begin_change("add",peer)
        self.f("ADD","7","FL","18",peer,"Fresh")
        self.assertEqual(self.r.contacts[peer].presence,"UNK")
        self.f("ADD","8","AL","19",peer,"Fresh")
        self.r.unconfirmed_attempts.add(peer)
        self.r.begin_change("add",peer)  # no-op does not reset invitation limit
        self.assertIn(peer,self.r.unconfirmed_attempts)
        self.r.begin_change("remove",peer)
        self.f("REM","9","FL","20",peer)
        self.assertNotIn(peer,self.r.unconfirmed_attempts)
        self.assertEqual(self.r.contacts[peer].presence,"FLN")
        self.f("REM","10","AL","21",peer)
        self.assertNotIn(peer,self.r.contacts)
        with self.assertRaises(ProtocolError):
            self.f("NLN","UNK","a@example.invalid","Alice","0")

    def test_empty_snapshot(self):
        self.assertEqual(self.f("SYN","5","1","0","0"),[("synced",)])
        self.assertEqual(self.r.set_online(),b"CHG 6 NLN 0\r\n")

if __name__=="__main__":
    unittest.main()
