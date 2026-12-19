import unittest
from msnp_session import Switchboard
from msnp_wire import Frame, ProtocolError, text_payload, Decoder

class SessionTests(unittest.TestCase):
    def setUp(self):
        self.s=Switchboard("bot@example.invalid","peer@example.invalid")
    def frame(self,c,*a,payload=b""):
        return self.s.handle(Frame(c,a,payload))
    def connect(self):
        self.s.start("fake")
        self.frame("USR","1","OK","bot@example.invalid","Bot")
        self.s.invite()
        self.frame("CAL","2","RINGING","42")
        self.frame("JOI","peer@example.invalid","Peer")
    def test_send_ack(self):
        self.connect()
        i,p=self.s.send("你好")
        self.assertEqual(Decoder().feed(p)[0].args[:2],(i,"A"))
        self.assertEqual(self.frame("ACK",i),[("sent",i)])
    def test_incoming(self):
        self.s.start("fake","42")
        self.frame("IRO","1","1","1","peer@example.invalid","Peer")
        self.frame("ANS","1","OK")
        p=text_payload("hello")
        self.assertEqual(self.frame("MSG","peer@example.invalid","Peer%20Name",str(len(p)),payload=p),[("message","peer@example.invalid","Peer Name","hello")])
    def test_group_rejected(self):
        self.s.start("fake","42")
        with self.assertRaises(ProtocolError):
            self.frame("IRO","1","1","2","peer@example.invalid","Peer")
        self.assertFalse(self.s.ready)
    def test_unexpected_join(self):
        self.connect()
        i,_=self.s.send("private")
        with self.assertRaises(ProtocolError):
            self.frame("JOI","other@example.invalid","Other")
        self.assertEqual(self.s.disconnected(),[("unknown",i),("closed",)])
    def test_uncertain(self):
        self.connect()
        i,_=self.s.send("hello")
        self.assertEqual(self.frame("NAK",i),[("unknown",i)])
        i,_=self.s.send("again")
        self.assertEqual(self.frame("BYE","peer@example.invalid"),[("unknown",i),("closed",)])
    def test_wrong_sender(self):
        self.connect()
        p=text_payload("hello")
        with self.assertRaises(ProtocolError):
            self.frame("MSG","other@example.invalid","Other",str(len(p)),payload=p)
