import unittest
from msnp_wire import Frame,ProtocolError
from msnp_login import NotificationLogin,ServerProfile
from msnp_transport import WireConnection

class FakeSocket:
    def __init__(self,chunks):
        self.chunks=iter(chunks)
        self.sent=[]
        self.closed=False
    def settimeout(self,t):
        self.timeout=t
    def recv(self,n):
        return next(self.chunks,b"")
    def sendall(self,b):
        self.sent.append(b)
    def close(self):
        self.closed=True

class LoginTests(unittest.TestCase):
    def setUp(self):
        self.profile=ServerProfile("test",frozenset({"ns.example.invalid","ds.example.invalid"}))
        self.login=NotificationLogin(self.profile,"bot@example.invalid")
    def frame(self,c,*a):
        return self.login.handle(Frame(c,a))
    def challenge(self):
        self.assertEqual(self.login.start(),b"VER 1 MSNP8 CVR0\r\n")
        self.assertEqual(self.frame("VER","1","MSNP8","CVR0")[0],"send")
        self.assertEqual(self.frame("CVR","2","1","1","1","http://invalid","http://invalid"),("send",b"USR 3 TWN I bot@example.invalid\r\n"))
    def test_authentication(self):
        self.challenge()
        self.assertEqual(self.frame("USR","3","TWN","S","lc=1033,id=507"),("ticket_required","lc=1033,id=507"))
        self.assertEqual(self.login.submit_ticket("fake-ticket"),b"USR 4 TWN S fake-ticket\r\n")
        self.assertEqual(self.frame("USR","4","OK","bot@example.invalid","Bot","1","0"),("authenticated",))
    def test_redirect(self):
        self.challenge()
        self.assertEqual(self.frame("XFR","3","NS","ns.example.invalid:1863","0","ds.example.invalid:1863"),("redirect",("ns.example.invalid",1863)))
        self.challenge()
    def test_reject_cross_service_redirect(self):
        self.challenge()
        with self.assertRaises(ProtocolError):
            self.frame("XFR","3","NS","evil.example.invalid:1863","0","ds.example.invalid:1863")
        self.assertEqual(self.login.state,"closed")
    def test_bad_response_and_ticket_injection(self):
        self.challenge()
        self.frame("USR","3","TWN","S","challenge")
        with self.assertRaises(ProtocolError):
            self.login.submit_ticket("fake\r\nOUT")
    def test_reject_wrong_account(self):
        self.challenge()
        self.frame("USR","3","TWN","S","challenge")
        self.login.submit_ticket("fake")
        with self.assertRaises(ProtocolError):
            self.frame("USR","4","OK","other@example.invalid","Other","1","0")
    def test_socket_buffer_and_eof(self):
        s=FakeSocket([b"ACK 1\r",b"\nACK 2\r\n"])
        with WireConnection(s) as c:
            c.send(b"VER 1 MSNP8 CVR0\r\n")
            self.assertEqual(c.receive().args,("1",))
            self.assertEqual(c.receive().args,("2",))
            with self.assertRaises(ProtocolError):
                c.receive()
        self.assertTrue(s.closed)
    def test_fragmented_frame_has_total_deadline(self):
        from unittest.mock import patch
        s=FakeSocket([b"A",b"C",b"K",b" 1\r\n"])
        with WireConnection(s,timeout=2) as c:
            # Each fragment arrives below the per-read timeout, but the
            # complete frame exceeds the total deadline.
            with patch("msnp_transport.time.monotonic",side_effect=[0,0,0.7,0.7,1.4,1.4,2.1]):
                with self.assertRaises(ProtocolError):
                    c.receive()
            self.assertTrue(s.closed)
    def test_explicit_legacy_and_allowlist(self):
        calls=[]
        def connect(addr,timeout):
            calls.append(addr)
            return FakeSocket([])
        with self.assertRaises(PermissionError):
            WireConnection.connect(self.profile,"ns.example.invalid:1863",connector=connect)
        with self.assertRaises(ProtocolError):
            WireConnection.connect(self.profile,"other.example.invalid:1863",allow_legacy_tcp=True,connector=connect)
        self.assertEqual(calls,[])
        with WireConnection.connect(self.profile,"ns.example.invalid:1863",allow_legacy_tcp=True,connector=connect):
            self.assertEqual(calls,[("ns.example.invalid",1863)])

if __name__=="__main__":
    unittest.main()
