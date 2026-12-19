import unittest
from msnp_wire import Decoder, Frame, ProtocolError, encode, text_payload, read_text

class WireTests(unittest.TestCase):
    def test_fragmented_utf8_and_multiple_frames(self):
        p=text_payload("你好\nHello")
        stream=encode("MSG","user@example.invalid","Nick",payload=p)+b"ACK 3\r\n"
        d=Decoder()
        got=[]
        for x in stream:
            got.extend(d.feed(bytes([x])))
        d.finish()
        self.assertEqual(len(got),2)
        self.assertEqual(read_text(got[0]),"你好\r\nHello")
        self.assertEqual(got[1],Frame("ACK",("3",)))

    def test_payload_is_not_parsed_as_command(self):
        d=Decoder()
        p=b"ACK 3\r\n"
        self.assertEqual(d.feed(encode("MSG","2","A",payload=p)),[Frame("MSG",("2","A",str(len(p))),p)])

    def test_bounds_and_injection(self):
        with self.assertRaises(ProtocolError):
            encode("USR","a\r\nOUT")
        d=Decoder(max_payload=16)
        with self.assertRaises(ProtocolError):
            d.feed(b"MSG a b 17\r\n")
        with self.assertRaises(ProtocolError):
            d.feed(b"ACK 1\r\n")
        with self.assertRaises(ProtocolError):
            Decoder(max_line=8).feed(b"A"*10)
        with self.assertRaises(ProtocolError):
            text_payload("你"*500)

    def test_control_character_validation_symmetric(self):
        for control in ("\x00","\x7f","\x85","\x9f"):
            with self.subTest(control=repr(control)), self.assertRaises(ProtocolError):
                text_payload("Hello"+control+"world")
        self.assertEqual(read_text(Frame("MSG",(),text_payload("Hello\tworld"))),"Hello\tworld")

    def test_incomplete_and_nontext(self):
        d=Decoder()
        d.feed(b"MSG a b 4\r\nxx")
        with self.assertRaises(ProtocolError):
            d.finish()
        p=b"Content-Type: text/x-msmsgscontrol\r\n\r\n"
        self.assertIsNone(read_text(Frame("MSG",(),p)))

if __name__=="__main__":
    unittest.main()
