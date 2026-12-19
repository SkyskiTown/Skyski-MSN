import unittest
from msnp_wire import Decoder, Frame, ProtocolError, encode, text_payload, read_text, TextReassembler


def chunk(ident, part, body, *, first=False, content=b"text/plain; charset=UTF-8", extra=b""):
    """Independent wire fixture using a legacy braced GUID, not RFC mail ID."""
    header=b"MIME-Version: 1.0\r\n"
    if content is not None:
        header+=b"Content-Type: "+content+b"\r\n"
    header+=b"Message-ID: "+ident.encode("ascii")+b"\r\n"
    header+=(b"Chunks: " if first else b"Chunk: ")+str(part).encode("ascii")+b"\r\n"
    payload=header+extra+b"\r\n"+body
    return Frame("MSG",(),payload)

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


class ChunkTests(unittest.TestCase):
    ID="{12345678-1234-1234-1234-123456789ABC}"
    OTHER="{12345678-1234-1234-1234-123456789ABD}"
    def setUp(self):
        self.now=0
        self.a=TextReassembler(clock=lambda:self.now)

    def test_candidate_chunk_headers_utf8_byte_boundary_and_duplicate(self):
        # The first fragment includes a valid ASCII prefix and only the
        # beginning of a multi-byte code point.
        first=chunk(self.ID,2,b"hello "+"你".encode()[:1],first=True)
        last=chunk(self.ID,1,"你".encode()[1:]+b"!",content=None)
        self.assertIsNone(read_text(first))
        self.assertIsNone(read_text(last))
        self.assertIsNone(self.a.read(first))
        self.assertIsNone(self.a.read(first))
        self.assertEqual(self.a.read(last),"hello 你!")
        self.assertIsNone(self.a.read(last))
        self.assertIsNone(self.a.read(first))

    def test_ascii_prefix_alone_never_returned_and_one_part_supported(self):
        self.assertIsNone(self.a.read(chunk(self.ID,2,b"first",first=True)))
        self.assertEqual(self.a.read(chunk(self.ID,1,b" second")),"first second")
        self.assertEqual(self.a.read(chunk(self.OTHER,1,b"single",first=True)),"single")

    def test_out_of_order_interleaved_ids_and_plain_message(self):
        self.assertIsNone(self.a.read(chunk(self.ID,2,b"C")))
        self.assertIsNone(self.a.read(chunk(self.OTHER,2,b"x",first=True)))
        self.assertIsNone(self.a.read(chunk(self.ID,3,b"A",first=True)))
        self.assertEqual(self.a.read(Frame("MSG",(),text_payload("ordinary"))),"ordinary")
        self.assertEqual(self.a.read(chunk(self.OTHER,1,b"y")),"xy")
        self.assertEqual(self.a.read(chunk(self.ID,1,b"B")),"ABC")

    def test_conflicting_duplicate_and_index_outside_total_poison_id(self):
        for frames in (
            [chunk(self.ID,2,b"prefix",first=True),chunk(self.ID,2,b"changed",first=True)],
            [chunk(self.ID,2,b"prefix",first=True),chunk(self.ID,2,b"out of range")],
            [chunk(self.ID,3,b"out of range"),chunk(self.ID,2,b"prefix",first=True)],
            [chunk(self.ID,3,b"prefix",first=True),chunk(self.ID,1,b"x"),chunk(self.ID,1,b"changed")],
        ):
            with self.subTest(frames=len(frames)):
                a=TextReassembler(clock=lambda:self.now)
                for f in frames:
                    self.assertIsNone(a.read(f))
                self.assertIsNone(a.read(chunk(self.ID,1,b"suffix")))
                self.assertEqual(a._pending,{})

    def test_invalid_metadata_never_forwarded(self):
        for bad in (
            chunk(self.ID,0,b"bad",first=True),
            chunk(self.ID,99,b"bad",first=True),
            chunk(self.ID,2,b"bad",first=True,extra=b"Chunk: 1\r\n"),
            chunk(self.ID,2,b"bad",first=True,extra=b"Chunks: 2\r\n"),
            chunk(self.ID,2,b"bad",first=True,content=None),
            chunk(self.ID,2,b"bad",first=True,content=b"application/x-msnmsgrp2p"),
            chunk(self.ID,2,b"bad",first=True,extra=b"Content-Type: text/html\r\n"),
            Frame("MSG",(),b"Content-Type: text/plain\r\nChunks: 2\r\n\r\nfirst"),
            Frame("MSG",(),b"Content-Type: text/plain\r\nChunk: 1\r\n\r\nfragment"),
        ):
            with self.subTest():
                a=TextReassembler(clock=lambda:self.now)
                self.assertIsNone(read_text(bad))
                self.assertIsNone(a.read(bad))
                self.assertEqual(a.read(Frame("MSG",(),text_payload("valid"))),"valid")

    def test_content_type_charset_and_encoding_mismatch(self):
        for last in (chunk(self.ID,1,b"b",content=b"text/html"),
                     chunk(self.ID,1,b"b",content=b"text/plain; charset=ASCII"),
                     chunk(self.ID,1,b"b",extra=b"Content-Transfer-Encoding: base64\r\n")):
            a=TextReassembler(clock=lambda:self.now)
            self.assertIsNone(a.read(chunk(self.ID,2,b"a",first=True)))
            self.assertIsNone(a.read(last))
            self.assertIsNone(a.read(chunk(self.ID,1,b"b")))
        self.assertIsNone(self.a.read(chunk(self.ID,2,b"aGV",first=True,extra=b"Content-Transfer-Encoding: base64\r\n")))
        self.assertEqual(self.a.read(chunk(self.ID,1,b"sbG8=",content=None)),"hello")

    def test_limits_expiry_and_clear(self):
        first=chunk(self.ID,2,b"old",first=True)
        self.a.read(first)
        self.now=29
        self.assertIsNone(self.a.read(first))
        self.now=30
        self.a.expire()
        self.assertEqual(self.a._pending,{})
        self.assertIsNone(self.a.read(chunk(self.ID,1,b"late")))
        self.a.clear()
        # At the cap, extra assemblies are ignored rather than evicting a
        # legitimate in-flight message or accepting a partial one.
        for i in range(self.a.MAX_ACTIVE):
            self.a.read(chunk(str(i),2,b"a",first=True))
        self.assertIsNone(self.a.read(chunk("extra",2,b"x",first=True)))
        self.assertEqual(len(self.a._pending),self.a.MAX_ACTIVE)
        self.assertEqual(self.a.read(chunk("0",1,b"b")),"ab")
        self.assertIsNone(self.a.read(chunk("extra",1,b"y")))
        self.a.clear()
        self.assertIsNone(self.a.read(chunk(self.ID,2,b"a"*self.a.MAX_BODY,first=True)))
        self.assertIsNone(self.a.read(chunk(self.ID,1,b"b")))
        self.assertEqual(self.a._pending,{})
        for i in range(self.a.MAX_RETIRED+5):
            self.a.read(chunk(str(i),1,b"x",first=True))
        self.assertLessEqual(len(self.a._retired),self.a.MAX_RETIRED)

    def test_invalid_utf8_only_checked_on_full_sequence(self):
        self.assertIsNone(self.a.read(chunk(self.ID,2,b"abc",first=True)))
        self.assertIsNone(self.a.read(chunk(self.ID,1,b"\xff")))
        self.assertIsNone(self.a.read(chunk(self.OTHER,2,b"prefix",first=True)))
        self.assertIsNone(self.a.read(chunk(self.OTHER,1,b"\x00")))

if __name__=="__main__":
    unittest.main()
