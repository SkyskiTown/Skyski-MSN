import socket
import threading
import unittest
from skyski_msn.msnp import (Decoder,Frame,Wire,WireError,command_line,encode_text,
                             decode_text,PrivateSwitchboard,dispatch_preflight)


class WireTests(unittest.TestCase):
    def test_fragmentation_and_multiple_frames(self):
        d=Decoder();p=encode_text("你好😀")
        stream=command_line("JOI","peer@example.invalid","Peer")+command_line("MSG","peer@example.invalid","Peer",payload=p)+command_line("ACK",4)
        frames=[]
        for byte in stream:
            d.feed(bytes([byte]))
            while (frame:=d.pop()) is not None:
                frames.append(frame)
        self.assertEqual([x.command for x in frames],["JOI","MSG","ACK"])
        self.assertEqual(decode_text(frames[1].payload),"你好😀")

    def test_invalid_payload_and_crlf_injection(self):
        with self.assertRaises(WireError):
            command_line("CAL",1,"bad\r\nMSG 0")
        d=Decoder();d.feed(b"MSG a b 999999\r\n")
        with self.assertRaises(WireError):
            d.pop()
        self.assertIsNone(decode_text(b"Content-Type: text/plain; charset=UTF-8\r\nChunks: 2\r\n\r\npart"))

    def test_actual_socketpair_switchboard_and_ack(self):
        a,b=socket.socketpair();self.addCleanup(a.close);self.addCleanup(b.close)
        client=PrivateSwitchboard(Wire(a),"bot@example.invalid","peer@example.invalid")
        errors=[]
        def peer():
            wire=Wire(b)
            try:
                self.assertEqual(wire.read().command,"USR");wire.send("USR",1,"OK","bot@example.invalid","Bot")
                self.assertEqual(wire.read().command,"CAL");wire.send("CAL",2,"RINGING",55);wire.send("JOI","peer@example.invalid","Peer")
                msg=wire.read();self.assertEqual(decode_text(msg.payload),"hello")
                wire.send("MSG","peer@example.invalid","Peer",payload=encode_text("incoming"))
                wire.send("ACK",3)
            except Exception as exc:
                errors.append(exc)
        worker=threading.Thread(target=peer);worker.start()
        client.open_outbound("ticket_fixture")
        self.assertTrue(client.send_text("hello"))
        self.assertEqual(client.read_text(),"incoming")
        worker.join(6);self.assertFalse(worker.is_alive());self.assertFalse(errors)

    def test_private_chat_rejects_second_peer(self):
        a,b=socket.socketpair();self.addCleanup(a.close);self.addCleanup(b.close)
        client=PrivateSwitchboard(Wire(a),"bot@example.invalid","peer@example.invalid")
        client.ready=True
        Wire(b).send("JOI","other@example.invalid","Other")
        with self.assertRaises(WireError):client.read_text()
        self.assertFalse(client.ready)

    def test_readonly_dispatch_rejects_private_resolution(self):
        with self.assertRaisesRegex(WireError,"dispatch_dns_not_public"):
            dispatch_preflight(resolve=lambda *a:[(None,None,None,None,("127.0.0.1",1863))],
                               connect=lambda *a,**kw:self.fail("must not connect"))
