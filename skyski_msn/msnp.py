"""New MSNP9 wire and authenticated one-to-one switchboard building blocks.

Historical protocol documentation is not proof of current CrossTalk login
compatibility. No password login or dynamically advertised host is attempted
by this module by default.
"""
from __future__ import annotations
from dataclasses import dataclass
import ipaddress
import re
import socket
import time
from urllib.parse import unquote
from .core import address, body_text

DISPATCH_HOST="ms.msgrsvcs.ctsrv.xyz"
DISPATCH_PORT=1863
MAX_LINE=4096
MAX_PAYLOAD=65536
PAYLOAD_COMMANDS=frozenset(("MSG","NOT","IPG","GCF","UBX","QRY","PAG","PGD"))
MIME=b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"


class WireError(RuntimeError):
    pass


class WireIdle(WireError):
    """No complete frame yet; buffered data is preserved."""


@dataclass(frozen=True)
class Frame:
    command: str
    args: tuple[str,...]
    payload: bytes | None = None


class Decoder:
    def __init__(self):
        self.buffer=bytearray()
        self.pending=None

    def feed(self,data):
        if not isinstance(data,bytes) or len(data)>MAX_PAYLOAD+MAX_LINE:
            raise WireError("invalid_chunk")
        self.buffer.extend(data)
        if len(self.buffer)>MAX_PAYLOAD+MAX_LINE+8192:
            raise WireError("buffer_limit")

    def pop(self):
        if self.pending is None:
            pos=self.buffer.find(b"\r\n")
            if pos<0:
                if len(self.buffer)>MAX_LINE:
                    raise WireError("line_limit")
                return None
            if pos>MAX_LINE:
                raise WireError("line_limit")
            raw=bytes(self.buffer[:pos])
            del self.buffer[:pos+2]
            try:
                tokens=raw.decode("ascii").split(" ")
            except UnicodeError:
                raise WireError("invalid_command") from None
            if (not tokens or not re.fullmatch(r"[A-Z]{3}|[0-9]{3}",tokens[0])
                or any(not token or any(ord(c)<33 or ord(c)>126 for c in token) for token in tokens)):
                raise WireError("invalid_command")
            command,args=tokens[0],tuple(tokens[1:])
            if command not in PAYLOAD_COMMANDS or (command=="QRY" and len(args)==1):
                return Frame(command,args)
            if not args or not re.fullmatch(r"[0-9]{1,6}",args[-1]) or int(args[-1])>MAX_PAYLOAD:
                raise WireError("payload_limit")
            self.pending=command,args,int(args[-1])
        command,args,size=self.pending
        if len(self.buffer)<size:
            return None
        payload=bytes(self.buffer[:size])
        del self.buffer[:size]
        self.pending=None
        return Frame(command,args,payload)


def command_line(command,*args,payload=None):
    if not re.fullmatch(r"[A-Z]{3}",command):
        raise WireError("invalid_command")
    values=[command,*map(str,args)]
    if any(not value or any(ord(c)<33 or ord(c)>126 for c in value) for value in values):
        raise WireError("invalid_argument")
    if payload is not None:
        if not isinstance(payload,bytes) or len(payload)>MAX_PAYLOAD or command not in PAYLOAD_COMMANDS:
            raise WireError("invalid_payload")
        values.append(str(len(payload)))
    line=(" ".join(values)+"\r\n").encode("ascii")
    if len(line)>MAX_LINE:
        raise WireError("line_limit")
    return line+(payload or b"")


def encode_text(text):
    payload=MIME+body_text(text).encode("utf-8")
    if len(payload)>1200:
        raise WireError("legacy_text_limit")
    return payload


def decode_text(payload):
    if not isinstance(payload,bytes) or len(payload)>MAX_PAYLOAD:
        return None
    header,sep,body=payload.partition(b"\r\n\r\n")
    if not sep or len(header)>4096:
        return None
    lines=header.split(b"\r\n")
    headers={}
    for line in lines:
        key,sep,value=line.partition(b":")
        if not sep or key.lower() in headers:
            return None
        headers[key.lower()]=value.strip().lower()
    # Never forward partial multi-part or non-text MIME frames.
    if any(k in headers for k in (b"chunks",b"chunk",b"message-id",b"content-transfer-encoding")):
        return None
    ctype=headers.get(b"content-type",b"")
    if not re.fullmatch(rb"text/plain\s*;\s*charset\s*=\s*[\"']?utf-8[\"']?",ctype):
        return None
    try:
        return body_text(body.decode("utf-8"))
    except (UnicodeError,ValueError):
        return None


class Wire:
    def __init__(self,sock):
        self.socket=sock
        self.decoder=Decoder()

    def read(self,timeout=5):
        deadline=time.monotonic()+timeout
        while True:
            frame=self.decoder.pop()
            if frame:
                return frame
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise WireIdle("frame_timeout")
            self.socket.settimeout(remaining)
            try:
                raw=self.socket.recv(8192)
            except TimeoutError:
                raise WireIdle("frame_timeout") from None
            except OSError:
                raise WireError("read_failed") from None
            if not raw:
                raise WireError("peer_closed")
            self.decoder.feed(raw)

    def send(self,command,*args,payload=None,timeout=5):
        self.socket.settimeout(timeout)
        try:
            self.socket.sendall(command_line(command,*args,payload=payload))
        except OSError:
            raise WireError("write_failed") from None

    def close(self):
        self.socket.close()


def dispatch_preflight(*,resolve=socket.getaddrinfo,connect=socket.create_connection):
    """Explicit one-shot version probe; no account, password or ticket."""
    try:
        infos=resolve(DISPATCH_HOST,DISPATCH_PORT,socket.AF_INET,socket.SOCK_STREAM)
        ips=sorted({str(ipaddress.IPv4Address(item[4][0])) for item in infos})
    except (OSError,ValueError):
        raise WireError("dispatch_dns_failed") from None
    if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
        raise WireError("dispatch_dns_not_public")
    try:
        sock=connect((ips[0],DISPATCH_PORT),timeout=5)
    except OSError:
        raise WireError("dispatch_connect_failed") from None
    wire=Wire(sock)
    try:
        wire.send("VER",1,"MSNP9","CVR0")
        frame=wire.read()
        if frame.command!="VER" or not frame.args or frame.args[0]!="1" or "MSNP9" not in frame.args[1:]:
            raise WireError("dispatch_version_mismatch")
        return "msnp9_reported"
    finally:
        wire.close()


class PrivateSwitchboard:
    """One already-created socket; only an authenticated, expected peer.
    Opening the underlying socket and obtaining tickets belongs to the
    notification/authentication transport, not to a Telegram input."""
    def __init__(self,wire,account,peer):
        self.wire=wire
        self.account,self.peer=address(account),address(peer)
        if self.account==self.peer:
            raise WireError("same_peer")
        self.seq=0
        self.ready=False
        self.incoming=[]

    def _next(self):
        self.seq+=1
        return self.seq

    def _expect(self,command,tid,*prefix):
        frame=self.wire.read()
        if frame.command!=command or frame.args[:1+len(prefix)]!=(str(tid),*prefix):
            raise WireError("unexpected_switchboard_response")
        return frame

    def open_outbound(self,ticket):
        tid=self._next()
        self.wire.send("USR",tid,self.account,ticket)
        response=self._expect("USR",tid,"OK")
        if len(response.args)<3 or address(response.args[2])!=self.account:
            raise WireError("switchboard_account_mismatch")
        tid=self._next()
        self.wire.send("CAL",tid,self.peer)
        self._expect("CAL",tid,"RINGING")
        join=self.wire.read()
        if join.command!="JOI" or not join.args or address(join.args[0])!=self.peer:
            raise WireError("unexpected_peer")
        self.ready=True

    def open_inbound(self,ticket,session):
        tid=self._next()
        self.wire.send("ANS",tid,self.account,ticket,session)
        roster=self._expect("IRO",tid,"1","1")
        if len(roster.args)<4 or address(roster.args[3])!=self.peer:
            raise WireError("unexpected_peer")
        self._expect("ANS",tid,"OK")
        self.ready=True

    def _receive(self,frame):
        if frame.command=="BYE":
            self.ready=False
            raise WireError("private_chat_closed")
        if frame.command in ("JOI","IRO","RNG"):
            self.ready=False
            raise WireError("unexpected_additional_peer")
        if frame.command!="MSG":
            return None
        if len(frame.args)<3 or address(frame.args[0])!=self.peer:
            self.ready=False
            raise WireError("unexpected_sender")
        return decode_text(frame.payload)

    def read_text(self,timeout=5):
        if not self.ready:
            raise WireError("private_chat_not_ready")
        if self.incoming:
            return self.incoming.pop(0)
        return self._receive(self.wire.read(timeout))

    def send_text(self,text):
        if not self.ready:
            raise WireError("private_chat_not_ready")
        tid=self._next()
        self.wire.send("MSG",tid,"A",payload=encode_text(text))
        deadline=time.monotonic()+5
        for _ in range(32):
            left=deadline-time.monotonic()
            if left<=0:
                break
            frame=self.wire.read(left)
            if frame.command=="ACK" and frame.args==(str(tid),):
                return True
            if frame.command=="NAK" and frame.args==(str(tid),):
                return False
            if frame.command in ("ACK","NAK"):
                raise WireError("unexpected_ack")
            message=self._receive(frame)
            if message is not None:
                self.incoming.append(message)
        raise WireError("ack_not_confirmed")

    def close(self):
        self.ready=False
        self.wire.close()
