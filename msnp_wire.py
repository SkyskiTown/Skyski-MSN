"""Experimental MSNP8/9 wire primitives; no authentication or live connection."""
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from email import policy
from email.errors import MessageError
from email.headerregistry import HeaderRegistry, UnstructuredHeader
from email.parser import BytesParser, BytesHeaderParser

class ProtocolError(ValueError):
    pass

# MSNP uses a braced GUID in Message-ID, rather than an RFC mail msg-id.
# Keep normal MIME header validation for every other header, and validate
# the legacy ID separately in the chunk assembler.
_headers=HeaderRegistry()
_headers.map_to_type("message-id",UnstructuredHeader)
_MSNP_MIME=policy.default.clone(header_factory=_headers)

@dataclass(frozen=True)
class Frame:
    command: str
    args: tuple = field(repr=False)
    payload: bytes = field(default=b"", repr=False)

# Only commands whose payload format is understood for this experimental profile.
PAYLOAD_COMMANDS = frozenset(("MSG", "NOT", "PAG", "QRY", "PGD"))

class Decoder:
    def __init__(self, max_line=4096, max_payload=65536):
        self.max_line = max_line
        self.max_payload = max_payload
        self.buffer = bytearray()
        self.header = None
        self.failed = False

    def feed(self, data):
        if self.failed:
            raise ProtocolError("Decoder closed after invalid frame")
        self.buffer.extend(data)
        frames = []
        try:
            while True:
                if self.header is None:
                    end = self.buffer.find(b"\r\n")
                    if end < 0:
                        if len(self.buffer) > self.max_line + 1:
                            raise ProtocolError("Command too long")
                        break
                    if end > self.max_line:
                        raise ProtocolError("Command too long")
                    line = bytes(self.buffer[:end])
                    del self.buffer[:end+2]
                    try:
                        command, *args = line.decode("utf-8").split(" ")
                    except UnicodeError:
                        raise ProtocolError("Malformed UTF-8 command") from None
                    if not re.fullmatch(r"[A-Z]{3}|[0-9]{3}",command) or any(
                            not a or any(c.isspace() or ord(c)<32 or 127<=ord(c)<160 for c in a) for a in args):
                        raise ProtocolError("Malformed command")
                    if command not in PAYLOAD_COMMANDS or (command == "QRY" and len(args) == 1):
                        frames.append(Frame(command,tuple(args)))
                        continue
                    if not args or not re.fullmatch(r"[0-9]{1,9}",args[-1]):
                        raise ProtocolError("Missing payload length")
                    size = int(args[-1])
                    if size > self.max_payload:
                        raise ProtocolError("Payload too long")
                    self.header = (command,tuple(args),size)
                command,args,size = self.header
                if len(self.buffer) < size:
                    break
                payload = bytes(self.buffer[:size])
                del self.buffer[:size]
                self.header = None
                frames.append(Frame(command,args,payload))
        except ProtocolError:
            self.failed = True
            self.buffer.clear()
            self.header = None
            raise
        return frames

    def finish(self):
        if self.failed or self.header is not None or self.buffer:
            raise ProtocolError("Incomplete or invalid stream")

def encode(command, *args, payload=None):
    if not re.fullmatch(r"[A-Z]{3}",command):
        raise ProtocolError("Invalid command")
    if any(not re.fullmatch(r"[!-~]+", str(a)) for a in args):
        raise ProtocolError("Invalid argument")
    if (payload is not None) != (command in PAYLOAD_COMMANDS):
        raise ProtocolError("Incorrect payload usage")
    items = [command,*map(str,args)]
    if payload is not None:
        if not isinstance(payload,bytes) or len(payload)>65536:
            raise ProtocolError("Invalid payload")
        items.append(str(len(payload)))
    line = " ".join(items).encode("ascii")
    if len(line)>4096:
        raise ProtocolError("Command too long")
    return line+b"\r\n"+(payload or b"")

def text_payload(text):
    if not isinstance(text,str) or not text.strip() or any((ord(c)<32 and c not in "\r\n\t") or 127<=ord(c)<160 for c in text):
        raise ProtocolError("Empty message")
    try:
        body = text.replace("\r\n","\n").replace("\r","\n").replace("\n","\r\n").encode("utf-8")
    except UnicodeError:
        raise ProtocolError("Invalid message encoding") from None
    payload = b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"+body
    # Conservative legacy switchboard limit; splitting is a separate concern.
    if len(payload)>1200:
        raise ProtocolError("Legacy message exceeds local 1200-byte limit")
    return payload

def _read_complete_text(payload, *, assembled=False):
    if b"\r\n\r\n" not in payload:
        return None
    try:
        m = BytesParser(policy=_MSNP_MIME).parsebytes(payload)
        if (m.defects or m.is_multipart() or len(m.get_all("Content-Type",[]))!=1
                or len(m.get_all("Content-Transfer-Encoding",[]))>1 or m.get_content_type()!="text/plain"
                or any(getattr(h,"defects",()) for h in m.values())):
            return None
        # Never expose the text prefix of a segmented message. Only the
        # reassembler below may decode its complete byte sequence.
        if not assembled and ("Chunks" in m or "Chunk" in m):
            return None
        if m.get_content_charset("utf-8").lower() not in ("utf-8","us-ascii","ascii"):
            return None
        data=m.get_payload(decode=True)
        if m.defects:
            return None
        text=data.decode(m.get_content_charset("utf-8"),errors="strict") if data is not None else None
        if text is None or any((ord(c)<32 and c not in "\r\n\t") or 127<=ord(c)<160 for c in text):
            return None
        return text
    except (UnicodeError, LookupError, ValueError, MessageError, RecursionError):
        return None


def read_text(frame):
    """Read a single complete plain-text MSG, never an individual chunk."""
    return _read_complete_text(frame.payload) if frame.command=="MSG" else None


@dataclass(repr=False)
class _TextPart:
    body: bytes
    charset: str | None
    encoding: str | None
    first_header: bytes | None = None


@dataclass(repr=False)
class _TextAssembly:
    deadline: float
    parts: dict = field(default_factory=dict)
    total: int | None = None
    size: int = 0


class TextReassembler:
    """Per-private-switchboard assembly; no attachment or outbound splitting.

    Reference: the pinned CrossTalk candidate's SB emits Message-ID, Chunks
    on the first MSG and Chunk on continuations. Keep body bytes until all
    indexes are present: the legacy wire can split a UTF-8 code point.
    """
    MAX_PARTS=16
    MAX_ACTIVE=8
    MAX_BODY=16384
    MAX_HEADER=4096
    MAX_RETIRED=128
    TIMEOUT=30
    RETIRED_TTL=60

    def __init__(self, *, clock=time.monotonic):
        self._clock=clock
        self._pending={}
        self._retired=OrderedDict()

    @property
    def has_pending(self):
        return bool(self._pending)

    def clear(self):
        self._pending.clear()
        self._retired.clear()

    def _retire(self, ident, now):
        self._pending.pop(ident,None)
        self._retired[ident]=now+self.RETIRED_TTL
        self._retired.move_to_end(ident)
        while len(self._retired)>self.MAX_RETIRED:
            self._retired.popitem(last=False)

    def expire(self, now=None):
        now=self._clock() if now is None else now
        for ident,assembly in tuple(self._pending.items()):
            if now>=assembly.deadline:
                self._retire(ident,now)
        while self._retired and next(iter(self._retired.values()))<=now:
            self._retired.popitem(last=False)

    @staticmethod
    def _metadata(headers, *, first):
        content=headers.get_all("Content-Type",[])
        encodings=headers.get_all("Content-Transfer-Encoding",[])
        if (len(content)>1 or len(encodings)>1 or
                (first and len(content)!=1)):
            raise ValueError("Invalid text headers")
        charset=None
        if content:
            if headers.get_content_type()!="text/plain":
                raise ValueError("Not plain text")
            charset=headers.get_content_charset("utf-8").lower()
            if charset in ("us-ascii","ascii"):
                charset="ascii"
            if charset not in ("ascii","utf-8"):
                raise ValueError("Unsupported text charset")
        encoding=str(encodings[0]).strip().lower() if encodings else None
        if encoding not in (None,"7bit","8bit","binary","base64","quoted-printable"):
            raise ValueError("Unsupported text encoding")
        return charset,encoding

    def read(self, frame):
        if frame.command!="MSG":
            return None
        now=self._clock()
        self.expire(now)
        raw_header,separator,body=frame.payload.partition(b"\r\n\r\n")
        if not separator or len(raw_header)>self.MAX_HEADER:
            return None
        try:
            headers=BytesHeaderParser(policy=_MSNP_MIME).parsebytes(raw_header+separator)
            if headers.defects or any(getattr(h,"defects",()) for h in headers.values()):
                return None
            totals=headers.get_all("Chunks",[])
            indexes=headers.get_all("Chunk",[])
            if not totals and not indexes:
                return read_text(frame)
            ids=headers.get_all("Message-ID",[])
            if len(ids)!=1:
                return None
            ident=str(ids[0]).strip().lower()
            if not re.fullmatch(r"[a-z0-9{}_.@<>+-]{1,128}",ident):
                return None
            if ident in self._retired:
                return None
            # Exactly one of Chunks (first, index zero) or Chunk (following).
            if len(totals)+len(indexes)!=1:
                self._retire(ident,now)
                return None
            first=bool(totals)
            value=str((totals or indexes)[0]).strip()
            if not re.fullmatch(r"[0-9]{1,2}",value):
                self._retire(ident,now)
                return None
            number=int(value)
            if not 1<=number<=self.MAX_PARTS or (not first and number==self.MAX_PARTS):
                self._retire(ident,now)
                return None
            try:
                charset,encoding=self._metadata(headers,first=first)
            except ValueError:
                self._retire(ident,now)
                return None
            index=0 if first else number
            part=_TextPart(body,charset,encoding,raw_header if first else None)
            assembly=self._pending.get(ident)
            if assembly is None:
                if len(self._pending)>=self.MAX_ACTIVE:
                    self._retire(ident,now)
                    return None
                assembly=_TextAssembly(now+self.TIMEOUT)
                self._pending[ident]=assembly
            if index in assembly.parts:
                # Duplicate identical bytes are not appended and do not
                # extend the deadline. Any conflicting copy poisons the ID.
                if assembly.parts[index]!=part or (first and assembly.total!=number):
                    self._retire(ident,now)
                return None
            if assembly.total is not None and index>=assembly.total:
                self._retire(ident,now)
                return None
            if first:
                if any(i>=number for i in assembly.parts):
                    self._retire(ident,now)
                    return None
                assembly.total=number
            assembly.size+=len(body)
            if assembly.size>self.MAX_BODY:
                self._retire(ident,now)
                return None
            assembly.parts[index]=part
            if assembly.total is None or len(assembly.parts)!=assembly.total:
                return None
            head=assembly.parts[0]
            # Continuations may omit MIME metadata, but must not contradict
            # the first part. Decode transfer encoding/UTF-8 only once.
            if any((p.charset is not None and p.charset!=head.charset) or
                   (p.encoding is not None and p.encoding!=(head.encoding or "7bit"))
                   for i,p in assembly.parts.items() if i):
                self._retire(ident,now)
                return None
            payload=head.first_header+b"\r\n\r\n"+b"".join(
                assembly.parts[i].body for i in range(assembly.total))
            self._retire(ident,now)
            return _read_complete_text(payload,assembled=True)
        except (UnicodeError, LookupError, ValueError, MessageError, RecursionError):
            return None
