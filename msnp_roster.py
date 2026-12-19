"""Offline MSNP8/9 contact snapshot, presence and legacy challenge handler.

Remote roster entries are never local bridge authorizations.
"""
import hashlib
import re
from dataclasses import dataclass, replace
from urllib.parse import unquote
from msnp_wire import ProtocolError, encode

STATES=frozenset({"NLN","BSY","IDL","AWY","BRB","PHN","LUN","HDN","FLN"})

def number(value, maximum=10000):
    if not re.fullmatch(r"[0-9]{1,10}",value) or int(value)>maximum:
        raise ProtocolError("Invalid numeric field")
    return int(value)

def address(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9.!#$&'*+/=?^_`{|}~-]{1,128}@[A-Za-z0-9.-]{1,125}",value):
        raise ProtocolError("Invalid contact")
    return value.lower()

@dataclass(frozen=True)
class Contact:
    account: str
    nickname: str
    lists: int
    groups: tuple
    presence: str="FLN"

    @property
    def eligible(self):
        # A local explicit grant is still required; never use this alone.
        return bool(self.lists & 1) and not bool(self.lists & 4)

class Roster:
    def __init__(self, product_id=None, product_key=None, *, max_entries=10000):
        if (product_id is None) != (product_key is None) or (product_id is not None and (not re.fullmatch(r"[!-~]{1,128}",product_id) or not re.fullmatch(r"[!-~]{1,128}",product_key))):
            raise ValueError("Invalid configured legacy client identity")
        self.product_id=product_id
        self._product_key=product_key
        self.max_entries=max_entries
        self.contacts={}
        self.groups={}
        self.seq=4
        self.state="new"
        self.sync_id=None
        self.change_id=None
        self.query_ids=set()
        self.version=None
        self.expected=None
        self.ping_pending=False

    def next_id(self):
        self.seq+=1
        return str(self.seq)

    def start(self):
        if self.state!="new":
            raise ProtocolError("Already started")
        self.sync_id=self.next_id()
        self.state="sync"
        return encode("SYN",self.sync_id,0)

    def complete_snapshot(self):
        return self.expected is not None and (len(self.contacts),len(self.groups))==self.expected

    def set_online(self):
        if self.state!="synced":
            raise ProtocolError("Roster not synchronized")
        self.change_id=self.next_id()
        self.state="presence"
        return encode("CHG",self.change_id,"NLN",0)

    def ping(self):
        if self.state!="online" or self.ping_pending:
            raise ProtocolError("Cannot ping")
        self.ping_pending=True
        return encode("PNG")

    def handle(self,f):
        try:
            return self._handle(f)
        except ProtocolError:
            self.invalidate()
            raise

    def invalidate(self):
        self.state="stale"
        self.contacts={}
        self.groups={}
        self.expected=None
        self.query_ids.clear()
        self.ping_pending=False

    def _handle(self,f):
        a=f.args
        cmd=f.command
        if self.state in ("new","stale"):
            raise ProtocolError("Invalid roster state")
        if cmd=="CHL":
            if len(a)!=2 or a[0]!="0" or not re.fullmatch(r"[!-~]{1,128}",a[1]) or len(self.query_ids)>=4:
                raise ProtocolError("Invalid legacy challenge")
            if self.product_id is None:
                raise ProtocolError("Unexpected challenge for third-party client")
            ident=self.next_id()
            # MD5 is required by this historical protocol; not password hashing.
            digest=hashlib.md5((a[1]+self._product_key).encode("ascii"),usedforsecurity=False).hexdigest().encode("ascii")
            self.query_ids.add(ident)
            return [("send",encode("QRY",ident,self.product_id,payload=digest))]
        if cmd=="QRY":
            if len(a)!=1 or a[0] not in self.query_ids or f.payload:
                raise ProtocolError("Unexpected challenge response")
            self.query_ids.remove(a[0])
            return []
        if cmd=="SYN":
            if self.state!="sync" or self.expected is not None or len(a)!=4 or a[0]!=self.sync_id:
                raise ProtocolError("Full snapshot required")
            self.version=number(a[1],4294967295)
            self.expected=(number(a[2],self.max_entries),number(a[3],self.max_entries))
        elif cmd=="LSG":
            if self.state!="sync" or self.expected is None or len(a)!=3:
                raise ProtocolError("Unexpected group")
            ident=number(a[0],4294967295)
            if ident in self.groups or len(self.groups)>=self.expected[1]:
                raise ProtocolError("Invalid group count")
            self.groups[ident]=unquote(a[1])
        elif cmd=="LST":
            if self.state!="sync" or self.expected is None or len(a) not in (3,4):
                raise ProtocolError("Unexpected contact")
            acct=address(a[0])
            flags=number(a[2],31)
            groups=tuple(number(x,4294967295) for x in a[3].split(",")) if len(a)==4 else ()
            if acct in self.contacts or len(self.contacts)>=self.expected[0]:
                raise ProtocolError("Invalid contact count")
            self.contacts[acct]=Contact(acct,unquote(a[1]),flags,groups)
        elif cmd in ("GTC","BLP","PRP","BPR","MSG","NOT"):
            # Do not retain profile, phone, mail notification or other personal data.
            return []
        elif cmd=="CHG":
            if self.state!="presence" or len(a)<3 or a[:2]!=(self.change_id,"NLN"):
                raise ProtocolError("Unexpected presence acknowledgement")
            self.state="online"
            return [("online",)]
        elif cmd in ("ILN","NLN","FLN"):
            if self.state!="online":
                raise ProtocolError("Presence before ready")
            if cmd=="FLN":
                if len(a)!=1:
                    raise ProtocolError("Invalid offline event")
                acct=address(a[0])
                state="FLN"
                nick=None
            else:
                if cmd=="ILN":
                    if not a or a[0]!=self.change_id:
                        raise ProtocolError("Unexpected initial presence")
                    a=a[1:]
                if len(a) not in (4,5) or a[0] not in STATES:
                    raise ProtocolError("Invalid presence")
                state,acct,nick=a[0],address(a[1]),unquote(a[2])
            if acct in self.contacts:
                c=self.contacts[acct]
                self.contacts[acct]=replace(c,presence=state,nickname=c.nickname if nick is None else nick)
                return [("presence",acct,state)]
            return []
        elif cmd=="QNG":
            if not self.ping_pending or len(a)>1:
                raise ProtocolError("Unexpected ping response")
            self.ping_pending=False
            return [("pong",number(a[0],3600) if a else 60)]
        elif cmd in ("ADD","REM","REA","ADG","RMG","REG","OUT"):
            # A fresh authenticated full sync is required after a roster mutation.
            self.invalidate()
            return [("resync_required",)]
        else:
            raise ProtocolError("Unsupported notification event")
        if self.state=="sync" and self.complete_snapshot():
            if any(g not in self.groups for c in self.contacts.values() for g in c.groups):
                raise ProtocolError("Unknown contact group")
            self.state="synced"
            return [("synced",)]
        return []
