"""Offline MSNP8/9 contact snapshot, presence and legacy challenge handler.

Remote roster entries are never local bridge authorizations.
"""
import hashlib
import re
from dataclasses import dataclass, replace
from urllib.parse import quote, unquote
from uuid import uuid4
from msnp_wire import ProtocolError, encode

LIST_BITS={"FL":1,"AL":2,"BL":4,"RL":8}
CONTACT_ACTIONS=frozenset(("add","remove","block","unblock"))

# Local-only state: ADD FL succeeded, but no authoritative presence arrived.
UNCONFIRMED="UNK"
OFFLINE_STATES=frozenset(("FLN","HDN"))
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
        self.mutation=None
        self.presence_ids={}
        self.unconfirmed_attempts=set()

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

    def changing(self,peer):
        return self.mutation is not None and self.mutation["peer"]==peer

    def begin_change(self,action,peer):
        if not isinstance(action,str) or action not in CONTACT_ACTIONS:
            raise ValueError("Invalid contact action")
        peer=address(peer)
        if "%" in peer:
            raise ValueError("Percent-escaped contact addresses are not supported")
        if self.state!="online" or self.mutation is not None:
            raise ProtocolError("Contact change unavailable or already pending")
        c=self.contacts.get(peer)
        flags=c.lists if c is not None else 0
        if action=="add":
            if flags & 4:
                raise PermissionError("Unblock explicitly before adding")
            if c is None and len(self.contacts)>=self.max_entries:
                raise ProtocolError("Contact capacity reached")
            wanted=[("ADD","FL",1),("ADD","AL",2)]
        elif action=="remove":
            wanted=[("REM","FL",1),("REM","AL",2)]
        elif action=="block":
            if c is None:
                raise PermissionError("Contact not found")
            # AL and BL can be mutually exclusive on some servers. Local
            # traffic is disabled for the entire change, including the gap.
            wanted=[("REM","AL",2),("ADD","BL",4)]
        else:
            if c is None or not flags & 4:
                raise PermissionError("Contact is not blocked")
            wanted=[("REM","BL",4)]
            if flags & 1:
                wanted.append(("ADD","AL",2))
        steps=[(command,lst) for command,lst,bit in wanted
               if bool(flags & bit)!=(command=="ADD")]
        ident=uuid4().hex
        if not steps:
            return ident,None,("contact_changed",peer,action,ident)
        self.mutation={"id":ident,"peer":peer,"action":action,"steps":steps,
                       "wire":None,"confirmed":0,"rejected":False}
        return ident,self._next_mutation_packet(),("contact_pending",peer,action,ident)

    def _next_mutation_packet(self):
        m=self.mutation
        command,lst=m["steps"][0]
        ident=self.next_id()
        peer=m["peer"]
        m["wire"]=ident
        if command=="ADD":
            c=self.contacts.get(peer)
            name=quote(c.nickname if c is not None and c.nickname else peer,safe="")
            if not name or len(name)>1024:
                name=quote(peer,safe="")
            return encode(command,ident,lst,peer,name)
        return encode(command,ident,lst,peer)

    def abandon_change(self):
        m=self.mutation
        self.mutation=None
        if m is None:
            return []
        return [("contact_rejected" if m["rejected"] else "contact_unknown",
                 m["peer"],m["action"],m["id"],m["confirmed"])]

    def _apply_membership(self,command,lst,peer,nickname=None):
        c=self.contacts.get(peer)
        flags=c.lists if c is not None else 0
        bit=LIST_BITS[lst]
        if command=="ADD":
            if c is None and len(self.contacts)>=self.max_entries:
                raise ProtocolError("Contact capacity reached")
            c=c or Contact(peer,peer,0,())
            fresh_fl=lst=="FL" and not flags & 1
            groups=(0,) if fresh_fl and 0 in self.groups else c.groups
            if fresh_fl:
                self.unconfirmed_attempts.discard(peer)
            self.contacts[peer]=replace(c,lists=flags|bit,groups=groups,
                                        presence=UNCONFIRMED if fresh_fl else c.presence,
                                        nickname=nickname if nickname is not None else c.nickname)
        elif c is not None:
            remaining=flags & ~bit
            if lst=="FL" or not remaining:
                self.unconfirmed_attempts.discard(peer)
            if remaining:
                self.contacts[peer]=replace(c,lists=remaining,
                    groups=() if lst=="FL" else c.groups,
                    presence="FLN" if lst=="FL" else c.presence)
            else:
                self.contacts.pop(peer)
                self.presence_ids.pop(peer,None)

    def _membership(self,frame):
        a=frame.args
        cmd=frame.command
        if self.state!="online" or len(a)!=(5 if cmd=="ADD" else 4):
            raise ProtocolError("Unexpected membership change")
        ident,lst,serial,raw_peer=a[:4]
        peer=address(raw_peer)
        version=number(serial,4294967295)
        if lst not in LIST_BITS or version<self.version:
            raise ProtocolError("Invalid membership revision")
        nickname=unquote(a[4]) if cmd=="ADD" else None
        if ident=="0" and lst=="RL":
            self._apply_membership(cmd,lst,peer,nickname)
            self.version=version
            return [("contact_request" if cmd=="ADD" else "contact_request_removed",peer)]
        m=self.mutation
        if (m is None or ident!=m["wire"] or peer!=m["peer"]
                or (cmd,lst)!=m["steps"][0]):
            raise ProtocolError("Unexpected membership acknowledgement")
        self._apply_membership(cmd,lst,peer,nickname)
        self.version=version
        if (cmd,lst)==("ADD","FL"):
            self.presence_ids[peer]=ident
        elif (cmd,lst)==("REM","FL"):
            self.presence_ids.pop(peer,None)
        m["steps"].pop(0)
        m["confirmed"]+=1
        if m["steps"]:
            return [("send",self._next_mutation_packet())]
        self.mutation=None
        return [("contact_changed",peer,m["action"],m["id"])]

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
        self.presence_ids.clear()
        self.unconfirmed_attempts.clear()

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
                    if len(a)<3:
                        raise ProtocolError("Unexpected initial presence")
                    acct=address(a[2])
                    if a[0]!=self.change_id:
                        if self.presence_ids.get(acct)!=a[0]:
                            raise ProtocolError("Unexpected initial presence")
                        self.presence_ids.pop(acct,None)
                    a=a[1:]
                if len(a) not in (4,5) or a[0] not in STATES:
                    raise ProtocolError("Invalid presence")
                state,acct,nick=a[0],address(a[1]),unquote(a[2])
            if acct in self.contacts:
                c=self.contacts[acct]
                self.unconfirmed_attempts.discard(acct)
                self.contacts[acct]=replace(c,presence=state,nickname=c.nickname if nick is None else nick)
                return [("presence",acct,state)]
            return []
        elif cmd=="QNG":
            if not self.ping_pending or len(a)>1:
                raise ProtocolError("Unexpected ping response")
            self.ping_pending=False
            return [("pong",number(a[0],3600) if a else 60)]
        elif cmd in ("ADD","REM"):
            if self.state!="online":
                self.invalidate()
                return [("resync_required",)]
            return self._membership(f)
        elif cmd.isdigit() and self.mutation is not None and a and a[0]==self.mutation["wire"]:
            self.mutation["rejected"]=True
            self.invalidate()
            return [("resync_required",)]
        elif cmd in ("REA","ADG","RMG","REG","OUT"):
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
