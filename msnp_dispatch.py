"""Per-provider notification and switchboard dispatch, no implicit trust."""
import re
from dataclasses import dataclass, field
from msnp_wire import ProtocolError, encode
from msnp_roster import address
from msnp_login import ServerProfile

@dataclass(frozen=True)
class Invitation:
    peer: str
    destination: str
    ticket: str=field(repr=False)
    session_id: str|None=None

class Dispatch:
    def __init__(self, platform, roster, switchboards, allowed):
        if platform not in ("selfhost","crosstalk") or not isinstance(switchboards,ServerProfile):
            raise ValueError("Invalid MSN provider")
        if switchboards.name!=platform:
            raise ValueError("Switchboard profile must match provider")
        self.platform=platform
        self.roster=roster
        self.switchboards=switchboards
        self.allowed=allowed
        self.pending=None
        self.pending_revoked=False

    def invalidate_revoked(self, allowed):
        """Do not resurrect an in-flight invitation after revoke/regrant."""
        if self.pending is not None and self.pending[1] not in allowed:
            self.pending_revoked=True

    def eligible(self,peer):
        c=self.roster.contacts.get(peer)
        return (self.roster.state=="online" and not self.roster.changing(peer)
                and c is not None and c.eligible and self.allowed(peer))

    def request(self,peer):
        peer=address(peer)
        if self.pending is not None or not self.eligible(peer):
            raise PermissionError("Contact not available or request pending")
        ident=self.roster.next_id()
        self.pending=(ident,peer)
        self.pending_revoked=False
        return encode("XFR",ident,"SB")

    @staticmethod
    def ticket(value):
        if not re.fullmatch(r"[!-~]{1,2048}",value):
            raise ProtocolError("Invalid switchboard ticket")
        return value

    def handle(self,frame):
        a=frame.args
        if frame.command=="RNG":
            if len(a)!=6 or a[2]!="CKI" or not re.fullmatch(r"[0-9]{1,20}",a[0]):
                raise ProtocolError("Invalid invitation")
            peer=address(a[4])
            if not self.eligible(peer):
                return [("ignored",)]
            self.switchboards.destination(a[1])
            return [("incoming",Invitation(peer,a[1],self.ticket(a[3]),a[0]))]
        if frame.command=="XFR":
            if len(a)!=5 or a[1]!="SB" or a[3]!="CKI" or self.pending is None or a[0]!=self.pending[0]:
                raise ProtocolError("Unexpected switchboard redirect")
            _,peer=self.pending
            self.pending=None
            revoked=self.pending_revoked
            self.pending_revoked=False
            if revoked or not self.eligible(peer):
                return [("cancelled",)]
            self.switchboards.destination(a[2])
            return [("outgoing",Invitation(peer,a[2],self.ticket(a[4])))]
        if frame.command.isdigit() and self.pending is not None and a and a[0]==self.pending[0]:
            self.pending=None
            self.pending_revoked=False
            return [("rejected",)]
        return self.roster.handle(frame)
