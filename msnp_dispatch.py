"""Per-provider notification and switchboard dispatch, no implicit trust."""
import re
from dataclasses import dataclass, field
from msnp_wire import ProtocolError, encode
from msnp_roster import address, UNCONFIRMED, OFFLINE_STATES
from msnp_login import ServerProfile

@dataclass(frozen=True)
class Invitation:
    peer: str
    destination: str
    ticket: str=field(repr=False)
    session_id: str|None=None
    binding_offer: str|None=field(default=None,repr=False)

class Dispatch:
    def __init__(self, platform, roster, switchboards, allowed, binding_offer=None):
        if platform not in ("selfhost","crosstalk") or not isinstance(switchboards,ServerProfile):
            raise ValueError("Invalid MSN provider")
        if switchboards.name!=platform:
            raise ValueError("Switchboard profile must match provider")
        self.platform=platform
        self.roster=roster
        self.switchboards=switchboards
        self.allowed=allowed
        self._binding_offer=binding_offer or (lambda peer:None)
        self.pending=None
        self.pending_revoked=False

    def invalidate_revoked(self, allowed):
        """Do not resurrect an in-flight invitation after revoke/regrant."""
        if self.pending is not None and self.pending[1] not in allowed:
            self.pending_revoked=True

    def invalidate_peer(self,peer):
        if self.pending is not None and self.pending[1]==peer:
            self.pending_revoked=True

    def eligible(self,peer):
        c=self.roster.contacts.get(peer)
        return (self.roster.state=="online" and not self.roster.changing(peer)
                and c is not None and c.eligible and self.allowed(peer))

    def outgoing_eligible(self,peer,*,fresh=True):
        # Incoming invitations are explicit peer actions; only new outgoing
        # invitations depend on presence. A fresh FL without an ILN gets one
        # normal server-checked invitation, never a speculative MSG.
        if not self.eligible(peer):
            return False
        c=self.roster.contacts[peer]
        if c.presence in OFFLINE_STATES:
            return False
        if c.presence==UNCONFIRMED:
            return bool(c.lists & 2) and (not fresh or peer not in self.roster.unconfirmed_attempts)
        return True

    def binding_offer(self,peer):
        c=self.roster.contacts.get(peer)
        if (self.roster.state!="online" or self.roster.changing(peer) or
                (c is not None and c.lists & 4) or self.eligible(peer)):
            return None
        return self._binding_offer(peer)

    def request(self,peer):
        peer=address(peer)
        if self.pending is not None or not self.outgoing_eligible(peer):
            raise PermissionError("Contact not available or request pending")
        ident=self.roster.next_id()
        self.pending=(ident,peer)
        self.pending_revoked=False
        if self.roster.contacts[peer].presence==UNCONFIRMED:
            self.roster.unconfirmed_attempts.add(peer)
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
            offer=None
            if not self.eligible(peer):
                offer=self.binding_offer(peer)
                if offer is None:
                    return [("ignored",)]
            self.switchboards.destination(a[1])
            return [("binding_incoming" if offer is not None else "incoming",
                     Invitation(peer,a[1],self.ticket(a[3]),a[0],offer))]
        if frame.command=="XFR":
            if len(a)!=5 or a[1]!="SB" or a[3]!="CKI" or self.pending is None or a[0]!=self.pending[0]:
                raise ProtocolError("Unexpected switchboard redirect")
            _,peer=self.pending
            self.pending=None
            revoked=self.pending_revoked
            self.pending_revoked=False
            if revoked or not self.outgoing_eligible(peer,fresh=False):
                return [("cancelled",)]
            self.switchboards.destination(a[2])
            return [("outgoing",Invitation(peer,a[2],self.ticket(a[4])))]
        if frame.command.isdigit() and self.pending is not None and a and a[0]==self.pending[0]:
            revoked=self.pending_revoked
            self.pending=None
            self.pending_revoked=False
            return [("cancelled" if revoked else "rejected",)]
        events=self.roster.handle(frame)
        for event in events:
            if event[0]=="presence" and event[2] in OFFLINE_STATES:
                self.invalidate_peer(event[1])
        return events
