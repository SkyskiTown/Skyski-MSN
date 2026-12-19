"""Experimental MSNP8/9 notification login, with externally obtained TWN ticket.

This module performs no network I/O and never accepts a password.
"""
import re
from dataclasses import dataclass
from msnp_wire import encode, ProtocolError


# Fixed client diagnostics for correlated login rejections. Codes are
# corroborated by the pinned candidate, not a proof of production behavior.
_LOGIN_REASONS={
    207:"session_conflict",500:"server_unavailable",511:"account_suspended",
    540:"challenge_rejected",712:"server_unavailable",800:"server_rate_limited",
    911:"authentication_failed",917:"account_domain_rejected",
    923:"account_not_authorized",926:"account_verification_required",
    929:"client_update_required",
}


class LoginRejected(ProtocolError):
    def __init__(self,server_code):
        self.reason=_LOGIN_REASONS.get(server_code,"login_rejected")
        super().__init__("Notification login rejected")


@dataclass(frozen=True)
class ServerProfile:
    name: str
    notification_hosts: frozenset
    ports: frozenset = frozenset({1863})

    def destination(self, value):
        if not isinstance(value,str) or value.count(":")!=1:
            raise ProtocolError("Malformed redirect")
        host, port = value.rsplit(":",1)
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}",host) or not re.fullmatch(r"[0-9]{1,5}",port):
            raise ProtocolError("Malformed redirect")
        host = host.lower()
        if host not in self.notification_hosts or int(port) not in self.ports:
            raise ProtocolError("Unapproved notification endpoint")
        return host,int(port)

class NotificationLogin:
    def __init__(self, profile, account, version="MSNP8", *, redirect_profile=None):
        if not isinstance(profile,ServerProfile) or version not in ("MSNP8","MSNP9"):
            raise ValueError("Unsupported login profile")
        if not re.fullmatch(r"[A-Za-z0-9.!#$&'*+/=?^_`{|}~-]{1,128}@[A-Za-z0-9.-]{1,125}",account):
            raise ValueError("Invalid account")
        self.profile=redirect_profile or profile
        self.account=account
        self.version=version
        self.state="new"
        self.redirects=0

    def fail(self):
        self.state="closed"
        raise ProtocolError("Unexpected notification login response")

    def start(self):
        if self.state not in ("new","redirect"):
            self.fail()
        self.state="version"
        return encode("VER",1,self.version,"CVR0")

    def submit_ticket(self, ticket):
        if self.state!="ticket":
            self.fail()
        if not isinstance(ticket,str) or not re.fullmatch(r"[!-~]{1,2048}",ticket):
            self.fail()
        self.state="verifying"
        return encode("USR",4,"TWN","S",ticket)

    def handle(self, frame):
        a=frame.args
        cmd=frame.command
        if re.fullmatch(r"[0-9]{3}",cmd):
            expected={"version":"1","client":"2","challenge":"3","verifying":"4"}.get(self.state)
            if expected is None or not a or a[0]!=expected:
                self.fail()
            self.state="closed"
            return ("rejected",int(cmd))
        if self.state=="version" and cmd=="VER" and len(a)>=2 and a[0]=="1" and self.version in a[1:]:
            self.state="client"
            return ("send",encode("CVR",2,"0x0409","win","10.0","i386","SkyskiMSN","0.1.0","SkyskiMSN",self.account))
        if self.state=="client" and cmd in ("CVR","CVQ") and len(a)==6 and a[0]=="2":
            # Never fetch the URLs advertised by CVR.
            self.state="challenge"
            return ("send",encode("USR",3,"TWN","I",self.account))
        if self.state=="challenge" and cmd=="XFR" and len(a)==5 and a[:2]==("3","NS") and a[3]=="0":
            try:
                dest=self.profile.destination(a[2])
            except ProtocolError:
                self.state="closed"
                raise
            self.redirects+=1
            if self.redirects>3:
                self.fail()
            self.state="redirect"
            return ("redirect",dest)
        if self.state=="challenge" and cmd=="USR" and len(a)==4 and a[:3]==("3","TWN","S"):
            if not re.fullmatch(r"[!-~]{1,2048}",a[3]):
                self.fail()
            self.state="ticket"
            return ("ticket_required",a[3])
        if self.state=="verifying" and cmd=="USR" and len(a)>=4 and a[:2]==("4","OK") and a[2].lower()==self.account.lower():
            self.state="authenticated"
            return ("authenticated",)
        self.fail()
