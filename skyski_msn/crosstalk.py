"""Direct CrossTalk notification session and one-to-one switchboard manager.

Based on published historical MSNP8/9 wire formats. Current service
compatibility must be established with a real, dedicated CrossTalk account.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import re
import secrets
import hmac
import socket
import time
from urllib.parse import unquote, quote
import uuid

from .core import address, label, RuleError, is_identity_command
from .msnp import Wire, WireError, WireIdle, PrivateSwitchboard
from .passport import PROFILES, Passport
from .transport import DeliveryNotAttempted

LIST_BITS={"FL":1,"AL":2,"BL":4,"RL":8,"PL":16}
STATES=frozenset(("NLN","BSY","IDL","BRB","AWY","PHN","LUN"))
MAX_CONTACTS=5000
MAX_SESSIONS=64


class EndpointRejected(WireError):
    """Safe public service redirect metadata, never a ticket or user identity."""
    def __init__(self,reason,host,port):
        super().__init__(reason)
        host=host.lower()
        try:
            ip=ipaddress.IPv4Address(host)
            self.public_host=str(ip) if ip.is_global else "(non-public IPv4)"
        except ValueError:
            self.public_host=host if (len(host)<=253 and re.fullmatch(r"[a-z0-9.-]+",host)
                and host.endswith((".ctsrv.xyz",".ugnet.xyz",".ctsrv.gay",".ugnet.gay"))) else "(unrecognized hostname)"
        self.public_port=port if re.fullmatch(r"[0-9]{1,5}",port) and 1<=int(port)<=65535 else "(invalid port)"


class EndpointPolicy:
    """Pin plaintext legacy connections to the verified service IP set.

    The dispatch host is from the official guide. Explicit additional public
    IPv4 addresses can be approved by the operator if the service redirects to
    a separate backend. Do not trust arbitrary advertised DNS names or ports.
    """
    def __init__(self,profile="xyz",*,approved_ips=(),resolve=socket.getaddrinfo,connect=socket.create_connection):
        if profile not in PROFILES:
            raise ValueError("invalid_crosstalk_profile")
        self.host=PROFILES[profile][0]
        # Windows real Dispatch XFR NS returned port 1864 for the xyz
        # service on 2026-12-20. Restrict it to the same trusted IP/host set.
        self.allowed_ports=frozenset((1863,1864) if profile=="xyz" else (1863,))
        # Real XFR SB on xyz returned port 1865 on 2026-12-20.
        # Permit it only for Switchboard, on the same verified public IPs.
        self.switchboard_ports=self.allowed_ports | ({1865} if profile=="xyz" else set())
        self.resolve,self.connect=resolve,connect
        try:
            self.extra=frozenset(str(ipaddress.IPv4Address(ip)) for ip in approved_ips)
        except ValueError:
            raise WireError("invalid_approved_ip") from None
        if any(not ipaddress.ip_address(ip).is_global for ip in self.extra):
            raise WireError("invalid_approved_ip")
        self.ips=None

    def initialize(self):
        try:
            rows=self.resolve(self.host,1863,socket.AF_INET,socket.SOCK_STREAM)
            ips={str(ipaddress.IPv4Address(row[4][0])) for row in rows}
        except (OSError,ValueError,IndexError):
            raise WireError("crosstalk_dns_failed") from None
        if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
            raise WireError("crosstalk_dns_not_public")
        self.ips=frozenset(ips)
        return self.host+":1863"

    def open(self,endpoint,*,switchboard=False):
        if self.ips is None:
            raise WireError("endpoint_not_initialized")
        if not isinstance(endpoint,str) or endpoint.count(":")!=1:
            raise WireError("untrusted_legacy_endpoint")
        host,port=endpoint.rsplit(":",1)
        allowed=self.switchboard_ports if switchboard else self.allowed_ports
        if not re.fullmatch(r"[0-9]{1,5}",port) or int(port) not in allowed:
            raise EndpointRejected("untrusted_legacy_port",host,port)
        if host.lower()==self.host:
            candidates=sorted(self.ips)[:3]
        else:
            try:
                ip=str(ipaddress.IPv4Address(host))
            except ValueError:
                raise EndpointRejected("untrusted_legacy_endpoint",host,port) from None
            if ip not in self.ips|self.extra:
                raise EndpointRejected("untrusted_legacy_ip",host,port)
            candidates=[ip]
        # Fail over only among verified public addresses for the approved
        # official hostname, never an arbitrary DNS name from an XFR.
        for ip in candidates:
            try:
                return Wire(self.connect((ip,int(port)),timeout=5))
            except OSError:
                continue
        raise EndpointRejected("crosstalk_connect_failed",host,port)



@dataclass(frozen=True)
class Contact:
    peer:str
    name:str
    flags:int
    online:bool=False

    @property
    def eligible(self):
        return bool(self.flags & 1 and not self.flags & 4)


def _number(value,limit):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{1,10}",value) or int(value)>limit:
        raise WireError("invalid_protocol_number")
    return int(value)


def _display(value):
    try:
        return label(unquote(value,encoding="utf-8",errors="strict"))
    except UnicodeError:
        raise WireError("invalid_display_name") from None


class Rejected(WireError):
    """A correlated, explicit server rejection, not an uncertain write."""
    def __init__(self,code):
        self.code=code
        super().__init__("crosstalk_server_rejected_"+code)


class Notification:
    def __init__(self,account,endpoints,passport,*,clock=time.monotonic,on_contact=None):
        self.account=address(account)
        self.endpoints,self.passport=endpoints,passport
        self.clock=clock
        self.on_contact=on_contact or (lambda row:None)
        self.wire=None
        self.seq=0
        self.ready=False
        self.contacts={}
        self.groups=set()
        self.invitations=[]
        self.challenge_replies=set()
        self.ping_due=clock()+30
        self.ping_deadline=None

    def _next(self):
        self.seq+=1
        if self.seq>2**31-1:
            raise WireError("transaction_limit")
        return self.seq

    def _send(self,cmd,*args,payload=None):
        self.wire.send(cmd,*args,payload=payload)

    def _receive_until(self,cmd,tid,*,timeout=8):
        deadline=self.clock()+timeout
        for _ in range(2048):
            left=deadline-self.clock()
            if left<=0:
                break
            f=self.wire.read(left)
            if f.args and f.args[0]==str(tid):
                if f.command in cmd:
                    return f
                if f.command.isdigit():
                    raise Rejected(f.command)
            self._event(f)
        raise WireError("notification_response_timeout")

    def login(self,password):
        """Authenticate and synchronize; no chat is relayed here."""
        if self.wire is not None:
            raise WireError("notification_already_open")
        endpoint=self.endpoints.initialize()
        try:
            for _ in range(4):
                self.wire=self.endpoints.open(endpoint)
                self.seq=0
                tid=self._next()
                self._send("VER",tid,"MSNP9","CVR0")
                f=self._receive_until(("VER",),tid)
                if "MSNP9" not in f.args[1:]:
                    raise WireError("notification_version_mismatch")
                tid=self._next()
                self._send("CVR",tid,"0x0409","winnt","5.1","i386","MSNMSGR","6.0.0602","MSMSGS",self.account)
                self._receive_until(("CVR",),tid)
                tid=self._next()
                self._send("USR",tid,"TWN","I",self.account)
                f=self._receive_until(("USR","XFR"),tid)
                if f.command=="XFR":
                    if len(f.args)<3 or f.args[1]!="NS":
                        raise WireError("invalid_notification_redirect")
                    endpoint=f.args[2]
                    self.wire.close()
                    self.wire=None
                    continue
                if len(f.args)!=4 or f.args[1:3]!=("TWN","S"):
                    raise WireError("unsupported_notification_auth")
                ticket=self.passport.ticket(self.account,password,f.args[3])
                tid=self._next()
                self._send("USR",tid,"TWN","S",ticket)
                f=self._receive_until(("USR",),tid)
                if len(f.args)<3 or f.args[1]!="OK" or address(f.args[2])!=self.account:
                    raise WireError("notification_identity_mismatch")
                self._sync()
                tid=self._next()
                self._send("CHG",tid,"NLN",0)
                f=self._receive_until(("CHG",),tid)
                if len(f.args)<2 or f.args[1]!="NLN":
                    raise WireError("notification_presence_rejected")
                self.ready=True
                self.ping_due=self.clock()+30
                return list(self.contacts.values())
            raise WireError("notification_redirect_limit")
        except BaseException:
            self.close()
            raise

    def _sync(self):
        tid=self._next()
        self._send("SYN",tid,0)
        f=self._receive_until(("SYN",),tid)
        if len(f.args)!=4:
            raise WireError("invalid_roster_snapshot")
        _number(f.args[1],2**31-1)
        expected=_number(f.args[2],MAX_CONTACTS)
        groups=_number(f.args[3],MAX_CONTACTS)
        self.contacts={}
        self.groups=set()
        n=0
        g=0
        deadline=self.clock()+30
        for _ in range(expected*3+groups+512):
            if n==expected and g==groups:
                return
            left=deadline-self.clock()
            if left<=0:
                break
            f=self.wire.read(left)
            if f.command=="LST":
                if n>=expected or len(f.args)<3:
                    raise WireError("invalid_roster_snapshot")
                peer=address(f.args[0])
                if peer==self.account or peer in self.contacts:
                    raise WireError("invalid_roster_peer")
                self.contacts[peer]=Contact(peer,_display(f.args[1]),_number(f.args[2],31))
                n+=1
            elif f.command=="LSG":
                if g>=groups or len(f.args)<2:
                    raise WireError("invalid_roster_snapshot")
                group=_number(f.args[0],2**31-1)
                if group in self.groups:
                    raise WireError("duplicate_roster_group")
                self.groups.add(group)
                g+=1
            elif f.command in ("ADD","REM","RNG","NLN","ILN","FLN"):
                # A moving snapshot cannot be committed safely; reconnect.
                raise WireError("roster_changed_during_sync")
            else:
                self._event(f)
        raise WireError("roster_snapshot_incomplete")

    def _publish(self,row):
        self.contacts[row.peer]=row
        if self.ready:
            self.on_contact(row)

    def _event(self,f):
        a=f.args
        if f.command=="CHL":
            if len(a)!=2 or a[0]!="0" or len(a[1])>256 or len(self.challenge_replies)>=4:
                raise WireError("invalid_server_challenge")
            tid=self._next()
            # Historical MSNP challenge response; not a password hash.
            digest=hashlib.md5((a[1]+"Q1P7W2E4J9R8U3S5").encode("ascii"),usedforsecurity=False).hexdigest().encode("ascii")
            self.challenge_replies.add(str(tid))
            self._send("QRY",tid,"msmsgs@msnmsgr.com",payload=digest)
        elif f.command=="QRY":
            if len(a)!=1 or a[0] not in self.challenge_replies:
                raise WireError("unexpected_challenge_reply")
            self.challenge_replies.remove(a[0])
        elif f.command=="QNG":
            if len(a)!=1 or self.ping_deadline is None:
                raise WireError("unexpected_ping_reply")
            self.ping_due=self.clock()+max(1,_number(a[0],50)-5)
            self.ping_deadline=None
        elif f.command in ("ILN","NLN","FLN"):
            if f.command=="FLN":
                if len(a)!=1:
                    raise WireError("invalid_presence")
                peer=address(a[0])
                old=self.contacts.get(peer)
                if old:
                    self._publish(Contact(peer,old.name,old.flags,False))
            else:
                args=a[1:] if f.command=="ILN" else a
                if len(args)<3 or args[0] not in STATES|{"HDN","FLN"}:
                    raise WireError("invalid_presence")
                peer=address(args[1])
                old=self.contacts.get(peer)
                if old:
                    self._publish(Contact(peer,_display(args[2]),old.flags,args[0] in STATES))
        elif f.command in ("ADD","REM"):
            self._list_event(f)
        elif f.command=="RNG":
            if len(a)!=6 or a[2]!="CKI" or len(self.invitations)>=MAX_SESSIONS:
                raise WireError("invalid_switchboard_invite")
            peer=address(a[4])
            if self.ready and self.contacts.get(peer) and (self.contacts[peer].eligible or
                    self.contacts[peer].flags & 8 and not self.contacts[peer].flags & 4):
                self.invitations.append((peer,a[0],a[1],a[3]))
        elif f.command in ("OUT","XFR","SYN","LST","LSG") or f.command.isdigit():
            raise WireError("notification_session_invalid")
        # Ignore non-chat profile/metadata commands; never relay NS MSG.

    def _list_event(self,f):
        a=f.args
        if len(a)<4 or a[1] not in LIST_BITS:
            raise WireError("invalid_list_update")
        _number(a[0],2**31-1)
        _number(a[2],2**31-1)
        peer=address(a[3])
        if peer==self.account:
            raise WireError("invalid_roster_peer")
        old=self.contacts.get(peer,Contact(peer,peer,0))
        if peer not in self.contacts and len(self.contacts)>=MAX_CONTACTS:
            raise WireError("roster_limit")
        bit=LIST_BITS[a[1]]
        if f.command=="ADD":
            if len(a)<5:
                raise WireError("invalid_list_update")
            row=Contact(peer,_display(a[4]),old.flags|bit,old.online)
        else:
            row=Contact(peer,old.name,old.flags&~bit,old.online)
        self._publish(row)

    def poll(self,timeout=0.1):
        if not self.ready:
            raise WireError("notification_not_ready")
        now=self.clock()
        if self.ping_deadline is not None and now>=self.ping_deadline:
            raise WireError("notification_ping_timeout")
        if self.ping_deadline is None and now>=self.ping_due:
            self._send("PNG")
            self.ping_deadline=now+15
        try:
            self._event(self.wire.read(timeout))
        except WireIdle:
            pass

    def switchboard(self,peer):
        row=self.contacts.get(peer)
        if not self.ready or not row or not row.eligible:
            raise WireError("contact_not_eligible")
        tid=self._next()
        self._send("XFR",tid,"SB")
        f=self._receive_until(("XFR",),tid)
        if len(f.args)!=5 or f.args[1]!="SB" or f.args[3]!="CKI":
            raise WireError("invalid_switchboard_transfer")
        return f.args[2],f.args[4]

    def modify_list(self,operation,list_name,peer,*,group=None):
        """One explicit authenticated server list change; caller handles policy."""
        peer=address(peer)
        if (not self.ready or peer==self.account or operation not in ("ADD","REM")
            or list_name not in ("FL","AL","BL")):
            raise WireError("invalid_list_operation")
        if group is not None and (operation!="ADD" or list_name!="FL"
                                  or type(group) is not int or group not in self.groups):
            raise WireError("invalid_list_group")
        tid=self._next()
        args=(list_name,peer,quote(peer,safe="")) if operation=="ADD" else (list_name,peer)
        if group is not None:
            args+= (group,)
        self._send(operation,tid,*args)
        f=self._receive_until((operation,),tid)
        if len(f.args)<4 or f.args[1]!=list_name or address(f.args[3])!=peer:
            raise WireError("list_ack_mismatch")
        self._list_event(f)

    def close(self):
        self.ready=False
        if self.wire is not None:
            self.wire.close()
            self.wire=None
        self.invitations.clear()
        self.challenge_replies.clear()


class CrossTalkDriver:
    """Single-thread-owned driver for the actual service, no local MSN server."""
    def __init__(self,router,account,endpoints,passport):
        self.router=router
        self.ns=Notification(account,endpoints,passport,on_contact=self._contact)
        self.sessions={}
        self.prefix=uuid.uuid4().hex
        self.counter=0
        self.verifications={}
        self.verify_cooldowns={}

    def _contact(self,row):
        self.router.register_contact(row.peer,row.name,eligible=row.eligible,online=row.online,flags=row.flags)
        if not self.router.can_verify_contact(row.peer) and (not self.router.can_relay_contact(row.peer) or not row.online):
            self._close_peer(row.peer)

    def login(self,password):
        rows=self.ns.login(password)
        try:
            self.router.replace_roster((x.peer,x.name,x.eligible,x.online,x.flags) for x in rows)
            self.router.reconcile_contact_actions()
        except BaseException:
            self.close()
            raise

    def _close_peer(self,peer):
        self.verifications.pop(peer,None)
        sb=self.sessions.pop(peer,None)
        if sb is not None:
            sb.close()

    def _open(self,peer,endpoint,ticket,session=None):
        # One private session per contact, bounded memory/socket count.
        self._close_peer(peer)
        if len(self.sessions)>=MAX_SESSIONS:
            raise WireError("switchboard_capacity")
        sb=PrivateSwitchboard(self.ns.endpoints.open(endpoint,switchboard=True),self.ns.account,peer)
        try:
            if session is None:
                sb.open_outbound(ticket)
            else:
                sb.open_inbound(ticket,session)
        except BaseException:
            sb.close()
            raise
        self.sessions[peer]=sb
        return sb

    def _can_receive(self,peer):
        row=self.ns.contacts.get(peer)
        return bool(row and not row.flags&4 and (
            row.eligible and self.router.can_relay_contact(peer) or
            row.flags&8 and self.router.can_verify_contact(peer)))

    def _verification(self,peer,text):
        # Reverse-only invitations may carry ONLY verification commands. The
        # nonce proves control of the authenticated MSN peer, not any other
        # platform identity. Never record or relay the challenge or chat.
        if not self.router.can_verify_contact(peer):
            return
        sb=self.sessions.get(peer)
        if sb is None:
            return
        now=time.monotonic()
        self.verifications={p:v for p,v in self.verifications.items() if v[1]>now}
        self.verify_cooldowns={p:t for p,t in self.verify_cooldowns.items() if t>now}
        if text.strip().lower()=="/verify":
            if peer in self.verify_cooldowns or len(self.verify_cooldowns)>=64:
                return
            if len(self.verifications)>=64:
                return
            proof=secrets.token_hex(8)
            self.verifications[peer]=(proof,now+300,3)
            self.verify_cooldowns[peer]=now+30
            if not sb.send_text("Reply /verify "+proof+" within 5 minutes to add this MSN contact. Do not send passwords."):
                self.verifications.pop(peer,None)
            return
        if not text.startswith("/verify "):
            return
        current=self.verifications.get(peer)
        if current is None:
            return
        token,expires,attempts=current
        supplied=text[len("/verify "):].strip()
        if re.fullmatch(r"[0-9a-f]{16}",supplied) and hmac.compare_digest(supplied,token):
            self.verifications.pop(peer,None)
            self.verify_cooldowns[peer]=now+300
            self.router.queue_contact_action(peer,"add",verified=True)
            sb.send_text("MSN account control verified. Contact addition queued; use /rooms after it completes.")
        else:
            if attempts<=1:
                self.verifications.pop(peer,None)
                self.verify_cooldowns[peer]=now+300
            else:
                self.verifications[peer]=(token,expires,attempts-1)

    def _incoming(self,peer,text):
        if text is None or not self._can_receive(peer):
            return
        if self.router.can_relay_contact(peer):
            self.counter+=1
            event=self.prefix+":"+str(self.counter)
            if is_identity_command(text):
                reply=self.router.receive_msn_identity(event,peer,text)
                # Identity codes never enter chat history/durable outbox.
                # No automatic retry for an uncertain private control response.
                if reply is not None:
                    sb=self.sessions.get(peer)
                    if sb is None or not sb.send_text(reply):
                        self.router.transport_fault("msn_identity_control_not_delivered")
            else:
                self.router.receive_msn(event,peer,text)
        else:
            self._verification(peer,text)

    def poll(self):
        self.ns.poll()
        if self.ns.invitations:
            peer,session,endpoint,ticket=self.ns.invitations.pop(0)
            if self._can_receive(peer):
                try:
                    self._open(peer,endpoint,ticket,session)
                except WireError:
                    self.router.transport_fault("msn_switchboard_invite_failed")
        for peer,sb in list(self.sessions.items()):
            if not self._can_receive(peer):
                self._close_peer(peer)
                continue
            try:
                self._incoming(peer,sb.read_text(timeout=0.01))
            except WireIdle:
                continue
            except (WireError,RuleError):
                self._close_peer(peer)
                self.router.transport_fault("msn_switchboard_closed")

    def process_contact_action(self):
        """Claim one durable job on the notification socket's owning thread."""
        job=self.router.claim_contact_action()
        if job is None:
            return False
        peer,op,ident=job["peer"],job["operation"],job["id"]
        if not self.ns.ready or peer==self.ns.account:
            self.router.finish_contact_action(ident,"rejected","invalid_contact_target")
            return True
        last_step=None
        def flags():
            row=self.ns.contacts.get(peer)
            return row.flags if row else 0
        def change(operation,name):
            nonlocal last_step
            bit=LIST_BITS[name]
            if (operation=="ADD")==bool(flags()&bit):
                return
            group=0 if operation=="ADD" and name=="FL" and 0 in self.ns.groups else None
            last_step=operation.lower()+"_"+name.lower()
            self.ns.modify_list(operation,name,peer,group=group)
        try:
            if op=="add":
                if flags()&4:
                    self.router.finish_contact_action(ident,"rejected","unblock_before_add")
                    return True
                change("ADD","FL")
                change("ADD","AL")
            elif op=="delete":
                change("REM","FL")
                change("REM","AL")
            elif op=="block":
                change("REM","AL")
                change("ADD","BL")
            elif op=="unblock":
                change("REM","BL")
                if flags()&1:
                    change("ADD","AL")
            # Publish the final authoritative flags even for no-op requests.
            row=self.ns.contacts.get(peer,Contact(peer,peer,0))
            self._contact(row)
            self.router.finish_contact_action(ident,"succeeded")
        except Rejected as exc:
            if exc.code=="216":
                # Real service has returned 216 after persisting mutations.
                # Reconnect, reconcile from complete roster, do not resend.
                self.router.finish_contact_action(ident,"unknown","server_216_"+last_step if last_step else "server_216")
                raise WireError("contact_mutation_requires_sync") from None
            self.router.finish_contact_action(ident,"rejected","server_"+exc.code)
        except (WireError,RuleError):
            self.router.finish_contact_action(ident,"unknown","contact_mutation_interrupted")
            raise
        except Exception:
            self.router.finish_contact_action(ident,"unknown","contact_worker_interrupted")
            raise
        return True

    def send_private(self,peer,body):
        row=self.ns.contacts.get(peer)
        if not self.ns.ready or not row or not row.eligible or not row.online or not self.router.can_relay_contact(peer):
            raise DeliveryNotAttempted("msn_contact_unavailable")
        sb=self.sessions.get(peer)
        if sb is None:
            try:
                endpoint,ticket=self.ns.switchboard(peer)
                row=self.ns.contacts.get(peer)
                if not row or not row.eligible or not row.online or not self.router.can_relay_contact(peer):
                    raise WireError("contact_not_eligible")
                sb=self._open(peer,endpoint,ticket)
            except (WireError,RuleError):
                raise DeliveryNotAttempted("msn_switchboard_unavailable") from None
        try:
            return sb.send_text(body)
        except (WireError,RuleError):
            self._close_peer(peer)
            raise

    def close(self):
        for peer in list(self.sessions):
            self._close_peer(peer)
        self.ns.close()
        self.verifications.clear()
        self.verify_cooldowns.clear()
        self.router.disconnect_contacts()
