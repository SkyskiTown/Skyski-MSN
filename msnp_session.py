"""Offline private MSNP switchboard. No socket or authentication provider."""
from msnp_wire import encode, text_payload, TextReassembler, ProtocolError
from urllib.parse import unquote

class Switchboard:
    def __init__(self, account, peer):
        if not account or not peer or account.lower()==peer.lower():
            raise ValueError("Distinct account and peer required")
        self.account, self.peer = account.lower(), peer.lower()
        self.state = "new"
        self.seq = 0
        self.auth_id = self.call_id = None
        self.participants = set()
        self.pending = set()
        self._messages=TextReassembler()

    def next_id(self):
        self.seq += 1
        return str(self.seq)

    @property
    def ready(self):
        return self.state == "joined" and self.participants == {self.peer}

    def fail(self):
        self.state = "closed"
        self._messages.clear()
        raise ProtocolError("Unexpected or unsafe session state")

    def start(self, ticket, session_id=None):
        if self.state != "new":
            self.fail()
        ident = self.next_id()
        packet = (encode("USR",ident,self.account,ticket) if session_id is None else
                  encode("ANS",ident,self.account,ticket,session_id))
        self.auth_id = ident
        self.state = "auth" if session_id is None else "answer"
        return packet

    def invite(self):
        if self.state != "authenticated":
            self.fail()
        self.call_id = self.next_id()
        self.state = "inviting"
        return encode("CAL",self.call_id,self.peer)

    def send(self, body):
        if not self.ready or self.pending:
            raise ProtocolError("Peer unavailable or message in flight")
        ident = self.next_id()
        packet = encode("MSG",ident,"A",payload=text_payload(body))
        self.pending.add(ident)
        return ident,packet

    def disconnected(self):
        self.state = "closed"
        self._messages.clear()
        pending = sorted(self.pending)
        self.pending.clear()
        return [("unknown",i) for i in pending]+[("closed",)]

    @property
    def has_incomplete_message(self):
        return self._messages.has_pending

    def expire_messages(self):
        self._messages.expire()

    def handle(self, f):
        """Events are tuples; transport must close socket on ProtocolError."""
        if self.state in ("new","closed"):
            self.fail()
        cmd,a = f.command,f.args
        if cmd == "USR":
            if self.state!="auth" or len(a)!=4 or a[:2]!=(self.auth_id,"OK") or a[2].lower()!=self.account:
                self.fail()
            self.state="authenticated"
        elif cmd == "IRO":
            if self.state!="answer" or len(a)!=5 or a[:3]!=(self.auth_id,"1","1") or a[3].lower()!=self.peer or self.participants:
                self.fail()
            self.participants.add(self.peer)
        elif cmd == "ANS":
            if self.state!="answer" or a!=(self.auth_id,"OK") or self.participants!={self.peer}:
                self.fail()
            self.state="joined"
            return [("ready",)]
        elif cmd == "CAL":
            if self.state!="inviting" or len(a)!=3 or a[:2]!=(self.call_id,"RINGING"):
                self.fail()
            self.state="ringing"
        elif cmd == "JOI":
            if self.state!="ringing" or len(a)!=2 or a[0].lower()!=self.peer or self.participants:
                self.fail()
            self.participants.add(self.peer)
            self.state="joined"
            return [("ready",)]
        elif cmd == "BYE":
            if not a or a[0].lower()!=self.peer:
                self.fail()
            return self.disconnected()
        elif cmd == "OUT":
            return self.disconnected()
        elif cmd in ("ACK","NAK"):
            if len(a)!=1 or a[0] not in self.pending:
                self.fail()
            self.pending.remove(a[0])
            return [("sent" if cmd=="ACK" else "unknown",a[0])]
        elif cmd == "MSG":
            if not self.ready or len(a)!=3 or a[0].lower()!=self.peer:
                self.fail()
            body=self._messages.read(f)
            if body and body.strip():
                return [("message",self.peer,unquote(a[1]),body)]
        else:
            self.fail()
        return []
