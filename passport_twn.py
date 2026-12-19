"""Experimental Passport 1.4/TWN HTTPS ticket provider.

Only a locally configured exact HTTPS endpoint is used. No nexus discovery,
redirects, automatic credential forwarding or insecure TLS fallback.
"""
import http.client
import re
import ssl
from urllib.parse import quote, urlsplit

_TICKET_REASONS=frozenset({"authentication_failed","auth_tls_error","auth_network_error",
                            "auth_response_invalid","auth_redirect_blocked","auth_challenge_unsupported",
                            "server_rate_limited","server_unavailable"})


class TicketError(RuntimeError):
    def __init__(self,message="Authentication failed",*,reason="authentication_failed"):
        self.reason=reason if reason in _TICKET_REASONS else "authentication_failed"
        super().__init__(message)

# Known legacy challenge fields. Unknown fields fail closed until reviewed.
CHALLENGE_KEYS=frozenset({"lc","id","tw","fs","ru","ct","kpp","kv","ver","tpf","rver","wp"})

def challenge_header(challenge):
    if not isinstance(challenge,str) or len(challenge)>2048:
        raise TicketError("Invalid challenge",reason="auth_challenge_unsupported")
    seen=set()
    for part in challenge.split(","):
        key,sep,value=part.partition("=")
        if not sep or key not in CHALLENGE_KEYS or key in seen or not re.fullmatch(r"[A-Za-z0-9._~%:/?&+!*()-]{1,1024}",value):
            raise TicketError("Unsupported challenge",reason="auth_challenge_unsupported")
        seen.add(key)
    if not {"lc","id"}.issubset(seen):
        raise TicketError("Incomplete challenge",reason="auth_challenge_unsupported")
    return challenge

def parse_ticket(header):
    # AZUL mirror emits Passport1.4 immediately followed by da-status.
    # Classic Passport uses a separating space and a t= ticket.
    if not isinstance(header,str) or len(header)>8192 or not header.startswith("Passport1.4"):
        raise TicketError("Invalid authentication response")
    fields={}
    for item in header[len("Passport1.4"):].split(","):
        key,sep,value=item.strip(" ").partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z0-9-]+",key) or key in fields:
            raise TicketError("Invalid authentication response")
        if not re.fullmatch(r"[!-~]+",value):
            raise TicketError("Invalid authentication response")
        fields[key]=value
    if fields.get("da-status")!="success":
        raise TicketError("Authentication not successful")
    value=fields.get("from-PP","")
    if not re.fullmatch(r"'[A-Za-z0-9._~%+&=/:-]{1,2048}'",value):
        raise TicketError("Invalid authentication ticket")
    if value == "'t='":
        raise TicketError("Invalid authentication ticket")
    return value[1:-1]

class PassportTicketProvider:
    def __init__(self, endpoint, *, approved_host, request=None, timeout=15):
        if not isinstance(endpoint,str) or not isinstance(approved_host,str) or not re.fullmatch(r"[a-z0-9.-]+",approved_host):
            raise ValueError("Invalid configured authentication host")
        try:
            url=urlsplit(endpoint)
            valid=(endpoint=="https://"+approved_host+url.path and url.scheme=="https"
                   and url.netloc==approved_host and url.hostname==approved_host
                   and not url.query and not url.fragment and re.fullmatch(r"/[A-Za-z0-9._/-]+",url.path)
                   and not any(p in (".","..") for p in url.path.split("/")))
        except ValueError:
            valid=False
        if not valid or not 0<timeout<=30:
            raise ValueError("Exact approved HTTPS endpoint required")
        self.host=approved_host
        self.path=url.path
        self.timeout=timeout
        self._request=request or self._https

    @staticmethod
    def _https(host,path,authorization,timeout):
        conn=http.client.HTTPSConnection(host,443,timeout=timeout,context=ssl.create_default_context())
        try:
            conn.request("GET",path,headers={"Authorization":authorization,"Accept":"*/*","Connection":"close"})
            response=conn.getresponse()
            return response.status,response.headers.get_all("Authentication-Info") or []
        finally:
            conn.close()

    def get_ticket(self, account, password, challenge):
        if not isinstance(account,str) or not isinstance(password,str) or not account or not password or len(account)>254 or len(password)>1024:
            raise TicketError("Invalid credentials")
        try:
            auth="Passport1.4 OrgVerb=GET,OrgURL=http%3A%2F%2Fmessenger.msn.com,sign-in="+quote(account,safe="")+",pwd="+quote(password,safe="")+","+challenge_header(challenge)
        except UnicodeError:
            raise TicketError("Invalid credential encoding") from None
        try:
            status,headers=self._request(self.host,self.path,auth,self.timeout)
        except ssl.SSLError:
            raise TicketError("HTTPS authentication TLS failure",reason="auth_tls_error") from None
        except OSError:
            raise TicketError("HTTPS authentication transport failure",reason="auth_network_error") from None
        except Exception:
            # Never expose request headers, password or exception strings.
            raise TicketError("Invalid HTTPS authentication response",reason="auth_response_invalid") from None
        if type(status) is not int or not 100<=status<=599:
            raise TicketError("Invalid HTTPS authentication response",reason="auth_response_invalid")
        if status!=200:
            reason=("auth_redirect_blocked" if 300<=status<400 else
                    "server_rate_limited" if status==429 else
                    "server_unavailable" if status>=500 else "authentication_failed")
            raise TicketError("HTTPS authentication rejected",reason=reason)
        if not isinstance(headers,list) or len(headers)!=1:
            raise TicketError("Invalid HTTPS authentication response",reason="auth_response_invalid")
        try:
            return parse_ticket(headers[0])
        except TicketError:
            raise TicketError("Invalid HTTPS authentication ticket",reason="auth_response_invalid") from None
