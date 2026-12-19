"""Explicit, credential-free CrossTalk endpoint check; no login or retries.

Only two known service entry points are contacted, once each. No account,
password, ticket, Telegram credentials or state directory is used.
"""
from dataclasses import dataclass
import http.client
import re
import socket
import ssl

from msnp_login import ServerProfile
from msnp_transport import WireConnection
from msnp_wire import ProtocolError, encode
from service_profile import AUTH_ENDPOINT, DISPATCH_HOST,NEXUS_HOST,validate_ipv4

# Published in the current CrossTalk patching guide. Path and header are
# independently corroborated by the pinned AZUL candidate, not production.
NEXUS_PATH = "/rdr/pprdr.asp"
NEXUS_URL = "https://"+NEXUS_HOST+NEXUS_PATH
DISPATCH_PORT = 1863


@dataclass(frozen=True)
class Preflight:
    nexus: str
    dispatch: str

    @property
    def ok(self):
        return self.nexus=="matched" and self.dispatch=="msnp9_supported"


def _nexus_request(timeout):
    conn=http.client.HTTPSConnection(NEXUS_HOST,443,timeout=timeout,
                                     context=ssl.create_default_context())
    try:
        # Do not follow redirects, inspect cookies, or send authorization.
        conn.request("GET",NEXUS_PATH,headers={"Accept":"*/*","Connection":"close"})
        response=conn.getresponse()
        return response.status,response.headers.get_all("PassportURLs") or []
    finally:
        conn.close()


def _match_nexus(status,headers):
    if type(status) is not int or not 100<=status<=599:
        return "invalid_response"
    if 300<=status<400:
        return "redirect_blocked"
    if status==429:
        return "rate_limited"
    if status>=500:
        return "service_unavailable"
    if status!=200:
        return "http_rejected"
    if (not isinstance(headers,list) or len(headers)!=1 or
            not isinstance(headers[0],str) or not 1<=len(headers[0])<=8192):
        return "invalid_response"
    header=headers[0]
    # Field names are ASCII case insensitive. Reject duplicate keys,
    # embedded control characters, and ambiguous/malformed values.
    if not re.fullmatch(r"[ -~]+",header):
        return "invalid_response"
    fields={}
    items=header.split(",")
    if len(items)>64:
        return "invalid_response"
    for item in items:
        key,sep,value=item.strip().partition("=")
        key=key.lower()
        if (not sep or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}",key) or
                key in fields or not value or len(value)>2048 or
                any(c.isspace() for c in value)):
            return "invalid_response"
        fields[key]=value
    if "dalogin" not in fields:
        return "invalid_response"
    # Legacy Passport can publish a scheme-less DALogin. Only accept
    # the same exact approved host/path, with HTTPS; never accept HTTP,
    # redirects, userinfo, URLs with queries, or a different host.
    value=fields["dalogin"]
    return "matched" if value in (AUTH_ENDPOINT,AUTH_ENDPOINT.removeprefix("https://")) else "endpoint_mismatch"


def _check_nexus(request,timeout):
    try:
        status,headers=request(timeout)
    except ssl.SSLError:
        return "tls_error"
    except OSError:
        return "network_error"
    except (http.client.HTTPException,ValueError,TypeError):
        return "invalid_response"
    return _match_nexus(status,headers)


def _resolve():
    return {r[4][0] for r in socket.getaddrinfo(DISPATCH_HOST,DISPATCH_PORT,
                                                 socket.AF_INET,socket.SOCK_STREAM)}


def _check_dispatch(resolve,connect,timeout):
    try:
        addresses=sorted({validate_ipv4(ip) for ip in resolve()})
    except OSError:
        return "dns_error"
    except (ValueError,TypeError):
        return "unapproved_address"
    if not addresses:
        return "dns_error"
    # Same public IPv4 allowlist/pinning as MsnClient. One socket; no
    # login, account name, CVR, USR, redirect or switchboard request.
    ip=addresses[0]
    profile=ServerProfile("crosstalk",frozenset({ip}),frozenset({DISPATCH_PORT}))
    conn=None
    try:
        conn=connect(profile,f"{ip}:{DISPATCH_PORT}",allow_legacy_tcp=True,timeout=timeout)
        conn.send(encode("VER",1,"MSNP9","CVR0"))
        frame=conn.receive()
        if (frame.command!="VER" or len(frame.args)<2 or frame.args[0]!="1"
                or "MSNP9" not in frame.args[1:] or frame.payload):
            return "version_not_confirmed"
        return "msnp9_supported"
    except OSError:
        return "network_error"
    except ProtocolError:
        return "protocol_error"
    finally:
        if conn is not None:
            conn.close()


def check_crosstalk(*,timeout=5,_request=None,_resolve_host=None,_connect=None):
    """Check once on demand. Do not infer actual authentication or service permission.

    Dependency injection is for offline tests; production never accepts an
    arbitrary URL, port, username, or credentials.
    """
    if type(timeout) not in (int,float) or not 0<timeout<=10:
        raise ValueError("Invalid preflight timeout")
    nexus=_check_nexus(_request or _nexus_request,timeout)
    dispatch=_check_dispatch(_resolve_host or _resolve,_connect or WireConnection.connect,timeout)
    return Preflight(nexus,dispatch)
