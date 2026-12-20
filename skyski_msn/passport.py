"""CrossTalk's historical Passport/TWN exchange, with strict HTTPS boundaries.

The password is never passed to the legacy notification/switchboard sockets.
Service domains are taken from the CrossTalk patching guides. No arbitrary
redirects, disabled certificate verification, raw auth traces or HTTP fallback.
"""
from __future__ import annotations

import http.client
import re
import ssl
from urllib.parse import quote, urljoin, urlsplit
from .core import address
from .msnp import WireError

PROFILES = {
    "xyz": ("ms.msgrsvcs.ctsrv.xyz", "pp.login.ugnet.xyz"),
    "gay": ("ms.msgrsvcs.ctsrv.gay", "pp.login.ugnet.gay"),
}
# On 2026-12-20 the certificate-validated .xyz Nexus returned
# DALogin=https://ctas.login.ugnet.xyz/login2.srf during a real
# credential-free Windows Actions probe. Approve only that exact host,
# not arbitrary subdomains, IP addresses or unrelated redirects.
LOGIN_HOSTS = {
    "xyz": frozenset(("pp.login.ugnet.xyz", "ctas.login.ugnet.xyz")),
    "gay": frozenset(("pp.login.ugnet.gay",)),
}
_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,31}=[!-~]{1,2048}")
_SECRET_HEADER = frozenset(("sign-in", "pwd", "orgverb", "orgurl", "from-pp", "da-status"))


def fields(value, *, prefix=False):
    if not isinstance(value,str) or not 1 <= len(value) <= 8192 or any(ord(x)<32 or ord(x)>126 for x in value):
        raise WireError("passport_bad_header")
    if prefix:
        if not value.lstrip().lower().startswith("passport1.4 "):
            raise WireError("passport_bad_scheme")
        value=value.lstrip()[12:]
    result={}
    for part in value.split(","):
        part=part.strip()
        if not _FIELD.fullmatch(part):
            raise WireError("passport_bad_field")
        key, val=part.split("=",1)
        key=key.lower()
        if key in result:
            raise WireError("passport_duplicate_field")
        result[key]=val
    return result


class Passport:
    def __init__(self,profile="xyz",*,request=None):
        if profile not in PROFILES:
            raise ValueError("invalid_crosstalk_profile")
        self.host=PROFILES[profile][1]
        self.login_hosts=LOGIN_HOSTS[profile]
        self._request=request or self._https

    def _safe_url(self,value,base=None):
        if not isinstance(value,str) or len(value)>2048 or any(ord(c)<=32 or ord(c)>126 for c in value) or "\\" in value:
            raise WireError("passport_untrusted_url")
        if base is not None:
            value=urljoin(base,value)
        elif "://" not in value:
            value="https://"+value
        try:
            parsed=urlsplit(value)
            if (parsed.scheme!="https" or parsed.hostname not in self.login_hosts
                or parsed.netloc.lower() not in (parsed.hostname, parsed.hostname+":443")
                or parsed.port not in (None,443) or parsed.fragment
                or not parsed.path.startswith("/") or parsed.path.startswith("//")):
                raise ValueError()
        except ValueError:
            raise WireError("passport_untrusted_url") from None
        return value

    def _https(self,url,headers):
        u=urlsplit(self._safe_url(url))
        path=u.path+("?" + u.query if u.query else "")
        conn=http.client.HTTPSConnection(u.hostname,443,timeout=10,context=ssl.create_default_context())
        try:
            conn.request("GET",path,headers={**headers,"Connection":"close","User-Agent":"Skyski-MSN/0.1"})
            resp=conn.getresponse()
            # Only response headers are used; never log endpoint error content.
            return resp.status,resp.getheaders()
        finally:
            conn.close()

    def _get(self,url,headers):
        self._safe_url(url)
        try:
            status, pairs=self._request(url,headers)
            if type(status) is not int or not isinstance(pairs,(tuple,list)):
                raise ValueError()
            result={}
            for key,val in pairs:
                k=key.lower()
                if k in ("passporturls","authentication-info","www-authenticate","location"):
                    if k in result:
                        raise ValueError()
                    result[k]=val
            return status,result
        except WireError:
            raise
        except Exception:
            raise WireError("passport_https_failed") from None

    def ticket(self,account,password,challenge):
        account=address(account)
        if not isinstance(password,str) or not 1<=len(password)<=1024:
            raise WireError("passport_password_required")
        data=fields(challenge)
        if _SECRET_HEADER.intersection(data):
            raise WireError("passport_reserved_challenge")
        # Require Nexus to identify the login path. Do not invent a fallback
        # endpoint or pass credentials to a host learned from an untrusted NS.
        status,headers=self._get("https://"+self.host+"/rdr/pprdr.asp",{})
        if status!=200 or "passporturls" not in headers:
            raise WireError("passport_nexus_failed")
        endpoint=self._safe_url(fields(headers["passporturls"]).get("dalogin"))
        try:
            authorization=("Passport1.4 OrgVerb=GET,OrgURL=http%3A%2F%2Fmessenger%2Emsn%2Ecom,"
                           "sign-in="+quote(account,safe="")+",pwd="+quote(password,safe="")+","+challenge)
        except UnicodeError:
            raise WireError("passport_password_invalid") from None
        for _ in range(3):
            status,headers=self._get(endpoint,{"Authorization":authorization})
            if status==401:
                raise WireError("passport_login_rejected")
            if status in (301,302,307,308):
                endpoint=self._safe_url(headers.get("location"),base=endpoint)
                continue
            if status!=200 or "authentication-info" not in headers:
                raise WireError("passport_login_failed")
            data=fields(headers["authentication-info"],prefix=True)
            token=data.get("from-pp","")
            if data.get("da-status")!="success" or not re.fullmatch(r"'[!-&(-~]{1,3000}'",token):
                raise WireError("passport_ticket_invalid")
            # The historical from-PP value includes the t= and p= fields.
            return token[1:-1]
        raise WireError("passport_redirect_limit")
