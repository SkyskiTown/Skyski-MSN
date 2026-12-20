"""Loopback-only development admin server; not the future Console gateway."""
from __future__ import annotations
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import hmac
import json
from .core import RuleError

ASSETS=Path(__file__).with_name("web")
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


class AdminServer(HTTPServer):
    def __init__(self,router,key,port=8776,*,runtime=None):
        if not isinstance(key,str) or not 32<=len(key)<=128 or not key.isascii() or any(not 33<=ord(c)<=126 for c in key):
            raise ValueError("admin_key_required")
        if type(port) is not int or not 0<=port<=65535:
            raise ValueError("invalid_port")
        self.router,self.key,self.runtime=router,key,runtime
        super().__init__(("127.0.0.1",port),Handler)

    @property
    def origin(self):
        return f"http://127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self,*args):
        pass  # No URLs with contact identifiers or user content in logs.

    def _response(self,status,body,ctype="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type",ctype)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy",CSP)
        self.send_header("Connection","close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _json(self,status,data):
        self._response(status,json.dumps(data,ensure_ascii=False).encode())

    def _host(self):
        return (self.headers.get_all("Host")==[f"127.0.0.1:{self.server.server_port}"]
                and self.headers.get_all("Origin") in (None,[self.server.origin]))

    def _authenticated(self):
        values=self.headers.get_all("Authorization")
        return (self._host() and self.headers.get_all("X-Skyski-Request")==["1"]
                and values is not None and len(values)==1 and values[0].isascii()
                and hmac.compare_digest(values[0],"Bearer "+self.server.key))

    def do_GET(self):
        if not self._host():
            self._json(403,{"error":"host_denied"})
            return
        route=urlsplit(self.path)
        if route.path in ("/","/app.js","/style.css"):
            files={"/":("index.html","text/html; charset=utf-8"),"/app.js":("app.js","text/javascript; charset=utf-8"),
                   "/style.css":("style.css","text/css; charset=utf-8")}
            name,ctype=files[route.path]
            self._response(200,(ASSETS/name).read_bytes(),ctype)
            return
        if not self._authenticated():
            self._json(401,{"error":"unauthorized"})
            return
        router=self.server.router
        try:
            if route.path=="/api/status":
                data={**router.status(),"crosstalk":"not_connected","telegram":"not_connected",
                      "console":"not_integrated"}
                if self.server.runtime is not None:
                    data.update(self.server.runtime.status())
            elif route.path=="/api/rooms":
                data=router.rooms()
            elif route.path=="/api/contacts":
                data=router.contacts()
            elif route.path=="/api/contact-actions":
                data=router.contact_actions()
            elif route.path=="/api/identities":
                data=router.identities()
            elif route.path=="/api/history":
                args=parse_qs(route.query,strict_parsing=True)
                if set(args)!={"kind","key"} or any(len(x)!=1 for x in args.values()):
                    raise RuleError("invalid_history")
                data=router.admin_history(args["kind"][0],args["key"][0])
            else:
                self._json(404,{"error":"not_found"});return
        except (RuleError,ValueError,TypeError):
            self._json(400,{"error":"invalid_request"});return
        self._json(200,data)

    def do_POST(self):
        if not self._authenticated() or self.headers.get_all("Origin")!=[self.server.origin]:
            self._json(401,{"error":"unauthorized"});return
        lengths=self.headers.get_all("Content-Length")
        if (self.headers.get("Transfer-Encoding") is not None or self.headers.get("Expect") is not None
                or lengths is None or len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit()
                or len(lengths[0])>5 or not 1<=int(lengths[0])<=16384 or
                self.headers.get_all("Content-Type")!=["application/json"]):
            self._json(400,{"error":"invalid_body"});return
        try:
            def pairs(items):
                result={}
                for name,value in items:
                    if name in result:
                        raise ValueError()
                    result[name]=value
                return result
            data=json.loads(self.rfile.read(int(lengths[0])),object_pairs_hook=pairs,
                            parse_constant=lambda x:(_ for _ in ()).throw(ValueError()))
            if not isinstance(data,dict):
                raise ValueError()
            router=self.server.router
            if self.path=="/api/room":
                required={"key","name","chat","mode","enabled","replay_seconds","replay_limit"}
                if not required<=set(data) or not set(data)<=required|{"code"}:
                    raise ValueError()
                if self.server.runtime is not None and data["enabled"] is True and data["chat"] not in self.server.runtime.approved_groups:
                    raise RuleError("new_group_requires_restart_and_preflight")
                router.save_room(**data)
                result={"ok":True}
            elif self.path=="/api/contact-action":
                if set(data)!={"peer","operation"}:
                    raise ValueError()
                result={"id":router.queue_contact_action(**data),"status":"queued"}
            elif self.path=="/api/identity-unlink":
                if set(data)!={"platform","identity"}:
                    raise ValueError()
                result={"unlinked":router.unlink_identity(**data)}
            elif self.path=="/api/private-reply":
                if set(data)!={"peer","text"}:
                    raise ValueError()
                result={"message":router.admin_reply(**data),"status":"queued"}
            else:
                self._json(404,{"error":"not_found"});return
        except RuleError as exc:
            self._json(400,{"error":str(exc)});return
        except (ValueError,TypeError,UnicodeError,OSError,RecursionError):
            self._json(400,{"error":"invalid_request"});return
        self._json(200,result)
