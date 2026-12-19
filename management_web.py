"""Private loopback owner Web interface for the unified MSN host.

It is not an Internet-facing login system. Access is restricted to the owner
with a separate, random bearer key and an exact local origin/Host.
"""
from concurrent.futures import CancelledError,TimeoutError
from dataclasses import asdict
from http.server import HTTPServer
from pathlib import Path
import argparse
import hmac
import json
import os
import signal
import socket
from threading import Event,Lock

from local_http import LocalHTTPHandler
from client_config import load_config
from client_runtime import EventGap,RuntimeOperationError
from email_adapter import _token,_fields,_integer,_unique,_reject_constant,_await,MAX_BODY
from msnp_wire import ProtocolError
from unified_host import UnifiedHost,load_telegram_config
from identity_book import Identity, CHALLENGE_TTL, usable_name, UNNAMED

STATIC = Path(__file__).resolve().parent/"web"
ASSETS = {"/":("index.html","text/html; charset=utf-8"),
           "/app.js":("app.js","text/javascript; charset=utf-8"),
           "/style.css":("style.css","text/css; charset=utf-8")}


class ManagementAPI:
    def __init__(self,host,key):
        self.host = host
        self.runtime = host.runtime
        self._key = _token(key)
        self._configs = {cfg.profile.provider:cfg for cfg in (host.config.primary,host.config.backup) if cfg}
        self._login = None
        self._lock = Lock()

    def authorized(self,header):
        if not isinstance(header,str) or not header.startswith("Bearer "):
            return False
        try:
            key = header[7:].encode("ascii")
        except UnicodeError:
            return False
        return hmac.compare_digest(key,self._key)

    def healthy(self):
        return (self.runtime.snapshot().state not in ("new","starting","stopping","stopped")
                and all(s in ("running","disabled") for s in self.host.adapter_status().values()))

    def _ref(self,b):
        ref = self.runtime.snapshot().connection
        if ref is None or b.get("generation")!=ref.generation:
            raise PermissionError("Connection has changed")
        return ref

    def _login_state(self):
        f = self._login
        if f is None:
            return None
        if not f.done():
            return "in_progress"
        try:
            f.result()
            return "authenticated"
        except RuntimeOperationError as exc:
            return exc.code
        except CancelledError:
            return "cancelled"
        except Exception:
            return "failed"

    def call(self,path,b):
        try:
            return self._call(path,b)
        except PermissionError:
            return 403,{"error":"not_allowed"}
        except (ValueError,TypeError,KeyError,ProtocolError):
            return 400,{"error":"invalid_request"}
        except RuntimeOperationError as exc:
            return {"conflict":409,"policy_blocked":403,"rate_limited":429,"not_allowed":403,"invalid_input":400,"protocol_error":400}.get(exc.code,503),{"error":exc.code}
        except EventGap as exc:
            return 409,{"error":"event_gap","oldest":exc.oldest,"latest":exc.latest}
        except (CancelledError,TimeoutError):
            return 503,{"error":"operation_result_unknown"}

    def _binding_target(self,platform,subject,provider=None,*,allow_stranger=False):
        # Only adapters with an implemented authenticated input path.
        if platform == "telegram":
            if provider is not None or self.host.telegram is None:
                raise PermissionError()
            return Identity("telegram",str(self.host.telegram.bot_id),subject)
        if platform == "msn":
            if not isinstance(provider,str) or provider not in self._configs:
                raise PermissionError()
            cfg = self._configs[provider]
            target = Identity.msn(provider,cfg.account,subject)
            if target.subject not in cfg.allowed_peers and not allow_stranger:
                raise PermissionError()
            return target
        raise ValueError("Unsupported binding platform")

    def _call(self,path,b):
        r = self.runtime
        if path=="/api/status":
            _fields(b)
            snapshot = r.snapshot()
            with self._lock:
                login = self._login_state()
            return 200,{"state":snapshot.state,"error":snapshot.error,
                        "connection":asdict(snapshot.connection) if snapshot.connection else None,
                        "connecting_provider":snapshot.connecting_provider,"login":login,
                        "services":[{"provider":p,"account":cfg.account,"auth_endpoint":cfg.profile.auth_endpoint}
                                    for p,cfg in self._configs.items()],
                        "adapters":self.host.adapter_status(),
                        "telegram_diagnostic":self.host.telegram_diagnostic()}
        if path=="/api/connect":
            _fields(b,("provider","password","confirm_legacy_tcp"))
            provider = b["provider"]
            if not isinstance(provider,str) or provider not in self._configs or b["confirm_legacy_tcp"] is not True:
                raise ValueError()
            with self._lock:
                if (self._login is not None and not self._login.done()) or r.snapshot().state!="offline":
                    return 409,{"error":"connection_busy"}
                self._login = r.connect(provider,password=b["password"],allow_legacy_tcp=True)
            return 202,{"status":"connecting"}
        if path=="/api/disconnect":
            _fields(b,("generation",))
            _await(r.disconnect(self._ref(b)))
            return 200,{"status":"disconnected"}
        if path=="/api/contacts":
            _fields(b,("generation",))
            ref = self._ref(b)
            contacts = _await(r.contacts(ref))
            names=(self.host.identities.msn_displays(ref.provider,ref.account,((c.account,c.nickname) for c in contacts))
                   if self.host.identities is not None else tuple((usable_name(c.nickname) or UNNAMED,
                     "msn" if usable_name(c.nickname) else None) for c in contacts))
            return 200,{"contacts":[dict(asdict(c),display_name=name,display_source=source)
                                    for c,(name,source) in zip(contacts,names)]}
        if path=="/api/identities":
            _fields(b,optional=("after",))
            if self.host.identities is None:
                raise RuntimeOperationError("identity_unavailable")
            page = self.host.identities.contacts(after=b.get("after",""))
            return 200,{"contacts":[asdict(c) for c in page],
                        "next":page[-1].id if len(page)==100 else None}
        if path=="/api/identity/challenge":
            _fields(b,("platform","subject"),("provider","source","auto_add"))
            book=self.host.identities
            if book is None:
                raise RuntimeOperationError("identity_unavailable")
            automatic=b.get("auto_add",False)
            if type(automatic) is not bool or (automatic and b["platform"]!="msn"):
                raise ValueError()
            target=self._binding_target(b["platform"],b["subject"],b.get("provider"),allow_stranger=automatic)
            source=b.get("source")
            args={}
            if source is not None:
                _fields(source,("contact_id","revision","platform"))
                view=book.get(source["contact_id"])
                if view is None or view.revision!=_integer(source["revision"],1,2**53-1):
                    raise PermissionError()
                key=next((x.identity for x in view.identities if x.identity.platform==source["platform"]),None)
                if key is None:
                    raise PermissionError()
                provider=key.issuer.split(":",1)[0] if key.platform=="msn" else None
                if self._binding_target(key.platform,key.subject,provider,allow_stranger=True)!=key:
                    raise PermissionError()
                args=dict(contact_id=view.id,revision=view.revision,source_platform=key.platform)
            token=book.prepare(target,auto_add=automatic,**args)
            return 201,{"command":"绑定 "+token,"expires_in":CHALLENGE_TTL,"source_first":source is not None,
                        "auto_add":automatic}
        if path=="/api/contact/change":
            _fields(b,("generation","peer","action"))
            ident=_await(r.change_contact(self._ref(b),b["action"],b["peer"]))
            return 202,{"status":"requested","operation":ident}
        if path=="/api/open":
            _fields(b,("generation","peer"))
            _await(r.open_chat(self._ref(b),b["peer"]))
            return 202,{"status":"requested"}
        if path=="/api/send":
            _fields(b,("generation","peer","body"))
            delivery = _await(r.send_text(self._ref(b),b["peer"],b["body"]))
            return 202,{"status":"submitted","delivery":delivery.generation}
        if path=="/api/events":
            _fields(b,("after",))
            batch = r.events(_integer(b["after"],0,2**53-1),limit=100)
            return 200,{"cursor":batch.cursor,"latest":batch.latest,"records":[
                {"sequence":e.sequence,"kind":e.kind,"connection":asdict(e.connection) if e.connection else None,
                 "data":e.data,"delivery":e.delivery.generation if e.delivery else None,"error":e.error,
                 "display_name":e.display_name,"display_source":e.display_source}
                for e in batch.records]}
        if path=="/api/telegram/retry":
            _fields(b)
            self.host.retry_telegram()
            return 202,{"status":"starting"}
        if path=="/api/telegram":
            _fields(b)
            cfg = self.host.telegram
            bindings = []
            if cfg is not None:
                for binding in cfg.bindings:
                    version,granted = _await(r.telegram_grant_view(binding.actor(cfg.bot_id),*binding.destination))
                    bindings.append(dict(asdict(binding),version=version,granted=granted))
                active=set(_await(r.automatic_bindings()))
                for actor,provider,account,peer in _await(r.verified_telegram_bindings()):
                    prefix=f"telegram:{cfg.bot_id}."
                    if actor.startswith(prefix):
                        version,granted=_await(r.telegram_grant_view(actor,provider,account,peer))
                        bindings.append(dict(user_id=int(actor[len(prefix):]),provider=provider,account=account,peer=peer,
                                             receive=True,version=version,granted=granted,dynamic=True,
                                             online=(actor,provider,account,peer) in active))
            return 200,{"bindings":bindings}
        if path=="/api/telegram/grant":
            _fields(b,("user_id","allowed","version"))
            cfg = self.host.telegram
            if cfg is None:
                raise PermissionError()
            user = _integer(b["user_id"],1,2**53-1)
            binding = next((x for x in cfg.bindings if x.user_id==user),None)
            if type(b["allowed"]) is not bool:
                raise ValueError()
            if binding is None:
                actor=f"telegram:{cfg.bot_id}.{user}"
                row=next((row for row in _await(r.verified_telegram_bindings()) if row[0]==actor),None)
                if row is None or b["allowed"]:
                    raise PermissionError()
                _await(r.telegram_grant(*row,False,_integer(b["version"],0,2**53-1)))
            else:
                _await(r.telegram_grant(binding.actor(cfg.bot_id),*binding.destination,b["allowed"],
                                        _integer(b["version"],0,2**53-1)))
            return 200,{"updated":True}
        return 404,{"error":"not_found"}


class _Handler(LocalHTTPHandler):
    @property
    def _origin(self):
        return "http://127.0.0.1:"+str(self.server.server_port)

    def _local(self):
        return self.headers.get_all("Host",[])==[self._origin.removeprefix("http://")]

    def _reply(self,status,raw,typ="application/json; charset=utf-8"):
        self.close_connection=True
        self.send_response(status)
        self.send_header("Content-Type",typ)
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Cross-Origin-Resource-Policy","same-origin")
        self.send_header("Connection","close")
        self.end_headers()
        self.wfile.write(raw)

    def _json(self,status,body):
        self._reply(status,json.dumps(body,ensure_ascii=True,separators=(",",":")).encode())

    def do_GET(self):
        if not self._local():
            self._json(403,{"error":"local_only"})
            return
        if self.path=="/healthz":
            ok=self.server.api.healthy()
            self._json(200 if ok else 503,{"ok":ok})
            return
        asset=ASSETS.get(self.path)
        if asset is None:
            self._json(404,{"error":"not_found"})
            return
        self._reply(200,self.server.assets[self.path],asset[1])

    def do_POST(self):
        # The bearer token is supplied by the local owner, never a cookie or
        # URL. Explicit origin/header prevent cross-site browser submissions.
        if (not self._local() or self.headers.get_all("Origin",[])!=[self._origin] or
                self.headers.get_all("X-Skyski-Request",[])!=["1"]):
            self.drain_rejected_body(MAX_BODY)
            self._json(403,{"error":"local_only"})
            return
        auth=self.headers.get_all("Authorization",[])
        if len(auth)!=1 or not self.server.api.authorized(auth[0]):
            self.drain_rejected_body(MAX_BODY)
            self._json(401,{"error":"unauthorized"})
            return
        try:
            lengths=self.headers.get_all("Content-Length",[])
            if (len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit() or
                len(lengths[0])>6 or not 0<int(lengths[0])<=MAX_BODY or
                self.headers.get_all("Transfer-Encoding")):
                raise ValueError()
            raw=self.rfile.read(int(lengths[0]))
            if (len(raw)!=int(lengths[0]) or len(self.headers.get_all("Content-Type",[]))!=1
                    or self.headers.get_content_type()!="application/json"):
                raise ValueError()
            body=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique,parse_constant=_reject_constant)
        except (ValueError,UnicodeError,RecursionError,socket.timeout):
            self._json(400,{"error":"invalid_request"})
            return
        status,result=self.server.api.call(self.path,body)
        self._json(status,result)


class ManagementServer(HTTPServer):
    allow_reuse_address=False

    def __init__(self,api,port=8776):
        _integer(port,0,65535)
        self.api=api
        self.assets={p:(STATIC/name).read_bytes() for p,(name,_) in ASSETS.items()}
        super().__init__(("127.0.0.1",port),_Handler)
        self.timeout=0.25

    def handle_error(self,*_):
        # Never dump request URLs, tokens or message bodies.
        pass


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",required=True)
    parser.add_argument("--state-dir",required=True)
    parser.add_argument("--management-port",type=int,default=8776)
    parser.add_argument("--enable-email",action="store_true")
    parser.add_argument("--email-port",type=int,default=8765)
    parser.add_argument("--telegram-config")
    args=parser.parse_args(argv)
    host=server=None
    stop=Event()
    try:
        config=load_config(args.config)
        key=os.getenv("SKYSKI_MSN_ADMIN_KEY")
        _token(key)
        email_keys=None
        if args.enable_email:
            email_keys=(os.getenv("BRIDGE_IM_GATEWAY_KEY"),os.getenv("BRIDGE_IM_ADMIN_KEY"))
            if key in email_keys:
                raise ValueError("Management key must be distinct")
        _integer(args.management_port,1,65535)
        _integer(args.email_port,1,65535)
        telegram=load_telegram_config(args.telegram_config) if args.telegram_config else None
        host=UnifiedHost(config,args.state_dir,email_keys=email_keys,email_port=args.email_port,
                         telegram=telegram,telegram_token=os.getenv("TELEGRAM_BOT_TOKEN") if telegram else None)
        server=ManagementServer(ManagementAPI(host,key),args.management_port)
        for signum in (signal.SIGINT,signal.SIGTERM):
            signal.signal(signum,lambda *_:stop.set())
        host.start()
        print(f"Private MSN owner UI: http://127.0.0.1:{server.server_port}/",flush=True)
        while not stop.is_set() and host.runtime.snapshot().state not in ("stopped","stopping"):
            server.handle_request()
        return 0 if stop.is_set() else 1
    except (OSError,ValueError,RuntimeOperationError,TimeoutError,CancelledError):
        print("MSN host stopped: invalid configuration, unavailable port or runtime failure.",flush=True)
        return 1
    finally:
        if server is not None:
            server.server_close()
        if host is not None:
            host.close()


if __name__=="__main__":
    raise SystemExit(main())
