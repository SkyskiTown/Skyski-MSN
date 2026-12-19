"""Loopback-only compatibility API for Skyski Suite Email's IM backend.

No browser authentication is provided here: only the trusted, authenticated
Email server may derive actor IDs and call these private endpoints.
"""
import argparse
from concurrent.futures import CancelledError, TimeoutError
from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import socket
from threading import Thread
import time
from uuid import uuid4

from client_config import load_config
from client_runtime import ClientRuntime, RuntimeOperationError
from msnp_roster import address
from msnp_wire import ProtocolError
from msn_console import hidden_password

MAX_BODY = 16384
WAIT = 4


def _token(key):
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", key):
        raise ValueError("Set independent API keys of 32–256 URL-safe characters")
    return key.encode("ascii")


def _actor(value):
    if not isinstance(value, str) or not re.fullmatch(r"email:[1-9][0-9]{0,18}", value):
        raise ValueError("Invalid Email actor")
    return value


def _fields(body, required=(), optional=()):
    if not isinstance(body, dict) or not set(required) <= set(body) <= set(required) | set(optional):
        raise ValueError("Invalid fields")


def _integer(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError("Invalid integer")
    return value


def _unique(pairs):
    result = {}
    for k,v in pairs:
        if k in result:
            raise ValueError("Duplicate JSON field")
        result[k] = v
    return result


def _reject_constant(_):
    raise ValueError("Invalid JSON number")


def _await(future):
    try:
        return future.result(WAIT)
    except TimeoutError:
        # If already running the operation may finish. Do not retry it.
        future.cancel()
        raise


def _contact(destination):
    provider, _, peer = destination
    return {"platform":provider,"address":peer}


def _delivery_status(status):
    return "sending" if status in ("dispatching","awaiting_ack") else status


class EmailAPI:
    def __init__(self, runtime, config, gateway_key, admin_key, *, can_send=lambda:True):
        self.runtime = runtime
        self._can_send = can_send
        self._gateway, self._admin = _token(gateway_key), _token(admin_key)
        if hmac.compare_digest(self._gateway,self._admin):
            raise ValueError("Email API keys must differ")
        self._accounts = {cfg.profile.provider:cfg.account
                          for cfg in (config.primary,config.backup) if cfg is not None}

    def role(self, header):
        if not isinstance(header,str) or not header.startswith("Bearer "):
            return None
        try:
            key = header[7:].encode("ascii")
        except UnicodeError:
            return None
        if hmac.compare_digest(key,self._gateway):
            return "gateway"
        if hmac.compare_digest(key,self._admin):
            return "admin"
        return None

    def _destination(self, body):
        provider = body["platform"]
        if not isinstance(provider,str) or provider not in self._accounts:
            raise ValueError("MSN service not configured")
        return provider,self._accounts[provider],address(body["address"])

    def call(self, path, role, body):
        try:
            if role is None:
                return 401,{"error":"unauthorized"}
            if path.startswith("/v1/admin/"):
                if role != "admin":
                    raise PermissionError()
                return self._admin_call(path,body)
            if path.startswith("/v1/im/"):
                if role != "gateway":
                    raise PermissionError()
                return self._gateway_call(path,body)
            return 404,{"error":"not found"}
        except PermissionError:
            return 403,{"error":"forbidden"}
        except (ValueError,TypeError,KeyError,ProtocolError):
            return 400,{"error":"invalid request"}
        except RuntimeOperationError as exc:
            if exc.code in ("policy_blocked","rate_limited"):
                return 403,{"error":exc.code}
            status = {"not_allowed":403,"invalid_input":400,"protocol_error":400,"conflict":409}.get(exc.code,503)
            return status,{"error":"request rejected" if status!=503 else "service unavailable"}
        except (TimeoutError,CancelledError):
            return 503,{"error":"operation result unavailable; do not retry a send"}

    def _admin_call(self,path,b):
        r = self.runtime
        if path == "/v1/admin/grant-snapshot":
            _fields(b)
            revision,destinations = _await(r.email_snapshot())
            return 200,{"revision":revision,"contacts":[dict(_contact(d),enabled=True) for d in destinations]}
        if path == "/v1/admin/grant-version":
            _fields(b,("actor",))
            return 200,{"version":_await(r.grant_version(_actor(b["actor"])))}
        if path == "/v1/admin/grant":
            _fields(b,("actor","platform","address","allowed","expected_version","expected_revision"))
            if type(b["allowed"]) is not bool:
                raise ValueError("Invalid grant")
            _await(r.email_grant(_actor(b["actor"]),*self._destination(b),b["allowed"],
                                  _integer(b["expected_version"],0,2**53-1),
                                  _integer(b["expected_revision"],0,2**53-1)))
            return 200,{"updated":True}
        if path == "/v1/admin/revoke-actor":
            _fields(b,("actor",))
            return 200,_await(r.revoke_all(_actor(b["actor"])))
        return 404,{"error":"not found"}

    def _gateway_call(self,path,b):
        r = self.runtime
        if path == "/v1/im/contacts":
            _fields(b,("actor",))
            return 200,{"contacts":[_contact(d) for d in _await(r.email_contacts(_actor(b["actor"])))]}
        if path == "/v1/im/send":
            if not self._can_send():
                return 503,{"error":"dispatcher unavailable"}
            _fields(b,("actor","platform","address","body"),("request_id",))
            # Legacy Email has no request ID and does not retry. A future
            # updated Email caller may supply a durable request ID.
            request = b["request_id"] if "request_id" in b else "email:"+uuid4().hex
            job = _await(r.email_enqueue(_actor(b["actor"]),*self._destination(b),request,b["body"]))
            if job.rejection:
                return 403,{"error":job.rejection,"job":job.id,"status":"cancelled"}
            return 202,{"job":job.id,"status":_delivery_status(job.status)}
        if path == "/v1/im/history":
            _fields(b,("actor","platform","address"),("limit",))
            jobs = _await(r.email_history(_actor(b["actor"]),*self._destination(b),
                                          _integer(b.get("limit",50),1,100)))
            # Outbox intentionally does not retain sent message bodies. Do
            # not reconstruct them or grant access to another actor's history.
            return 200,{"incoming":[],"outgoing":[{"job":j.id,"body":("[内容规则拦截，未发送]" if j.rejection=="policy_blocked" else
                                      "[防刷屏限制，未发送]" if j.rejection=="rate_limited" else "[消息正文未保留]"),
                "status":_delivery_status(j.status),
                "rejection":j.rejection,
                "created_at":datetime.fromtimestamp(j.created_at,timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}
                for j in jobs]}
        return 404,{"error":"not found"}


class _Handler(BaseHTTPRequestHandler):
    # A dedicated serialized private HTTP server, bounded reads and no
    # access logging (headers, body and untrusted path are never logged).
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self,*_):
        pass

    def _reply(self,status,data):
        raw = json.dumps(data,ensure_ascii=False,separators=(",",":")).encode("utf-8")
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Connection","close")
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        if (self.headers.get_all("Host",[]) != ["127.0.0.1:"+str(self.server.server_port)] or
                self.headers.get_all("Origin")):
            self._reply(403,{"error":"private gateway only"})
            return
        role = self.server.api.role(self.headers.get("Authorization")) if len(
            self.headers.get_all("Authorization",[])) == 1 else None
        if role is None:
            self._reply(401,{"error":"unauthorized"})
            return
        try:
            lengths = self.headers.get_all("Content-Length",[])
            if (len(lengths)!=1 or not re.fullmatch(r"[0-9]{1,6}",lengths[0]) or
                not 0<int(lengths[0])<=MAX_BODY or self.headers.get_all("Transfer-Encoding") or
                len(self.headers.get_all("Content-Type",[]))!=1 or
                self.headers.get_content_type()!="application/json"):
                raise ValueError()
            raw = self.rfile.read(int(lengths[0]))
            if len(raw)!=int(lengths[0]):
                raise ValueError()
            body = json.loads(raw.decode("utf-8"),object_pairs_hook=_unique,parse_constant=_reject_constant)
        except (ValueError,UnicodeError,RecursionError,socket.timeout):
            self._reply(400,{"error":"invalid request"})
            return
        status,data = self.server.api.call(self.path,role,body)
        self._reply(status,data)

    def do_GET(self):
        self._reply(405,{"error":"POST required"})


class EmailServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self,api,port=8765):
        _integer(port,0,65535)  # port zero is useful for local tests
        self.api = api
        super().__init__(("127.0.0.1",port),_Handler)

    def handle_error(self,request,client_address):
        # No traceback from malformed input or broken client connections
        # (this private API contains personal message and authorization data).
        pass


class EmailDispatcher:
    def __init__(self,runtime):
        self.runtime = runtime
        self._open_at = {}
        self._connection = None

    def cycle(self,stop=None):
        r = self.runtime
        snap = r.snapshot()
        ref = snap.connection
        if ref != self._connection:
            self._open_at.clear()
            self._connection = ref
        if snap.state!="online" or ref is None:
            return 0
        sent = 0
        for job in _await(r.pending_email(ref)):
            if stop is not None and stop.is_set():
                break
            try:
                state = _await(r.chat_state(ref,job.peer))
                if stop is not None and stop.is_set():
                    break
                if state == "idle" and time.monotonic() >= self._open_at.get(job.peer,0):
                    self._open_at[job.peer] = time.monotonic()+30
                    _await(r.open_job_chat(ref,job.actor,job.id))
                elif state == "ready":
                    outcome = _await(r.dispatch_job(ref,job.actor,job.id))
                    sent += int(outcome.status in ("awaiting_ack","sent","unknown"))
            except RuntimeOperationError as exc:
                if exc.code not in ("protocol_error","not_allowed","network_error"):
                    raise
        return sent


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",required=True)
    parser.add_argument("--outbox",required=True)
    parser.add_argument("--port",type=int,default=8765)
    parser.add_argument("--connect",choices=("crosstalk","selfhost"))
    args = parser.parse_args(argv)
    runtime = None
    server = None
    thread = None
    try:
        config = load_config(args.config)
        runtime = ClientRuntime(config.primary,config.backup,outbox_path=args.outbox,outbound_policy=config.outbound_policy)
        api = EmailAPI(runtime,config,os.environ.get("BRIDGE_IM_GATEWAY_KEY"),os.environ.get("BRIDGE_IM_ADMIN_KEY"))
        _integer(args.port,1,65535)
        server = EmailServer(api,args.port)
        if args.connect:
            cfg = config.primary if args.connect=="crosstalk" else config.backup
            if cfg is None:
                raise ValueError("Backup is not configured")
            print("Selected service:",cfg.profile.provider," | ",cfg.profile.auth_endpoint)
            print("Legacy MSN TCP is unencrypted. Verify endpoint and service permission before connecting.")
            if input("Type CONNECT to authorize one login: ")!="CONNECT":
                return 1
            password = hidden_password("Password (hidden): ")
        runtime.start()
        if args.connect:
            try:
                runtime.connect(args.connect,password=password,allow_legacy_tcp=True).result()
            finally:
                del password
        # A failed startup must not expose an apparently healthy service.
        while runtime.snapshot().state=="starting":
            time.sleep(0.05)
        if runtime.snapshot().state=="stopped":
            raise RuntimeOperationError("runtime_closed")
        thread = Thread(target=server.serve_forever,daemon=True)
        thread.start()
        print("Private Email gateway listening at 127.0.0.1:"+str(args.port))
        dispatcher = EmailDispatcher(runtime)
        while runtime.snapshot().state not in ("stopping","stopped"):
            dispatcher.cycle()
            time.sleep(0.25)
        return 1
    except (EOFError,KeyboardInterrupt):
        return 0
    except (ValueError,RuntimeOperationError,TimeoutError,CancelledError,OSError,ProtocolError):
        print("Email gateway stopped: configuration or runtime operation failed.")
        return 1
    finally:
        if server is not None:
            if thread is not None and thread.is_alive():
                server.shutdown()
                thread.join()
            server.server_close()
        if runtime is not None:
            runtime.shutdown(timeout=None)


if __name__ == "__main__":
    raise SystemExit(main())
