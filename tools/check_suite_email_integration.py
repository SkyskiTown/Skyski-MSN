"""Opt-in cross-repository check, using unmodified Suite IM routes.

Requires the checked-out Suite apps/email source and its Python dependencies.
Synthetic users, stub MSN transport, actual Email HTTP client/route handlers,
real loopback adapter, real runtime and two private temporary SQLite stores.
Does not start the full Email server, contact providers, or use real credentials.
"""
import argparse
from contextlib import contextmanager
import importlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT),str(ROOT/"tests")]

from client_config import ClientConfig
from client_runtime import ClientRuntime
from connection_manager import ConnectionManager
from email_adapter import EmailDispatcher
from test_client_runtime import configs,wait_for
from test_email_adapter import ACTOR,ADMIN,CONTACT,GATEWAY,HTTPFixture
from test_telegram_bridge import BridgeClient


def check(suite):
    sys.path.insert(0,str(Path(suite).resolve()/"apps/email"))
    im = importlib.import_module("instant_messaging")
    from fastapi import FastAPI,HTTPException,Request
    from fastapi.testclient import TestClient

    class Context:
        MFA_MODE = "local"
        PUBLIC = "https://email.example.invalid"
        SSO_BINDINGS = {}

        def __init__(self,path):
            self.path = path
            self.app = FastAPI()
            with self.db() as c:
                c.executescript("""CREATE TABLE users(id INTEGER PRIMARY KEY,name TEXT,active INTEGER,role TEXT);
                    CREATE TABLE sessions(token TEXT,user_id INTEGER,expires REAL);
                    CREATE TABLE sso_sessions(token TEXT,subject TEXT);
                    INSERT INTO users VALUES(1,'owner',1,'admin'),(42,'member',1,'user');""")
                c.executemany("INSERT INTO sessions VALUES(?,?,?)",
                              [("fixture-owner",1,time.time()+300),("fixture-member",42,time.time()+300)])
                im.schema(c)

        @contextmanager
        def db(self):
            c = sqlite3.connect(self.path,timeout=5)
            c.row_factory = sqlite3.Row
            try:
                with c:
                    yield c
            finally:
                c.close()

        @staticmethod
        def digest(value):
            return value  # synthetic session tokens only; no real password/session implementation

        def user(self,req:Request):
            with self.db() as c:
                row = c.execute("""SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id
                    WHERE s.token=? AND u.active=1 AND s.expires>?""",
                    (req.cookies.get("sid",""),time.time())).fetchone()
                if row is None:
                    raise HTTPException(401,"fixture session missing")
                return dict(row)

        def admin(self,req:Request):
            u = self.user(req)
            if u["role"]!="admin":
                raise HTTPException(403,"fixture admin required")
            return u

        @staticmethod
        def audit(*_):
            pass  # full Suite audit/middleware are not under test here

    with tempfile.TemporaryDirectory() as temp:
        config = ClientConfig(*configs())
        with ClientRuntime(config.primary,config.backup,outbox_path=Path(temp)/"outbox.sqlite",
                           _manager_factory=lambda p,b:ConnectionManager(p,b,_client_factory=BridgeClient)) as runtime:
            wait_for(lambda:runtime.snapshot().state=="offline")
            http = HTTPFixture(runtime,config)
            try:
                env = {"BRIDGE_IM_ENABLED":"true","BRIDGE_IM_PORT":str(http.server.server_port),
                       "BRIDGE_IM_GATEWAY_KEY":GATEWAY,"BRIDGE_IM_ADMIN_KEY":ADMIN,
                       "SKYSKI_EMAIL_GATEWAY_KEY":"","SKYSKI_EMAIL_REVOCATION_KEY":"",
                       "SKYSKI_CONSOLE_REVOCATION_PORT":""}
                with patch.dict("os.environ",env):
                    ctx = Context(Path(temp)/"email.sqlite")
                    im.install(ctx)
                    with TestClient(ctx.app,cookies={"sid":"fixture-owner"}) as owner, \
                         TestClient(ctx.app,cookies={"sid":"fixture-member"}) as member:
                        assert member.get("/api/im/status").json()=={"enabled":True}
                        assert member.get("/api/im/contacts").json()=={"contacts":[]}
                        assert member.get("/api/im/admin/contacts").status_code==403
                        send = dict(CONTACT,body="Suite to MSN")
                        assert member.post("/api/im/send",json=send).status_code==403
                        snapshot = owner.get("/api/im/admin/contacts").json()
                        grant = dict(CONTACT,user_id=42,allowed=True,expected_revision=snapshot["revision"])
                        assert owner.post("/api/im/admin/grant",json=grant).status_code==200
                        assert owner.post("/api/im/admin/grant",json=grant).status_code==409
                        assert member.get("/api/im/contacts").json()=={"contacts":[CONTACT]}
                        assert member.post("/api/im/send",json=dict(send,actor="email:1")).status_code==422
                        response = member.post("/api/im/send",json=send)
                        assert response.status_code==202, response.text
                        job = response.json()["job"]
                        runtime.connect("crosstalk",password="fixture",allow_legacy_tcp=True).result(5)
                        wait_for(lambda:runtime.snapshot().state=="online")
                        dispatcher = EmailDispatcher(runtime)
                        dispatcher.cycle()
                        dispatcher.cycle()
                        wait_for(lambda:runtime.job_status(ACTOR,job).result(5).status=="sent")
                        history = member.post("/api/im/history",json=dict(CONTACT,limit=50))
                        assert history.status_code==200 and history.json()["outgoing"][0]["status"]=="sent"
                        queued = member.post("/api/im/send",json=send).json()["job"]
                        with ctx.db() as c:
                            c.execute("UPDATE users SET active=0 WHERE id=42")
                            im.queue_revocation(c,42)
                        assert im.reconcile_one(ctx,42)
                        assert runtime.job_status(ACTOR,queued).result(5).status=="cancelled"
                        assert member.post("/api/im/send",json=send).status_code==401
                        with ctx.db() as c:
                            c.execute("UPDATE users SET active=1 WHERE id=42")
                        assert member.get("/api/im/contacts").json()=={"contacts":[]}
                        assert member.post("/api/im/send",json=send).status_code==403
            finally:
                http.close()
    print("Suite IM route / actual HTTP transport / MSN runtime / SQLite check passed (synthetic authentication and MSN).")


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite",required=True,help="Path to checked-out Skyski Suite source")
    check(parser.parse_args().suite)
