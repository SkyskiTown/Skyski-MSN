import io
import os
import json
import tempfile
import unittest
from concurrent.futures import Future
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from client_config import parse_config
from client_runtime import ClientRuntime, RuntimeSnapshot, EventBatch, RuntimeRecord
from connection_manager import ConnectionRef, DeliveryRef
from msn_client import ContactView
from msn_console import main, run_console, safe_display, hidden_password
from service_profile import AUTH_ENDPOINT

ACCOUNT = "cli@example.invalid"
PEER = "peer@example.invalid"


def config_value():
    return {"crosstalk": {"account": ACCOUNT, "confirmed_auth_endpoint": AUTH_ENDPOINT, "allowed_peers": [PEER]}}


def done(value):
    future = Future()
    future.set_result(value)
    return future


class ScriptRuntime:
    def __init__(self, *_):
        self.calls = []
        self.ref = None
        self.closed = False
        self.delivery = None

    def start(self):
        return self

    def snapshot(self):
        return RuntimeSnapshot("online" if self.ref else "offline", self.ref)

    def connect(self, provider, *, password, allow_legacy_tcp):
        self.calls.append(("connect", provider, password, allow_legacy_tcp))
        self.ref = ConnectionRef(provider, ACCOUNT, "fixture-generation")
        return done(self.ref)

    def contacts(self, ref):
        self.calls.append(("contacts", ref))
        return done((ContactView(PEER, "Nick\x1b[31m", "NLN", True, True),))

    def open_chat(self, ref, peer):
        self.calls.append(("open", ref, peer))
        return done(None)

    def send_text(self, ref, peer, body):
        self.calls.append(("send", ref, peer, body))
        self.delivery = DeliveryRef(ref, peer, "fixture-delivery")
        return done(self.delivery)

    def events(self, cursor):
        if cursor:
            return EventBatch((), cursor, cursor)
        return EventBatch((RuntimeRecord(1, "sent", self.ref, (PEER,), self.delivery),), 1, 1)

    def disconnect(self, ref):
        self.calls.append(("disconnect", ref))
        self.ref = None
        return done(None)

    def shutdown(self, timeout):
        self.closed = True


class ConsoleTests(unittest.TestCase):
    def script(self, lines):
        runtime, output, passwords = ScriptRuntime(), [], []
        commands = iter(lines)
        def password(prompt):
            passwords.append(prompt)
            return "hidden-fixture-password"
        status = run_console(parse_config(json.dumps(config_value()).encode()),
                             input_fn=lambda _: next(commands), password_fn=password,
                             output=output.append, runtime_factory=lambda *_,**__: runtime)
        self.assertEqual(status, 0)
        self.assertTrue(runtime.closed)
        self.assertNotIn("hidden-fixture-password", "\n".join(output))
        return runtime, output, passwords

    def test_console_idle_never_connects(self):
        runtime, _, passwords = self.script(["status", "quit"])
        self.assertEqual(runtime.calls, [])
        self.assertEqual(passwords, [])

    def test_cancelled_or_unconfigured_login_does_not_prompt_password(self):
        runtime, _, passwords = self.script(["connect selfhost", "connect crosstalk", "NO", "quit"])
        self.assertEqual(runtime.calls, [])
        self.assertEqual(passwords, [])

    def test_explicit_login_contacts_send_disconnect(self):
        runtime, output, passwords = self.script(["connect crosstalk", "CONNECT", "contacts",
                                                  "open "+PEER, "send "+PEER+" hello  ", "events",
                                                  "connect crosstalk", "disconnect", "quit"])
        self.assertEqual(len(passwords), 1)
        self.assertEqual(runtime.calls[0], ("connect", "crosstalk", "hidden-fixture-password", True))
        self.assertEqual(runtime.calls[3][-1], "hello  ")
        self.assertEqual(runtime.calls[-1][0], "disconnect")
        self.assertIn("fixture-delivery", "\n".join(output))
        self.assertNotIn("\x1b", "\n".join(output))

    def test_safe_display_neutralizes_control_sequences(self):
        raw = "Nick\x1b[31m\x9b\u202e\n"
        out = safe_display(raw)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertNotIn("\n", out)
        self.assertIn("\\u001b", out)

    def test_password_prompt_refuses_non_terminal(self):
        with patch("msn_console.sys.stdin.isatty", return_value=False), \
                patch("msn_console.getpass.getpass") as fn:
            with self.assertRaises(Exception):
                hidden_password("Password")
            fn.assert_not_called()

    def test_telegram_preflight_is_read_only_and_keeps_secrets_private(self):
        token="12345:secret-fixture"
        for url,expected in (("",0),("https://example.invalid/private-path",1)):
            calls=[]
            def request(_,method,params,timeout):
                calls.append((method,params))
                result={"id":12345,"is_bot":True} if method=="getMe" else {"url":url}
                return 200,json.dumps({"ok":True,"result":result}).encode()
            with patch.dict(os.environ,{"TELEGRAM_BOT_TOKEN":token}), \
                 patch("telegram_bot.TelegramBot._https",request), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["--preflight-telegram","12345"]),expected)
                self.assertEqual(calls,[("getMe",{}),("getWebhookInfo",{})])
                self.assertNotIn(token,out.getvalue()+err.getvalue())
                self.assertNotIn("private-path",out.getvalue()+err.getvalue())
        with patch.dict(os.environ,{"TELEGRAM_BOT_TOKEN":token}), \
             patch("telegram_bot.TelegramBot._https") as request, redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--preflight-telegram","999"]),2)
            request.assert_not_called()

    def test_check_config_does_not_create_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "safe.json"
            path.write_bytes(json.dumps(config_value()).encode())
            with patch("msn_console.run_console") as fn, redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--config", str(path), "--check-config"]), 0)
                fn.assert_not_called()
                self.assertIn("offline", out.getvalue())
            path.write_bytes(b'{"crosstalk":{"password":"secret-fixture"}}')
            with patch("msn_console.run_console") as fn, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["--config", str(path), "--check-config"]), 2)
                fn.assert_not_called()
                self.assertNotIn("secret-fixture", err.getvalue())
