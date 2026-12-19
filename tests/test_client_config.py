import json
import tempfile
import unittest
from pathlib import Path
from client_config import MAX_CONFIG_BYTES, load_config, parse_config
from service_profile import AUTH_ENDPOINT


def good():
    return {"crosstalk": {"account": "test@example.invalid", "confirmed_auth_endpoint": AUTH_ENDPOINT,
                          "allowed_peers": ["Peer@example.invalid"]}}


class ConfigTests(unittest.TestCase):
    def parse(self, value):
        return parse_config(json.dumps(value).encode())

    def test_primary_config_only(self):
        c = self.parse(good())
        self.assertEqual(c.primary.profile.provider, "crosstalk")
        self.assertEqual(c.primary.allowed_peers, {"peer@example.invalid"})
        self.assertIsNone(c.backup)

    def test_session_capacity_is_local_validated_per_account(self):
        self.assertEqual(self.parse(good()).primary.max_sessions,16)
        for cap in (1,16,64,128):
            obj=good()
            obj["crosstalk"]["max_sessions"]=cap
            self.assertEqual(self.parse(obj).primary.max_sessions,cap)
        for cap in (0,-1,129,True,False,16.0,"32",None):
            obj=good()
            obj["crosstalk"]["max_sessions"]=cap
            with self.subTest(cap=cap),self.assertRaises(ValueError):
                self.parse(obj)

    def test_optional_backup(self):
        value = good()
        value["selfhost"] = {"account": "backup@example.invalid", "dispatch_host": "backup.example.invalid",
                             "confirmed_auth_endpoint": "https://login.example.invalid/login2.srf",
                             "dispatch_port": 21863, "notification_port": 21864, "switchboard_port": 21865,
                             "allow_private_network": True}
        c = self.parse(value)
        self.assertEqual(c.backup.profile.switchboard_port, 21865)
        self.assertTrue(c.backup.profile.allow_private_network)
        self.assertEqual(c.backup.account, "backup@example.invalid")

    def test_no_secret_fields(self):
        for field in ("password", "token", "secret", "api_key"):
            result = good()
            result["crosstalk"][field] = "private-fixture"
            with self.assertRaises(ValueError) as ctx:
                self.parse(result)
            self.assertNotIn("private-fixture", str(ctx.exception))

    def test_unknown_and_duplicate_keys(self):
        with self.assertRaises(ValueError):
            self.parse({"crosstalk": good()["crosstalk"], "unexpected": {}})
        with self.assertRaises(ValueError):
            parse_config(b'{"crosstalk":{},"crosstalk":{}}')
        with self.assertRaises(ValueError):
            parse_config(b'{"crosstalk":{"account":"a","account":"b"}}')

    def test_bad_inputs(self):
        for raw in (b"{", b"null", b"[]", b'{"crosstalk":NaN}', b"\xff", b"x"*(MAX_CONFIG_BYTES+1)):
            with self.subTest(raw=raw[:32]), self.assertRaises(ValueError):
                parse_config(raw)

    def test_validates_array_and_endpoint(self):
        for key, value in (("allowed_peers", "not-an-array"),
                           ("approved_redirect_ips", [False]),
                           ("confirmed_auth_endpoint", "http://login.invalid/login2.srf")):
            obj = good()
            obj["crosstalk"][key] = value
            with self.subTest(key=key), self.assertRaises((ValueError, PermissionError)):
                self.parse(obj)

    def test_file_bounded_read_and_utf8_bom(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "config.json"
            p.write_bytes(b"\xef\xbb\xbf"+json.dumps(good()).encode())
            self.assertEqual(load_config(p).primary.account, "test@example.invalid")
            p.write_bytes(b"x"*(MAX_CONFIG_BYTES+1))
            with self.assertRaises(ValueError):
                load_config(p)
