import unittest

from crosstalk import AUTH_ENDPOINT, DISPATCH_HOST
from service_profile import ServiceProfile, validate_ipv4,NEXUS_HOST
from msn_client import MsnClient
from msnp_wire import ProtocolError


class ProfileTests(unittest.TestCase):
    def test_crosstalk_immutable_endpoints(self):
        p = ServiceProfile.crosstalk(confirmed_auth_endpoint=AUTH_ENDPOINT)
        self.assertEqual((p.dispatch_host, p.dispatch_port, p.notification_port, p.switchboard_port),
                         (DISPATCH_HOST, 1863, 1864, 1865))
        with self.assertRaises(ValueError):
            ServiceProfile("crosstalk", "other.example.invalid", AUTH_ENDPOINT)
        with self.assertRaises(ValueError):
            ServiceProfile("crosstalk", DISPATCH_HOST, AUTH_ENDPOINT, allow_private_network=True)
        with self.assertRaises(PermissionError):
            ServiceProfile.crosstalk(confirmed_auth_endpoint="https://evil.invalid/login2.srf")

    def test_unsupported_provider(self):
        with self.assertRaises(ValueError):
            ServiceProfile("unsupported", "backup.example.invalid", "https://backup.example.invalid/login2.srf")

    def test_backup_distinct_endpoints_and_ports(self):
        p = ServiceProfile.selfhost(dispatch_host="Backup.Example.invalid",
                                    confirmed_auth_endpoint="https://auth.example.invalid/login2.srf",
                                    dispatch_port=21863, notification_port=21864, switchboard_port=21865)
        self.assertEqual(p.dispatch_host, "backup.example.invalid")
        self.assertEqual(p.auth_host, "auth.example.invalid")
        for kw in ({"dispatch_port": True}, {"switchboard_port": 1864}, {"notification_port": 65536}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                ServiceProfile.selfhost(dispatch_host="backup.example.invalid",
                                        confirmed_auth_endpoint="https://auth.example.invalid/login2.srf", **kw)

    def test_backup_never_reuses_crosstalk_endpoints(self):
        for host, endpoint in ((DISPATCH_HOST, "https://auth.example.invalid/login2.srf"),
                               ("backup.example.invalid", AUTH_ENDPOINT),
                               (NEXUS_HOST,"https://auth.example.invalid/login2.srf"),
                               ("backup.example.invalid","https://"+NEXUS_HOST+"/rdr/pprdr.asp")):
            with self.assertRaises(ValueError):
                ServiceProfile.selfhost(dispatch_host=host, confirmed_auth_endpoint=endpoint)

    def test_bad_auth_urls(self):
        for url in ("http://auth.example.invalid/login2.srf",
                    "https://user:password@auth.example.invalid/login2.srf",
                    "https://auth.example.invalid:444/login2.srf",
                    "https://auth.example.invalid/login2.srf?next=evil",
                    "https://auth.example.invalid/login2.srf#fragment",
                    " https://auth.example.invalid/login2.srf",
                    "https://auth.example.invalid/lo\tgin2.srf"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                ServiceProfile.selfhost(dispatch_host="backup.example.invalid", confirmed_auth_endpoint=url)

    def test_private_requires_explicit_backup_optin(self):
        for ip in ("10.0.0.1", "172.16.1.1", "192.168.0.1", "127.0.0.1"):
            with self.assertRaises(ValueError):
                validate_ipv4(ip)
            self.assertEqual(validate_ipv4(ip, allow_private=True), ip)
        for ip in ("169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255", "100.64.0.1", "192.0.2.1"):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                validate_ipv4(ip, allow_private=True)
        with self.assertRaises(ValueError):
            ServiceProfile.selfhost(dispatch_host="127.0.0.1",
                                    confirmed_auth_endpoint="https://auth.example.invalid/login2.srf")
        self.assertEqual(ServiceProfile.selfhost(
            dispatch_host="127.0.0.1", confirmed_auth_endpoint="https://auth.example.invalid/login2.srf",
            allow_private_network=True).dispatch_host, "127.0.0.1")

    def test_private_dns_for_public_crosstalk_fails_before_network(self):
        p = ServiceProfile.crosstalk(confirmed_auth_endpoint=AUTH_ENDPOINT)
        def fail(*args, **kwargs):
            self.fail("No connection or authentication should occur")
        c = MsnClient(p, "user@example.invalid", allow_legacy_tcp=True,
                      _resolve_host=lambda host: ["192.168.1.1"], _connect=fail, _https_request=fail)
        with self.assertRaises(ValueError):
            c.login("synthetic")
        self.assertFalse(c.connected)
        with self.assertRaises(ProtocolError):
            c.login("synthetic")
