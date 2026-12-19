"""Credential-free preflight only uses injected transports/loopback bytes."""
from contextlib import redirect_stdout,redirect_stderr
import io
import socket
import ssl
import unittest
from unittest.mock import patch

from crosstalk_preflight import (check_crosstalk,Preflight,NEXUS_HOST,NEXUS_PATH,
                                 _match_nexus,_nexus_request)
from service_profile import AUTH_ENDPOINT
from msnp_transport import WireConnection
from msn_console import main


IP="8.8.4.4"  # synthetic endpoint, never connected by the system connector.
HEADER="DALogin="+AUTH_ENDPOINT


class PreflightTests(unittest.TestCase):
    def test_nexus_matching_legacy_format(self):
        for header in (HEADER,"DARealm=Passport.Net,dALoGiN="+AUTH_ENDPOINT.removeprefix("https://"),
                       HEADER+",DAReg=https://example.invalid/never-follow"):
            self.assertEqual(_match_nexus(200,[header]),"matched")
        for header in ("DALogin=http://"+AUTH_ENDPOINT.removeprefix("https://"),
                       HEADER+"?next=evil",HEADER+"#fragment",HEADER.replace("https://","https://user@"),
                       "DALogin=https://evil.invalid/login2.srf",
                       HEADER.replace("ugnet.xyz","ugnet.xyz.evil.invalid")):
            self.assertEqual(_match_nexus(200,[header]),"endpoint_mismatch")

    def test_nexus_rejects_ambiguous_headers_and_errors(self):
        for headers in ([],[HEADER,HEADER],[""],[HEADER+",dalogin=https://evil.invalid"],
                        [HEADER+"\r\nX-Test:secret"],["DARealm=Passport.Net"],
                        [HEADER+",broken"],["DALogin="],[HEADER+" "+("a"*8192)],
                        [HEADER+",DALOGIN=other"],[None],HEADER):
            self.assertEqual(_match_nexus(200,headers),"invalid_response")
        for status,reason in ((302,"redirect_blocked"),(429,"rate_limited"),
                              (503,"service_unavailable"),(401,"http_rejected"),(True,"invalid_response")):
            self.assertEqual(_match_nexus(status,[HEADER]),reason)

    def test_nexus_https_exact_host_path_no_auth_no_redirect(self):
        with patch("crosstalk_preflight.http.client.HTTPSConnection") as conn:
            response=conn.return_value.getresponse.return_value
            response.status=302
            response.headers.get_all.return_value=[HEADER]
            self.assertEqual(_nexus_request(5),(302,[HEADER]))
            conn.assert_called_once()
            self.assertEqual(conn.call_args.args,(NEXUS_HOST,443))
            context=conn.call_args.kwargs["context"]
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
            conn.return_value.request.assert_called_once_with("GET",NEXUS_PATH,
                headers={"Accept":"*/*","Connection":"close"})
            conn.return_value.close.assert_called_once()

    def test_real_socketpair_ver_only_no_credentials_or_redirect(self):
        for reply,expected in ((b"VER 1 MSNP9 CVR0\r\n","msnp9_supported"),
                               (b"XFR 1 NS 8.8.8.8:1864 0 8.8.4.4:1863\r\n","version_not_confirmed"),
                               (b"VER 2 MSNP9\r\n","version_not_confirmed"),
                               (b"VER 1 MSNP8\r\n","version_not_confirmed")):
            with self.subTest(reply=reply):
                client,server=socket.socketpair()
                with client,server:
                    server.settimeout(2)
                    server.sendall(reply)
                    connects=[]
                    def connect(profile,destination,**kw):
                        connects.append((profile.destination(destination),kw))
                        return WireConnection(client,timeout=1)
                    result=check_crosstalk(_request=lambda t:(200,[HEADER]),_resolve_host=lambda:[IP],
                                           _connect=connect,timeout=1)
                    self.assertEqual(result,Preflight("matched",expected))
                    self.assertEqual(result.ok,expected=="msnp9_supported")
                    self.assertEqual(connects,[((IP,1863),{"allow_legacy_tcp":True,"timeout":1})])
                    received=b""
                    while True:
                        part=server.recv(1024)
                        if not part: break
                        received+=part
                    self.assertEqual(received,b"VER 1 MSNP9 CVR0\r\n")

    def test_private_dns_and_tls_errors_never_contact_untrusted_hosts(self):
        def fail(*a,**kw):
            self.fail("Unexpected connection")
        def tls(*a):
            raise ssl.SSLCertVerificationError("synthetic-private-information")
        for addresses in (["127.0.0.1"],["192.168.1.1",IP],["169.254.169.254"],["0.0.0.0"]):
            self.assertEqual(check_crosstalk(_request=tls,_resolve_host=lambda:addresses,_connect=fail),
                             Preflight("tls_error","unapproved_address"))
        def dns():
            raise socket.gaierror("synthetic-private-information")
        self.assertEqual(check_crosstalk(_request=tls,_resolve_host=dns,_connect=fail),
                         Preflight("tls_error","dns_error"))

    def test_independent_checks_one_attempt_only(self):
        calls=[]
        def request(timeout):
            calls.append("nexus")
            raise TimeoutError("synthetic message")
        def connect(profile,destination,**kw):
            calls.append("dispatch")
            raise OSError("synthetic message")
        result=check_crosstalk(_request=request,_resolve_host=lambda:[IP],_connect=connect)
        self.assertEqual(result,Preflight("network_error","network_error"))
        self.assertEqual(calls,["nexus","dispatch"])

    def test_cli_no_config_no_login_and_safe_status(self):
        for result,code in ((Preflight("matched","msnp9_supported"),0),
                            (Preflight("endpoint_mismatch","msnp9_supported"),1)):
            with patch("msn_console.check_crosstalk",return_value=result) as check, \
                    patch("msn_console.load_config") as config,patch("msn_console.run_console") as run, \
                    redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--preflight-crosstalk"]),code)
                check.assert_called_once_with()
                config.assert_not_called()
                run.assert_not_called()
                self.assertIn("Authentication and service permission: not tested",out.getvalue())
        with patch("msn_console.check_crosstalk") as check,redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["--preflight-crosstalk","--config","any.json"])
            check.assert_not_called()
