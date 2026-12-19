import unittest
from passport_twn import PassportTicketProvider, TicketError, parse_ticket
from msnp_connect import authenticate
from msnp_login import ServerProfile
from msnp_wire import Frame,ProtocolError

CH="lc=1033,id=507,ru=http%3A%2F%2Fmessenger.msn.com"
HOST="login.example.invalid"
URL="https://"+HOST+"/login2.srf"
OK="Passport1.4 da-status=success,from-PP='t=fake&p=example'"

class PassportTests(unittest.TestCase):
    def test_ticket_and_escaped_credentials(self):
        calls=[]
        def request(host,path,auth,timeout):
            calls.append((host,path,auth))
            return 200,[OK]
        p=PassportTicketProvider(URL,approved_host=HOST,request=request)
        self.assertEqual(p.get_ticket("bot@example.invalid","a,b=c &\r\n",CH),"t=fake&p=example")
        self.assertIn("pwd=a%2Cb%3Dc%20%26%0D%0A,",calls[0][2])
        self.assertEqual(calls[0][:2],(HOST,"/login2.srf"))
    def test_reject_challenge_injection(self):
        def fail(*a):
            self.fail("Network must not be called")
        p=PassportTicketProvider(URL,approved_host=HOST,request=fail)
        for challenge in (CH+",pwd=bad",CH+",id=9",CH+"\r\nX-Test: 1","lc=1"):
            with self.assertRaises(TicketError):
                p.get_ticket("bot@example.invalid","password",challenge)
    def test_redirect_and_host_rejected(self):
        for url in ("http://"+HOST+"/login","https://"+HOST+"@evil.invalid/login","https://evil.invalid/login",URL+"?redirect=evil"):
            with self.assertRaises(ValueError):
                PassportTicketProvider(url,approved_host=HOST)
        p=PassportTicketProvider(URL,approved_host=HOST,request=lambda *a:(302,[]))
        with self.assertRaises(TicketError):
            p.get_ticket("bot@example.invalid","password",CH)
    def test_bad_ticket(self):
        for header in ("", "Passport1.4 da-status=failed,from-PP='t=x'",OK+",from-PP='t=y'","Passport1.4 da-status=success,from-PP='bad token'"):
            with self.assertRaises(TicketError):
                parse_ticket(header)
    def test_auth_failure_categories_are_fixed_and_distinct(self):
        import ssl
        for status,headers,reason in ((401,[],"authentication_failed"),(503,[],"server_unavailable"),
                                      (429,[],"server_rate_limited"),(302,[],"auth_redirect_blocked"),
                                      (200,[],"auth_response_invalid"),(200,["invalid"],"auth_response_invalid")):
            p=PassportTicketProvider(URL,approved_host=HOST,request=lambda *a:(status,headers))
            with self.assertRaises(TicketError) as ctx:
                p.get_ticket("bot@example.invalid","synthetic",CH)
            self.assertEqual(ctx.exception.reason,reason)
        for exc,reason in ((ssl.SSLCertVerificationError("secret"),"auth_tls_error"),
                           (TimeoutError("secret"),"auth_network_error")):
            def fail(*a):
                raise exc
            p=PassportTicketProvider(URL,approved_host=HOST,request=fail)
            with self.assertRaises(TicketError) as ctx:
                p.get_ticket("bot@example.invalid","synthetic",CH)
            self.assertEqual(ctx.exception.reason,reason)
            self.assertNotIn("secret",str(ctx.exception))

    def test_error_does_not_leak_password(self):
        def fail(*a):
            raise RuntimeError("secret-password")
        p=PassportTicketProvider(URL,approved_host=HOST,request=fail)
        with self.assertRaises(TicketError) as e:
            p.get_ticket("bot@example.invalid","secret-password",CH)
        self.assertNotIn("secret-password",str(e.exception))

class ConnectTests(unittest.TestCase):
    def test_offline_login_and_cleanup(self):
        account="bot@example.invalid"
        profile=ServerProfile("test",frozenset({"ns.example.invalid"}))
        p=PassportTicketProvider(URL,approved_host=HOST,request=lambda *a:(200,[OK]))
        class Connection:
            def __init__(self,final):
                self.frames=iter([Frame("VER",("1","MSNP8","CVR0")),Frame("CVR",("2","1","1","1","url","url")),Frame("USR",("3","TWN","S",CH)),final])
                self.closed=False
                self.sent=[]
            def send(self,data):
                self.sent.append(data)
            def receive(self):
                return next(self.frames)
            def close(self):
                self.closed=True
        good=Connection(Frame("USR",("4","OK",account,"Bot")))
        self.assertIs(authenticate(profile,"ns.example.invalid:1863",account,"fake",p,allow_legacy_tcp=True,connect=lambda *a,**k:good),good)
        self.assertIn(b"USR 4 TWN S t=fake&p=example\r\n",good.sent)
        from msnp_login import LoginRejected
        for server_code,reason in (("911","authentication_failed"),("926","account_verification_required"),
                                   ("511","account_suspended"),("917","account_domain_rejected"),
                                   ("929","client_update_required"),("800","server_rate_limited"),
                                   ("999","login_rejected")):
            bad=Connection(Frame(server_code,("4","synthetic-sensitive-text")))
            with self.assertRaises(LoginRejected) as ctx:
                authenticate(profile,"ns.example.invalid:1863",account,"fake",p,allow_legacy_tcp=True,connect=lambda *a,**k:bad)
            self.assertEqual(ctx.exception.reason,reason)
            self.assertNotIn("synthetic-sensitive-text",str(ctx.exception))
            self.assertTrue(bad.closed)
        bad=Connection(Frame("911",("999",)))
        with self.assertRaises(ProtocolError) as ctx:
            authenticate(profile,"ns.example.invalid:1863",account,"fake",p,allow_legacy_tcp=True,connect=lambda *a,**k:bad)
        self.assertNotIsInstance(ctx.exception,LoginRejected)
        self.assertTrue(bad.closed)

if __name__=="__main__":
    unittest.main()
