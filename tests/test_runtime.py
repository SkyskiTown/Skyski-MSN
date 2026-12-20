import tempfile
import threading
import time
import unittest
from pathlib import Path
from skyski_msn.core import Router
from skyski_msn.msnp import WireError
from skyski_msn.runtime import Runtime
from skyski_msn.telegram import TelegramFailure


class BotFixture:
    id=123
    def __init__(self,fail=False):
        self.fail=fail
        self.calls=[]
    def preflight(self,groups):
        self.calls.append(tuple(groups))
        if self.fail:
            raise TelegramFailure("telegram_not_plain_group")
    def updates(self,offset,timeout):
        time.sleep(0.01)
        return []
    def send(self,chat,body):
        raise AssertionError("nothing queued")


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.router=Router(Path(self.tmp.name)/"data.sqlite")
        self.addCleanup(self.router.close)
        self.router.save_room("main","Main",-100)

    def test_no_crosstalk_login_before_group_validation(self):
        runtime=Runtime(self.router,BotFixture(fail=True),lambda:self.fail("no login"),"secret")
        self.addCleanup(runtime.stop)
        with self.assertRaisesRegex(TelegramFailure,"telegram_not_plain_group"):
            runtime.start()
        self.assertEqual(runtime.status()["crosstalk"],"not_connected")

    def test_supervisor_reopens_failed_session_and_stops_cleanly(self):
        created=[]
        reconnected=threading.Event()
        class Driver:
            def __init__(self):
                self.index=len(created)
                self.closed=False
                created.append(self)
            def login(self,password):
                self.password_received=(password=="fixture")
                if self.index==1:
                    reconnected.set()
            def poll(self):
                if self.index==0:
                    raise WireError("peer_closed")
                time.sleep(0.01)
            def send_private(self,peer,body):
                raise AssertionError("nothing queued")
            def close(self):
                self.closed=True
        runtime=Runtime(self.router,BotFixture(),Driver,"fixture",initial_delay=0.05)
        self.addCleanup(runtime.stop)
        runtime.start()
        self.assertTrue(reconnected.wait(3))
        runtime.stop()
        self.assertEqual(len(created),2)
        self.assertTrue(all(d.closed and d.password_received for d in created))
        self.assertEqual(runtime.status(),{"crosstalk":"not_connected","telegram":"not_connected"})
        self.assertTrue(any(x["kind"]=="msn_session_failed" for x in self.router.status()["faults"]))

    def test_rejected_password_pauses_instead_of_retrying(self):
        attempts=[]
        class Driver:
            def login(self,password):
                attempts.append(True)
                raise WireError("passport_login_rejected")
            def close(self):
                pass
        runtime=Runtime(self.router,BotFixture(),Driver,"fixture",initial_delay=0.05)
        self.addCleanup(runtime.stop)
        runtime.start()
        deadline=time.monotonic()+2
        while runtime.status()["crosstalk"]!="review_required" and time.monotonic()<deadline:
            time.sleep(0.01)
        self.assertEqual(runtime.status()["crosstalk"],"review_required")
        time.sleep(0.15)
        self.assertEqual(attempts,[True])
