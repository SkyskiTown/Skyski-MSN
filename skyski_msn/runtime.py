"""Explicit opt-in supervised live bridge, separate from the offline UI.

No live service is started by importing the module or executing tests. The
two network workers own independent sockets and share the transactional router.
"""
from __future__ import annotations

import threading
from .core import RuleError
from .msnp import WireError
from .telegram import GroupAdapter, TelegramFailure
from .transport import DeliveryNotAttempted, MSNAdapter
from .pacing import PacedSender


class Runtime:
    def __init__(self,router,bot,driver_factory,password,*,initial_delay=5):
        self.router,self.bot=router,bot
        self.driver_factory,self._password=driver_factory,password
        if not 0.05<=initial_delay<=120:
            raise ValueError("invalid_reconnect_delay")
        self.initial_delay=initial_delay
        self.approved_groups=frozenset(r["chat"] for r in router.rooms() if r["enabled"])
        if not self.approved_groups:
            raise RuleError("configure_enabled_groups_before_live_run")
        self._stop=threading.Event()
        self._lock=threading.Lock()
        self._status={"crosstalk":"not_connected","telegram":"not_connected"}
        self._workers=[]

    def status(self):
        with self._lock:
            return dict(self._status)

    def _state(self,platform,value):
        with self._lock:
            self._status[platform]=value

    def _fault(self,platform,kind):
        self.router.transport_fault(platform+"_"+kind)

    def start(self):
        if self._workers or self._stop.is_set():
            raise RuleError("runtime_already_started")
        # Confirm the bot and every enabled destination BEFORE logging the
        # robot into CrossTalk. No Telegram updates are consumed in preflight.
        self.bot.preflight(sorted(self.approved_groups))
        self.router.cursor_plan(self.bot.id)
        for target in (self._msn_loop,self._telegram_loop):
            thread=threading.Thread(target=target,daemon=False)
            self._workers.append(thread)
            thread.start()

    def _msn_loop(self):
        delay=self.initial_delay
        while not self._stop.is_set():
            driver=None
            fatal=False
            try:
                self._state("crosstalk","connecting")
                driver=self.driver_factory()
                driver.login(self._password)
                self._state("crosstalk","connected")
                delay=self.initial_delay
                sender=PacedSender(MSNAdapter(self.router,driver))
                while not self._stop.is_set():
                    driver.poll()
                    if hasattr(driver,"process_contact_action"):
                        driver.process_contact_action()
                    try:
                        sender.step()
                    except DeliveryNotAttempted:
                        # Do not discard the known-unsent message, and do not
                        # repeatedly attempt it in a tight loop.
                        self._fault("msn","delivery_deferred")
                    self._stop.wait(0.03)
            except (WireError,RuleError) as exc:
                self._state("crosstalk","reconnecting")
                self._fault("msn","session_failed")
                # Authentication rejection or an untrusted endpoint requires
                # operator review; do not retry account credentials indefinitely.
                fatal=str(exc) in ("passport_login_rejected","passport_status_rejected","passport_untrusted_url",
                    "unsupported_notification_auth","notification_identity_mismatch",
                    "untrusted_legacy_ip","untrusted_legacy_port","untrusted_legacy_endpoint",
                    "crosstalk_server_rejected_911","crosstalk_server_rejected_923")
            except Exception:
                self._fault("msn","worker_failed")
                fatal=True
            finally:
                if driver is not None:
                    driver.close()
            if fatal:
                self._state("crosstalk","review_required")
                self._stop.wait()
                break
            if self._stop.wait(delay):
                break
            delay=min(delay*2,120)
        self._state("crosstalk","not_connected")

    def _telegram_loop(self):
        delay=self.initial_delay
        while not self._stop.is_set():
            try:
                self._state("telegram","connecting")
                self.bot.preflight(sorted(self.approved_groups))
                adapter=GroupAdapter(self.bot,self.router)
                sender=PacedSender(adapter)
                self._state("telegram","connected")
                delay=self.initial_delay
                while not self._stop.is_set():
                    adapter.poll_once(timeout=1)
                    sender.step()
                    self._stop.wait(0.05)
            except RuleError:
                # In particular a stale cursor must not consume uncertain updates.
                self._fault("telegram","operator_review")
                self._state("telegram","review_required")
                self._stop.wait()
                break
            except TelegramFailure as exc:
                self._fault("telegram",exc.reason.removeprefix("telegram_"))
                if exc.reason in ("telegram_auth","telegram_conflict","telegram_webhook_active",
                                  "telegram_not_plain_group","telegram_privacy_mode","telegram_not_member",
                                  "telegram_identity","telegram_group_not_preflighted"):
                    self._state("telegram","review_required")
                    self._stop.wait()
                    break
                self._state("telegram","reconnecting")
                if self._stop.wait(max(delay,exc.retry_after)):
                    break
                delay=min(delay*2,120)
            except Exception:
                self._fault("telegram","worker_failed")
                self._state("telegram","review_required")
                self._stop.wait()
                break
        self._state("telegram","not_connected")

    def stop(self):
        self._stop.set()
        for worker in self._workers:
            worker.join()
        self._password=None
