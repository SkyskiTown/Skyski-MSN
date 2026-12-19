"""One MSN runtime with independently managed Email and Telegram adapters.

No MSN login occurs at startup. Optional adapters require explicit local
configuration. No public management or MSN server listener is created.
"""
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Lock, Thread
import os
import time

from client_config import ClientConfig, MAX_CONFIG_BYTES, _pairs, _no_constant
from client_runtime import ClientRuntime, RuntimeOperationError
from email_adapter import EmailAPI, EmailServer, EmailDispatcher
from telegram_bot import TelegramBot, TelegramError, positive_id
from telegram_bridge import Binding, TelegramBridge, TelegramCursorReview
from identity_book import IdentityBook, BindingDenied
import json


@dataclass(frozen=True)
class TelegramConfig:
    bot_id: int
    bindings: tuple[Binding,...]

    def __post_init__(self):
        if not positive_id(self.bot_id) or not isinstance(self.bindings,tuple) or len(self.bindings)>100:
            raise ValueError("Invalid Telegram configuration")
        if any(not isinstance(b,Binding) or b.user_id==self.bot_id for b in self.bindings):
            raise ValueError("Invalid Telegram binding")
        if len({b.user_id for b in self.bindings})!=len(self.bindings) or len({b.destination for b in self.bindings})!=len(self.bindings):
            raise ValueError("Ambiguous Telegram binding")


def load_telegram_config(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_CONFIG_BYTES+1)
    if len(raw)>MAX_CONFIG_BYTES:
        raise ValueError("Telegram config is too large")
    try:
        obj = json.loads(raw.decode("utf-8-sig"),object_pairs_hook=_pairs,parse_constant=_no_constant)
        if not isinstance(obj,dict) or set(obj)!={"bot_id","bindings"} or not isinstance(obj["bindings"],list) or len(obj["bindings"])>100:
            raise ValueError()
        bindings = []
        for b in obj["bindings"]:
            if not isinstance(b,dict) or set(b)!={"user_id","provider","account","peer","receive"}:
                raise ValueError()
            bindings.append(Binding(**b))
        return TelegramConfig(obj["bot_id"],tuple(bindings))
    except (UnicodeError,ValueError,TypeError,RecursionError):
        raise ValueError("Invalid Telegram configuration") from None


def private_directory(path):
    folder = Path(path).expanduser().resolve()
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not folder.is_dir() or (os.name!="nt" and folder.stat().st_mode & 0o077):
        raise PermissionError("State directory must be private (0700 or Windows ACL)")
    return folder


class UnifiedHost:
    """Trusted in-process supervisor; start/close from one controlling thread.

    Adapters run independently so a slow Telegram HTTPS response cannot stop
    MSNP polling or Email. The runtime owns all MSN sends and the outbox.
    Telegram transient failures enter interruptible backoff; permanent
    failures stop the relevant adapter and are observable.
    """
    def __init__(self,config,state_dir,*,email_keys=None,email_port=8765,
                 telegram=None,telegram_token=None,_runtime_factory=ClientRuntime,
                 _bot_factory=TelegramBot):
        if not isinstance(config,ClientConfig):
            raise ValueError("Validated MSN config required")
        self.config = config
        self.folder = private_directory(state_dir)
        self.runtime = _runtime_factory(config.primary,config.backup,outbox_path=self.folder/"outbox.sqlite",outbound_policy=config.outbound_policy)
        self.identities = None
        self.telegram = telegram
        self.bot = None
        if telegram is not None:
            if not isinstance(telegram,TelegramConfig):
                raise ValueError("Validated Telegram config required")
            accounts = {a.profile.provider:a for a in (config.primary,config.backup) if a}
            for b in telegram.bindings:
                a = accounts.get(b.provider)
                if a is None or a.account!=b.account or b.peer not in a.allowed_peers:
                    raise ValueError("Telegram binding must match an explicitly allowed MSN contact")
            self.bot = _bot_factory(telegram_token,telegram.bot_id)
        elif telegram_token is not None:
            raise ValueError("Telegram config required for bot token")
        self._email_keys = email_keys
        self._email_port = email_port
        self._email_server = None
        self._http_thread = None
        self._workers = []
        self._stop = Event()
        self._lock = Lock()
        self._lifecycle = Lock()
        self._telegram_worker = None
        self._telegram_error = None
        self._status = {"email":"disabled" if email_keys is None else "configured",
                        "telegram":"disabled" if telegram is None else "configured"}
        self._started = False
        self._closed = False

    @property
    def email_address(self):
        return self._email_server.server_address if self._email_server is not None else None

    def adapter_status(self):
        with self._lock:
            return dict(self._status)

    def _state(self,name,state):
        with self._lock:
            self._status[name] = state

    def telegram_diagnostic(self):
        # No transport descriptions, webhook URLs, credentials, or bodies.
        with self._lifecycle:
            with self._lock:
                return {"reason":self._telegram_error,
                        "retryable":self._telegram_can_restart()}

    def _telegram_can_restart(self):
        return (self._started and not self._closed and self.telegram is not None
                and self._status["telegram"] in ("failed","cursor_review")
                and self._telegram_worker is not None and not self._telegram_worker.is_alive())

    def retry_telegram(self):
        """Explicit owner-only retry of a stopped adapter, never of a send."""
        with self._lifecycle:
            with self._lock:
                if not self._telegram_can_restart():
                    raise RuntimeOperationError("conflict")
                self._telegram_error = None
                self._status["telegram"] = "starting"
            self._workers.remove(self._telegram_worker)
            self._telegram_worker = self._worker("telegram",self._telegram_loop)

    def _email_ok(self):
        return not self._stop.is_set() and self.adapter_status()["email"]=="running"

    def _worker(self,name,fn):
        # A worker must be joined before its runtime is stopped. No traceback
        # containing untrusted credentials or personal message bodies.
        def run():
            try:
                fn()
            except TelegramCursorReview:
                with self._lock:
                    self._telegram_error = "cursor_review"
                    self._status[name] = "cursor_review"
            except TelegramError as exc:
                with self._lock:
                    if name == "telegram":
                        self._telegram_error = exc.reason
                    self._status[name] = "failed"
            except Exception:
                with self._lock:
                    if name == "telegram":
                        self._telegram_error = "local_failure"
                    self._status[name] = "failed"
            finally:
                if self.adapter_status()[name] not in ("failed","cursor_review"):
                    self._state(name,"stopped")
        t = Thread(target=run,name="Skyski-"+name,daemon=False)
        self._workers.append(t)
        t.start()
        return t

    def _email_loop(self):
        dispatcher = EmailDispatcher(self.runtime)
        self._state("email","running")
        while not self._stop.is_set():
            dispatcher.cycle(self._stop)
            self._stop.wait(0.25)

    def _telegram_loop(self):
        self._state("telegram","starting")
        with closing(TelegramBridge(self.runtime,self.bot,self.folder/"telegram.sqlite",self.telegram.bindings,
                                    identity_book=self.identities)) as bridge:
            bridge.run(self._stop,on_state=lambda state:self._state("telegram",state))

    def start(self):
        if self._started or self._closed:
            raise RuntimeError("Host cannot be started twice")
        self._started = True
        try:
            try:
                self.identities = IdentityBook(self.folder/"identities.sqlite")
            except BindingDenied:
                raise RuntimeOperationError("identity_unavailable") from None
            self.runtime.attach_identity_book(self.identities,
                telegram_bot_id=self.telegram.bot_id if self.telegram else None,
                telegram_bindings=tuple((b.actor(self.telegram.bot_id),*b.destination)
                                        for b in self.telegram.bindings) if self.telegram else ())
            if self._email_keys is not None:
                api = EmailAPI(self.runtime,self.config,*self._email_keys,can_send=self._email_ok)
                self._email_server = EmailServer(api,self._email_port)
            self.runtime.start()
            deadline = time.monotonic()+5
            while self.runtime.snapshot().state=="starting" and time.monotonic()<deadline:
                time.sleep(0.025)
            if self.runtime.snapshot().state!="offline":
                raise RuntimeOperationError("runtime_start_failed")
            if self.telegram is not None:
                # Remove any stale binding grants before worker may dispatch.
                self.runtime.configure_telegram_bindings(
                    tuple((b.actor(self.telegram.bot_id),*b.destination) for b in self.telegram.bindings)).result(5)
            # Capture configured private receives even if Telegram is temporarily
            # unavailable at adapter startup. Disabling Telegram clears pending text.
            self.runtime.configure_telegram_receivers(
                self.telegram.bot_id if self.telegram else None,
                tuple((b.actor(self.telegram.bot_id),*b.destination)
                      for b in self.telegram.bindings if b.receive) if self.telegram else ()).result(5)
            if self._email_server is not None:
                self._worker("email",self._email_loop)
                self._http_thread = Thread(target=self._email_server.serve_forever,
                                           kwargs={"poll_interval":0.1},name="Skyski-Email-HTTP",daemon=False)
                self._http_thread.start()
            if self.telegram is not None:
                self._telegram_worker = self._worker("telegram",self._telegram_loop)
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        with self._lifecycle:
            if self._closed:
                return
            self._closed = True
            self._stop.set()
        # Close the private gateway before draining workers. Already accepted
        # work may finish; unknown network delivery is never retried.
        if self._email_server is not None:
            if self._http_thread is not None and self._http_thread.is_alive():
                self._email_server.shutdown()
                self._http_thread.join()
            self._email_server.server_close()
        for worker in self._workers:
            if worker.ident is not None:
                worker.join()
        try:
            self.runtime.shutdown(timeout=None)
        finally:
            if self.identities is not None:
                self.identities.close()
                self.identities = None

    def __enter__(self):
        return self.start()

    def __exit__(self,*_):
        self.close()
