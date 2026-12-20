"""Opt-in live acceptance test; never import or run from normal offline CI.

Use only dedicated accounts and ephemeral local databases. The only external
network is the real CrossTalk service. Synthetic room IDs never reach Telegram.
Never print accounts, passwords, tickets, message bodies or arbitrary exceptions.
"""
from concurrent.futures import ThreadPoolExecutor
from collections import deque
import os
import re
import tempfile
import time
import uuid
from pathlib import Path

from skyski_msn.core import Router, address
from skyski_msn.crosstalk import CrossTalkDriver, EndpointPolicy, EndpointRejected, Rejected
from skyski_msn.passport import Passport
from skyski_msn.msnp import WireError
from skyski_msn.transport import DeliveryNotAttempted

SECRET_PAIRS = (
    ("SKYSKI_CROSSTALK_ACCOUNT", "SKYSKI_CROSSTALK_PASSWORD"),
    ("SKYSKI_CROSSTALK_TEST_ACCOUNT", "SKYSKI_CROSSTALK_TEST_PASSWORD"),
    ("SKYSKI_CROSSTALK_TEST_ACCOUNT_2", "SKYSKI_CROSSTALK_TEST_PASSWORD_2"),
)


class AcceptanceError(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise AcceptanceError(reason)


def credentials():
    result = []
    for i, (account_key, password_key) in enumerate(SECRET_PAIRS, 1):
        account = os.environ.get(account_key, "")
        password = os.environ.get(password_key, "")
        require(bool(account and password), f"dedicated_secrets_missing_account_{i}")
        result.append((address(account), password))
    require(len({account for account, _ in result}) == len(result), "accounts_must_be_distinct")
    return result


class TracedEndpoints(EndpointPolicy):
    """Only record command names, arg counts and fixed error codes."""
    def __init__(self):
        super().__init__("xyz")
        self.trace = deque(maxlen=28)

    def open(self, endpoint, *, switchboard=False):
        try:
            wire = super().open(endpoint, switchboard=switchboard)
        except EndpointRejected as exc:
            # Public service redirect metadata only; never log unknown host strings.
            self.trace.append("endpoint:" + str(exc) + ":" + exc.public_port)
            raise
        read, send = wire.read, wire.send

        def read_safe(*args, **kwargs):
            frame = read(*args, **kwargs)
            detail = ""
            if frame.command in ("ADD", "REM") and len(frame.args) >= 2 and frame.args[1] in ("FL","AL","RL","BL","PL"):
                detail = ":" + frame.args[1]
            elif frame.command == "LST" and len(frame.args) >= 3 and re.fullmatch(r"[0-9]{1,2}",frame.args[2]):
                detail = ":flags=" + frame.args[2]
            self.trace.append("<<" + frame.command + "/" + str(len(frame.args)) + detail)
            return frame

        def send_safe(command, *args, **kwargs):
            detail = ":" + args[1] if command in ("ADD","REM") and len(args) >= 2 and args[1] in ("FL","AL","BL") else ""
            self.trace.append(">>" + command + "/" + str(len(args)) + detail)
            return send(command, *args, **kwargs)

        wire.read, wire.send = read_safe, send_safe
        return wire


def wait_for(drivers, predicate, reason, seconds=12):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return
        for driver in drivers:
            driver.poll()
    require(predicate(), reason)


def transmit(drivers, sender, recipient, body, predicate):
    """The sender may wait for RNG/ANS; keep peers' notification sockets pumped."""
    with ThreadPoolExecutor(max_workers=1) as worker:
        result = worker.submit(sender.send_private, recipient.ns.account, body)
        deadline = time.monotonic() + 24
        while not result.done() and time.monotonic() < deadline:
            for driver in drivers:
                if driver is not sender:
                    driver.poll()
        require(result.done(), "send_worker_timeout")
        require(result.result() is True, "message_not_acknowledged")
    wait_for(drivers, predicate, "receiver_did_not_record_message")


def history_has(driver, peer, text):
    return any(row["body"] == text and row["source"] == "msn" and row["actor"] == peer
               for row in driver.router.admin_history("private", peer))


def queued_send(drivers, sender, recipient, predicate, expected=None):
    task = sender.router.claim("msn")
    require(task is not None, "expected_msn_delivery_missing")
    # No delivery to an account other than the explicitly intended test peer.
    require(task.target == recipient.ns.account, "unexpected_msn_delivery_target")
    if expected is not None:
        require(task.body == expected, "unexpected_msn_delivery_body")
    try:
        transmit(drivers, sender, recipient, task.body, lambda: predicate(task.body))
    except BaseException:
        sender.router.finish(task.id, "unknown")
        raise
    sender.router.finish(task.id, "sent")


def pending_for(driver, peer):
    with driver.router.lock:
        return bool(driver.router.db.execute(
            "SELECT 1 FROM outbox WHERE platform='msn' AND target=? AND state='pending'",
            (peer.ns.account,)).fetchone())


def control(drivers, robot, peer, command, reply_prefix):
    # Receiver is the actual bot; observe command processing via its outbox,
    # then send the generated response on a real switchboard.
    before = peer.router.admin_history("private", robot.ns.account)
    transmit(drivers, peer, robot, command,
             lambda: pending_for(robot, peer))
    def received(text):
        require(text.startswith(reply_prefix), "unexpected_control_response")
        now = peer.router.admin_history("private", robot.ns.account)
        return bool(now and now[-1]["body"] == text and
                    (not before or now[-1]["id"] > before[-1]["id"]))
    queued_send(drivers, robot, peer, received)


def run():
    accounts = credentials()
    drivers, routers, endpoints = [], [], []
    stage = "initialize"
    try:
        with tempfile.TemporaryDirectory(prefix="skyski-live-") as directory:
            try:
                for i, (account, password) in enumerate(accounts):
                    stage = f"login_account_{i + 1}"
                    router = Router(Path(directory) / f"account_{i}.sqlite")
                    routers.append(router)
                    endpoint = TracedEndpoints()
                    endpoints.append(endpoint)
                    driver = CrossTalkDriver(router, account, endpoint, Passport("xyz"))
                    drivers.append(driver)
                    driver.login(password)
                    print(f"PASS login/account {i+1}; roster size={len(driver.ns.contacts)}", flush=True)

                # Abort rather than process ordinary contacts on a non-dedicated
                # account. Only robot <-> dedicated test peers are ever modified.
                known = {a for a, _ in accounts}
                for driver in drivers:
                    require(not any(row.eligible and row.peer not in known
                                    for row in driver.ns.contacts.values()), "non_test_contact_present")
                robot, *peers = drivers
                pairs = [(robot, p) for p in peers] + [(p, robot) for p in peers]
                for i, (driver, peer) in enumerate(pairs):
                    stage = f"mutual_contact_{i+1}"
                    target = peer.ns.account
                    row = driver.ns.contacts.get(target)
                    require(not row or not row.flags & 4, "test_contact_already_blocked")
                    for list_name, bit in (("FL", 1), ("AL", 2)):
                        stage = f"mutual_contact_{i+1}_{list_name}"
                        row = driver.ns.contacts.get(target)
                        if not row or not row.flags & bit:
                            # Historical FL ADD supports an explicit group. Use only
                            # the default group actually advertised by the server.
                            group = 0 if list_name == "FL" and 0 in driver.ns.groups else None
                            try:
                                driver.ns.modify_list("ADD", list_name, target, group=group)
                            except Rejected as exc:
                                if exc.code != "216":
                                    raise
                                # The earlier live run returned 216 even though FL/AL
                                # were persisted. Re-read the server snapshot once;
                                # never assume success or blindly retry the mutation.
                                driver.close()
                                driver.login(dict(accounts)[driver.ns.account])
                                row = driver.ns.contacts.get(target)
                                if not row or not row.flags & bit:
                                    raise
                                print(f"Verified persisted {list_name} after server 216", flush=True)
                        require(driver.ns.contacts[target].flags & bit, "list_ack_not_applied")
                    print(f"PASS contact pair direction {i+1}; AL and FL", flush=True)
                    for item in drivers:
                        item.poll()

                # Re-login once each to independently prove durable nonempty
                # server roster. Presence is subsequently obtained from real NS.
                stage = "persistent_roster"
                for driver in drivers:
                    driver.close()
                for driver, (_, password) in zip(drivers, accounts):
                    driver.login(password)
                for driver, peer in pairs:
                    row = driver.ns.contacts.get(peer.ns.account)
                    require(row and row.eligible and row.flags & 2, "persistent_contact_missing")
                print("PASS persistent nonempty roster", flush=True)
                stage = "online_presence"
                wait_for(drivers, lambda: all(d.ns.contacts[p.ns.account].online
                                              for d, p in pairs), "online_presence_missing")
                print("PASS real online presence", flush=True)

                nonce = uuid.uuid4().hex
                for i, peer in enumerate(peers):
                    stage = f"private_receive_{i+1}"
                    text = f"Skyski test {i+1} 中文 English 😀 {nonce}"
                    transmit(drivers, peer, robot, text,
                             lambda: history_has(robot, peer.ns.account, text))
                    print(f"PASS private contact {i+1} -> robot; ACK + exact received text", flush=True)
                    stage = f"private_reply_{i+1}"
                    reply = f"Skyski reply {i+1} 中文 English 🌈 {nonce}"
                    robot.router.admin_reply(peer.ns.account, reply)
                    queued_send(drivers, robot, peer,
                                lambda body: history_has(peer, robot.ns.account, body), reply)
                    print(f"PASS private robot -> contact {i+1}; ACK + exact received text", flush=True)

                # Real MSN control messages, but deliberately no Telegram adapter.
                robot.router.save_room("test-one", "Synthetic room one", -10001)
                robot.router.save_room("test-two", "Synthetic room two", -10002)
                stage = "room_controls"
                control(drivers, robot, peers[0], "/rooms", "Rooms:")
                for peer in peers:
                    control(drivers, robot, peer, "/join test-one", "Joined test-one.")
                print("PASS live /rooms and /join", flush=True)

                stage = "room_fanout"
                text = f"Skyski room 中文 English 🎉 {nonce}"
                transmit(drivers, peers[0], robot, text,
                         lambda: any(x["body"] == text for x in robot.router.admin_history("room", "test-one")))
                records = robot.router.admin_history("room", "test-one")
                rendered = f"[MSN] {records[-1]['name']}: {text}"
                tg = robot.router.claim("telegram")
                require(tg and tg.target == "-10001" and tg.body == rendered, "room_wrong_telegram_route")
                # A synthetic destination is NOT sent or marked as sent.
                robot.router.finish(tg.id, "rejected")
                if len(peers) == 2:
                    queued_send(drivers, robot, peers[1],
                                lambda body: history_has(peers[1], robot.ns.account, body), rendered)
                    require(robot.router.claim("msn") is None, "unexpected_sender_echo")
                    print("PASS live same-room MSN fanout; no sender echo; synthetic TG queue only", flush=True)
                    stage = "room_isolation"
                    control(drivers, robot, peers[1], "/switch test-two", "Joined test-two.")
                    isolated = f"Skyski isolated {nonce}"
                    transmit(drivers, peers[0], robot, isolated,
                             lambda: any(x["body"] == isolated for x in robot.router.admin_history("room", "test-one")))
                    require(robot.router.claim("msn") is None, "cross_room_delivery")
                    print("PASS room isolation; no MSN delivery to other room", flush=True)
                else:
                    require(robot.router.claim("msn") is None, "unexpected_sender_echo")
                    print("PASS synthetic TG queue and no sender echo; multi-contact fanout NOT TESTED", flush=True)
                stage = "room_leave"
                for i, peer in enumerate(peers):
                    control(drivers, robot, peer, "/leave", "Left test-one." if i == 0 else "Left test-two.")
                print("PASS live /leave", flush=True)
                print("Live acceptance completed; no Telegram API called.", flush=True)
                return 0
            finally:
                for driver in drivers:
                    driver.close()
                for router in routers:
                    router.close()
    except Exception as exc:
        # Only allow fixed, low-entropy program errors; never expose unknown
        # exception text (which can contain secrets, paths or peer identities).
        reason = str(exc)
        if (not isinstance(exc, (AcceptanceError, WireError, DeliveryNotAttempted))
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,90}", reason)):
            reason = type(exc).__name__
        print(f"FAIL {stage}: {reason}", flush=True)
        for i, endpoint in enumerate(endpoints):
            print(f"Protocol shape account {i+1}: " + " ".join(endpoint.trace), flush=True)
        return 1


if __name__ == "__main__":
    try:
        raise SystemExit(run())
    except AcceptanceError as exc:
        print("FAIL setup: " + str(exc), flush=True)
        raise SystemExit(1) from None
    except Exception:
        print("FAIL setup: invalid dedicated test configuration", flush=True)
        raise SystemExit(1) from None
