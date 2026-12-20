"""Explicit live MSN offline/replay/reconnect acceptance, no Telegram API.

Only three dedicated CrossTalk accounts, temporary SQLite databases, synthetic
room and messages. Never print passwords, addresses or actual chat bodies.
"""
import socket
import tempfile
import threading
import time
import uuid
from pathlib import Path

from skyski_msn.core import Router
from skyski_msn.crosstalk import CrossTalkDriver
from skyski_msn.msnp import WireError
from skyski_msn.passport import Passport
from skyski_msn.runtime import Runtime
from skyski_msn.transport import DeliveryNotAttempted
from tools.check_crosstalk_private import (AcceptanceError, credentials, require,
    TracedEndpoints, wait_for, transmit, history_has, queued_send, control)

ROOM = "offline-test"
SYNTHETIC_GROUP = -10001


def presence(driver, peer, online):
    row = driver.ns.contacts.get(peer.ns.account)
    local = next((r for r in driver.router.contacts() if r["address"] == peer.ns.account), None)
    return bool(row and row.eligible and row.online is online and local
                and bool(local["online"]) is online)


def entries(router, peer):
    """Read actual outbox rows, including expired bodies via retained history."""
    with router.lock:
        return [(r["body"], r["state"]) for r in router.db.execute(
            """SELECT m.body,o.state FROM outbox o JOIN messages m ON m.id=o.message
               WHERE o.platform='msn' AND o.target=? AND o.room=? ORDER BY o.id""",
            (peer.ns.account, ROOM))]


def send_room(drivers, robot, sender, body):
    transmit(drivers, sender, robot, body,
             lambda: any(x["body"] == body for x in robot.router.admin_history("room", ROOM)))


def receive_replay(drivers, robot, peer, body):
    row = next(r for r in robot.router.admin_history("room", ROOM) if r["body"] == body)
    rendered = f"[MSN] {row['name']}: {body}"
    queued_send(drivers, robot, peer,
                lambda actual: history_has(peer, robot.ns.account, actual), rendered)
    return rendered


def all_present(robot, peers):
    return all(presence(robot, peer, True) and presence(peer, robot, True) for peer in peers)


def make_driver(router, account):
    return CrossTalkDriver(router, account, TracedEndpoints(), Passport("xyz"))


def run():
    stage = "setup"
    drivers, routers = [], []
    runtime = None
    try:
        accounts = credentials()
        with tempfile.TemporaryDirectory(prefix="skyski-recovery-") as directory:
            try:
                for i, (account, password) in enumerate(accounts):
                    stage = f"login_{i+1}"
                    router = Router(Path(directory) / f"state_{i}.sqlite")
                    routers.append(router)
                    driver = make_driver(router, account)
                    drivers.append(driver)
                    driver.login(password)
                robot, sender, recipient = drivers
                peers = [sender, recipient]
                known = {a for a, _ in accounts}
                require(all(not any(row.eligible and row.peer not in known for row in d.ns.contacts.values())
                            for d in drivers), "non_test_contact_present")
                wait_for(drivers, lambda: all_present(robot, peers), "initial_presence_missing")
                print("PASS three real CrossTalk accounts online", flush=True)
                robot.router.save_room(ROOM, "Synthetic recovery room", SYNTHETIC_GROUP,
                                       replay_seconds=180, replay_limit=2)
                for peer in peers:
                    control(drivers, robot, peer, "/join " + ROOM, "Joined " + ROOM + ".")
                stage = "recipient_disconnect"
                recipient.close()
                online = [robot, sender]
                wait_for(online, lambda: presence(robot, recipient, False),
                         "offline_presence_not_observed", seconds=35)
                print("PASS actual recipient disconnect -> robot and DB offline state", flush=True)

                stage = "bounded_offline_queue"
                nonce = uuid.uuid4().hex
                bodies = [f"Skyski offline {i} 中文 😀 {nonce}" for i in range(3)]
                for body in bodies:
                    send_room(online, robot, sender, body)
                require(entries(robot.router, recipient) == [(bodies[0], "expired"),
                        (bodies[1], "pending"), (bodies[2], "pending")], "offline_queue_bound_failed")
                require(robot.router.claim("msn") is None, "offline_recipient_claimed")
                # Only a repeated known event ID is simulated here; the first
                # event was received through an actual CrossTalk session.
                event_id = robot.prefix + ":" + str(robot.counter)
                require(robot.router.receive_msn(event_id, sender.ns.account, bodies[2]) == "duplicate",
                        "duplicate_event_not_detected")
                require(len(robot.router.admin_history("room", ROOM)) == 3 and
                        len(entries(robot.router, recipient)) == 3, "duplicate_created_delivery")
                print("PASS real offline queue retained newest two of three; older chat retained; stable-ID duplicate rejected", flush=True)

                stage = "restart_persistent_queue"
                old_robot = robot
                robot_account, robot_password = accounts[0]
                robot_path = robot.router.path
                robot.close()
                wait_for([sender], lambda: presence(sender, old_robot, False),
                         "robot_offline_not_observed", seconds=35)
                robot.router.close()
                router = Router(robot_path)
                routers[0] = router
                robot = make_driver(router, robot_account)
                drivers[0] = robot
                robot.login(robot_password)
                require(entries(router, recipient) == [(bodies[0], "expired"),
                        (bodies[1], "pending"), (bodies[2], "pending")], "reopened_queue_mismatch")
                require(presence(robot, recipient, False), "offline_state_lost_after_restart")
                require(any(r["address"] == recipient.ns.account and r["room"] == ROOM
                            for r in router.contacts()), "membership_lost_after_restart")
                print("PASS real robot disconnect/re-login and SQLite close/reopen retained queue and membership", flush=True)

                stage = "recipient_relogin_replay"
                recipient.login(accounts[2][1])
                wait_for(drivers, lambda: all_present(robot, peers), "recipient_relogin_presence_missing")
                rendered = [receive_replay(drivers, robot, recipient, body) for body in bodies[1:]]
                require(robot.router.claim("msn") is None, "unexpected_extra_replay")
                received = [x["body"] for x in recipient.router.admin_history("private", robot.ns.account)]
                require(all(received.count(body) == 1 for body in rendered) and
                        not any(bodies[0] in body for body in received), "replay_duplicate_or_old_message")
                require(entries(router, recipient) == [(bodies[0], "expired"),
                        (bodies[1], "sent"), (bodies[2], "sent")], "replay_delivery_state_mismatch")
                print("PASS recipient really rejoined online; two queued messages received exactly once and in order", flush=True)

                stage = "offline_time_limit"
                router.save_room(ROOM, "Synthetic recovery room", SYNTHETIC_GROUP,
                                 replay_seconds=5, replay_limit=5)
                recipient.close()
                online = [robot,sender]
                wait_for(online, lambda: presence(robot, recipient, False),
                         "second_offline_presence_missing", seconds=35)
                expiring = f"Skyski expiring 中文 😀 {nonce}"
                send_room(online, robot, sender, expiring)
                require(entries(router, recipient)[-1] == (expiring, "pending"), "expiry_queue_missing")
                until = time.monotonic() + 6
                while time.monotonic() < until:
                    for driver in online:
                        driver.poll()
                require(router.claim("msn") is None and entries(router, recipient)[-1] ==
                        (expiring, "expired"), "replay_time_limit_failed")
                recipient.login(accounts[2][1])
                wait_for(drivers, lambda: all_present(robot, peers), "second_relogin_presence_missing")
                require(router.claim("msn") is None and
                        not any(expiring in x["body"] for x in recipient.router.admin_history("private",robot.ns.account)),
                        "expired_message_delivered")
                require(any(x["body"] == expiring for x in router.admin_history("room",ROOM)),
                        "expired_history_lost")
                print("PASS real offline time-limit expiry (elapsed wall time); retained history, no late delivery", flush=True)

                stage = "leave_synthetic_room"
                for peer in peers:
                    control(drivers, robot, peer, "/leave", "Left " + ROOM + ".")
                robot.close()
                wait_for(peers, lambda: all(presence(p, robot, False) for p in peers),
                         "pre_supervisor_offline_missing", seconds=35)

                stage = "supervisor_recovery"
                created = []
                def factory():
                    driver = make_driver(router, robot_account)
                    created.append(driver)
                    return driver
                # Exercise exactly the production MSN supervisor loop, without
                # starting the Telegram worker or making a Telegram API call.
                runtime = Runtime(router, None, factory, robot_password, initial_delay=0.5)
                worker = threading.Thread(target=runtime._msn_loop, daemon=True)
                runtime._workers.append(worker)
                worker.start()
                wait_for(peers, lambda: len(created) == 1 and
                         runtime.status()["crosstalk"] == "connected" and
                         all(presence(p, created[0], True) for p in peers),
                         "supervisor_initial_login_missing", seconds=35)
                first = created[0]
                # Disrupt the actual socket during a real authenticated session.
                first.ns.wire.socket.shutdown(socket.SHUT_RDWR)
                wait_for(peers, lambda: len(created) >= 2 and
                         runtime.status()["crosstalk"] == "connected" and
                         all(presence(p, created[-1], True) for p in peers),
                         "supervisor_automatic_reconnect_missing", seconds=35)
                require(any(f["kind"] == "msn_session_failed" for f in router.status()["faults"]),
                        "supervisor_fault_not_recorded")
                text = f"Skyski recovered session 中文 😀 {nonce}"
                require(sender.send_private(robot_account, text) is True,"post_reconnect_message_no_ack")
                wait_for(peers, lambda: any(r["body"] == text and r["source"] == "msn"
                            for r in router.admin_history("private", sender.ns.account)),
                         "post_reconnect_message_not_received")
                runtime.stop()
                runtime = None
                print("PASS production MSN supervisor detected real socket shutdown, relogged automatically and received new text", flush=True)
                print("PASS recovery acceptance; no Telegram API accessed", flush=True)
                return 0
            finally:
                if runtime is not None:
                    runtime.stop()
                for driver in drivers:
                    try:
                        driver.close()
                    except Exception:
                        pass
                for router in routers:
                    router.close()
    except Exception as exc:
        reason = str(exc)
        if (not isinstance(exc, (AcceptanceError, WireError, DeliveryNotAttempted))
            or not reason.isascii() or not reason.replace("_","").isalnum()):
            reason = type(exc).__name__
        print(f"FAIL {stage}: {reason}", flush=True)
        for i, driver in enumerate(drivers):
            print(f"Protocol shape account {i+1}: " + " ".join(driver.ns.endpoints.trace), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
