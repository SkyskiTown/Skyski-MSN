"""Explicit live integration of the three dedicated MSN accounts and one test group.

Identify the group by a fresh, human-authored setup command and matching
plain-text marker from the same participant. Never print private Telegram
identifiers, message content, account names, tokens, or arbitrary exceptions.
No webhook mutation, offset acknowledgements or non-test messages.
"""
import os
import re
import tempfile
import time
import uuid
from pathlib import Path

from skyski_msn.core import Router
from skyski_msn.crosstalk import CrossTalkDriver
from skyski_msn.msnp import WireError
from skyski_msn.passport import Passport
from skyski_msn.telegram import TelegramBot, TelegramFailure, GroupAdapter, group_id, positive
from skyski_msn.transport import DeliveryNotAttempted
from tools.check_crosstalk_private import (AcceptanceError, credentials, require,
    TracedEndpoints, wait_for, transmit, history_has, queued_send, control)

BOT_USERNAME = "skyski_msn_bot"
PROBE = "/skyski_test"
MARKER = "Skyski-MSN 测试消息 ✅"


def locate_probe(updates, *, now):
    """Select exactly one recent test group; never accept a bot or topic."""
    candidates, messages = [], []
    for update in updates:
        m = update.get("message")
        if not isinstance(m, dict):
            continue
        chat, sender = m.get("chat"), m.get("from")
        if not isinstance(chat, dict) or not isinstance(sender, dict):
            continue
        if (not group_id(chat.get("id")) or chat.get("type") not in ("group", "supergroup")
            or chat.get("is_forum") is True or m.get("is_topic_message") is True
            or "message_thread_id" in m or "sender_chat" in m or sender.get("is_bot") is not False
            or not positive(sender.get("id")) or type(m.get("date")) is not int
            or not 0 <= now - m["date"] <= 3600):
            continue
        text = m.get("text")
        if not isinstance(text, str):
            continue
        record = (chat["id"], sender["id"], m["date"], update)
        if text.lower() in (PROBE, PROBE + "@" + BOT_USERNAME):
            candidates.append(record)
        elif text == MARKER:
            messages.append(record)
    unique = {(c[0], c[1]) for c in candidates}
    require(len(unique) == 1, "test_group_not_uniquely_identified")
    chat, actor = next(iter(unique))
    first = min(c[2] for c in candidates)
    matches = [m[3] for m in messages if m[:2] == (chat, actor) and m[2] >= first]
    require(len(matches) == 1, "plain_text_marker_missing_or_ambiguous")
    return chat, matches[0]


class AcceptanceBot(TelegramBot):
    """Use real API calls, limiting the live adapter to the human test marker."""
    def __init__(self, token):
        super().__init__(token, int(token.split(":")[0]))
        self.selected = None
        self.expected_send = None
        self.confirmed_send = False

    def _call(self, method, params, timeout=15):
        # No accidental messages from the test to any other target.
        if method == "sendMessage":
            require(self.expected_send is not None and
                    (params.get("chat_id"), params.get("text")) == self.expected_send,
                    "unexpected_telegram_send")
        result = super()._call(method, params, timeout)
        if method == "getMe":
            require(isinstance(result, dict) and
                    str(result.get("username", "")).lower() == BOT_USERNAME,
                    "unexpected_telegram_bot")
        if method == "getChat" and isinstance(result, dict):
            # The explicitly created test group is expected to be private.
            require(not result.get("username") and not result.get("active_usernames"),
                    "test_group_must_be_private")
        if method == "sendMessage":
            require(isinstance(result, dict) and result.get("text") == params["text"],
                    "telegram_text_not_confirmed")
            self.confirmed_send = True
        return result

    def updates(self, offset, *, timeout=10):
        require(offset == 0, "test_must_not_acknowledge_updates")
        batch = super().updates(offset, timeout=timeout)
        if self.selected is None:
            return batch
        # Fetch again from real Bot API after MSN peers join. Never forward
        # unrequested messages or advance the upstream offset in this test.
        matches = [item for item in batch if item == self.selected]
        require(len(matches) == 1, "live_telegram_marker_no_longer_available")
        return matches


def run():
    stage = "setup"
    drivers, routers = [], []
    try:
        token = os.environ.get("SKYSKI_TELEGRAM_TOKEN", "")
        require(bool(token), "telegram_token_missing")
        bot = AcceptanceBot(token)
        stage = "telegram_bot"
        bot.preflight()
        print("PASS authenticated expected Telegram bot, no active webhook", flush=True)
        stage = "telegram_test_group"
        group, selected = locate_probe(bot.updates(0, timeout=0), now=int(time.time()))
        configured = os.environ.get("SKYSKI_TELEGRAM_GROUP_ID", "")
        if configured:
            require(re.fullmatch(r"-[0-9]{1,16}", configured) is not None
                    and int(configured) == group, "configured_test_group_mismatch")
        bot.preflight([group])
        event = bot.parse(selected)
        require(event is not None and event.text == MARKER, "telegram_marker_parse_failed")
        print("PASS private non-topic group, membership, group-message visibility, live human marker", flush=True)

        accounts = credentials()
        with tempfile.TemporaryDirectory(prefix="skyski-tg-live-") as directory:
            try:
                for i, (account, password) in enumerate(accounts):
                    stage = f"msn_login_{i+1}"
                    router = Router(Path(directory) / f"state_{i}.sqlite")
                    routers.append(router)
                    driver = CrossTalkDriver(router, account, TracedEndpoints(), Passport("xyz"))
                    drivers.append(driver)
                    driver.login(password)
                robot, *peers = drivers
                known = {a for a, _ in accounts}
                require(all(not any(row.eligible and row.peer not in known for row in d.ns.contacts.values())
                            for d in drivers), "non_test_contact_present")
                pairs = [(robot, p) for p in peers] + [(p, robot) for p in peers]
                require(all(d.ns.contacts.get(p.ns.account) and d.ns.contacts[p.ns.account].eligible
                            for d, p in pairs), "test_contacts_not_eligible")
                wait_for(drivers, lambda: all(d.ns.contacts[p.ns.account].online for d,p in pairs),
                         "online_presence_missing")
                print("PASS three CrossTalk accounts with mutually eligible online contacts", flush=True)

                stage = "join_real_group_room"
                robot.router.save_room("telegram-test", "Private Telegram acceptance group", group)
                for peer in peers:
                    control(drivers, robot, peer, "/join telegram-test", "Joined telegram-test.")
                print("PASS both MSN contacts joined mapped real group", flush=True)

                stage = "telegram_to_msn"
                adapter = GroupAdapter(bot, robot.router)
                bot.selected = selected
                require(adapter.poll_once(timeout=0) == 1, "live_telegram_route_failed")
                records = robot.router.admin_history("room", "telegram-test")
                require(len(records) == 1 and records[0]["body"] == MARKER
                        and records[0]["source"] == "telegram", "telegram_history_mismatch")
                # The router currently uses the source.upper() presentation.
                expected = f"[TELEGRAM] {records[0]['name']}: {MARKER}"
                for peer in peers:
                    queued_send(drivers, robot, peer,
                                lambda body, peer=peer: history_has(peer, robot.ns.account, body), expected)
                require(robot.router.claim("msn") is None and robot.router.claim("telegram") is None,
                        "telegram_message_echo_or_unexpected_delivery")
                print("PASS Telegram human message -> both CrossTalk contacts; exact text and ACK", flush=True)

                stage = "msn_to_telegram"
                # The group ID is shared only in the user's confirmed private
                # test group so they can configure a future explicit room.
                message = f"Skyski-MSN 联机验收 ✅ 中文 English 😀\n测试群组 ID: {group}\n{uuid.uuid4().hex}"
                transmit(drivers, peers[0], robot, message,
                         lambda: any(x["body"] == message for x in
                                     robot.router.admin_history("room", "telegram-test")))
                row = robot.router.admin_history("room", "telegram-test")[-1]
                outgoing = f"[MSN] {row['name']}: {message}"
                bot.expected_send = (group, outgoing)
                before = robot.router.status()["deliveries"].get("sent", 0)
                require(adapter.send_one(), "telegram_delivery_missing")
                require(bot.confirmed_send and robot.router.status()["deliveries"].get("sent", 0) == before+1,
                        "telegram_delivery_not_confirmed")
                queued_send(drivers, robot, peers[1],
                            lambda body: history_has(peers[1], robot.ns.account, body), outgoing)
                require(robot.router.claim("msn") is None and robot.router.claim("telegram") is None,
                        "unexpected_msn_message_echo_or_delivery")
                print("PASS MSN -> real Telegram group (API confirms exact text and target), plus other MSN peer", flush=True)

                stage = "leave_room"
                for peer in peers:
                    control(drivers, robot, peer, "/leave", "Left telegram-test.")
                print("PASS live /leave; test membership cleared from temporary router", flush=True)
                print("PASS bidirectional live group bridge; only the specified marker relayed", flush=True)
                return 0
            finally:
                for driver in drivers:
                    driver.close()
                for router in routers:
                    router.close()
    except Exception as exc:
        reason = str(exc)
        if (not isinstance(exc, (AcceptanceError, TelegramFailure, WireError, DeliveryNotAttempted))
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,90}", reason)):
            reason = type(exc).__name__
        print(f"FAIL {stage}: {reason}", flush=True)
        for i, driver in enumerate(drivers):
            print(f"Protocol shape account {i+1}: " + " ".join(driver.ns.endpoints.trace), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
