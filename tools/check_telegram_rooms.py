"""Opt-in actual two-group isolation acceptance with dedicated accounts only.

Never log bot credentials, private group IDs, real identities or chat text.
Read only exact recent user markers and send one synthetic message per group.
No update acknowledgement or ordinary traffic forwarding.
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
from tools.check_telegram_bridge import AcceptanceBot, BOT_USERNAME

MARK_A = "Skyski-MSN 房间 A 验收 ✅"
MARK_B = "Skyski-MSN 房间 B 验收 ✅"
PROBE_B = "/skyski_test_b"


def locate_rooms(updates, first, *, now):
    require(group_id(first), "first_group_id_invalid")
    allowed = []
    for item in updates:
        msg = item.get("message")
        if not isinstance(msg, dict):
            continue
        chat, actor = msg.get("chat"), msg.get("from")
        if not isinstance(chat, dict) or not isinstance(actor, dict):
            continue
        if (chat.get("type") not in ("group", "supergroup") or not group_id(chat.get("id"))
            or chat.get("is_forum") is True or msg.get("is_topic_message") is True
            or "message_thread_id" in msg or "sender_chat" in msg
            or actor.get("is_bot") is not False or not positive(actor.get("id"))
            or type(msg.get("date")) is not int or not 0 <= now-msg["date"] <= 3600
            or not isinstance(msg.get("text"), str)):
            continue
        allowed.append((chat["id"], actor["id"], msg["date"], msg["text"], item))
    markers_a = [x for x in allowed if x[0] == first and x[3] == MARK_A]
    require(len(markers_a) == 1, "first_group_marker_missing_or_ambiguous")
    actor = markers_a[0][1]
    probes_b = [x for x in allowed if x[0]!=first and x[1]==actor and
                x[3].lower() in (PROBE_B, PROBE_B+"@"+BOT_USERNAME)]
    groups_b = {x[0] for x in probes_b}
    require(len(groups_b) == 1, "second_group_probe_missing_or_ambiguous")
    second = next(iter(groups_b))
    last_probe = max(x[2] for x in probes_b)
    markers_b = [x for x in allowed if x[0]==second and x[1]==actor and
                 x[3]==MARK_B and x[2]>=last_probe]
    require(len(markers_b) == 1, "second_group_marker_missing_or_ambiguous")
    return second, sorted([markers_a[0][4],markers_b[0][4]],key=lambda x:x["update_id"])


class TwoRoomBot(AcceptanceBot):
    def updates(self, offset, *, timeout=10):
        require(offset==0, "test_must_not_acknowledge_updates")
        rows = TelegramBot.updates(self,offset,timeout=timeout)
        if self.selected is None:
            return rows
        selected = [row for row in rows if row in self.selected]
        require(selected == self.selected, "live_markers_no_longer_available")
        return selected


def run():
    stage = "setup"
    drivers, routers = [], []
    try:
        token = os.environ.get("SKYSKI_TELEGRAM_TOKEN","")
        raw_first = os.environ.get("SKYSKI_TELEGRAM_GROUP_ID","")
        require(bool(token), "telegram_token_missing")
        require(re.fullmatch(r"-[0-9]{1,16}",raw_first) is not None,"first_group_secret_missing_or_invalid")
        first=int(raw_first)
        bot=TwoRoomBot(token)
        stage="locate_two_groups"
        bot.preflight()
        second, selected=locate_rooms(bot.updates(0,timeout=0),first,now=int(time.time()))
        expected_second=os.environ.get("SKYSKI_TELEGRAM_GROUP_ID_2","")
        if expected_second:
            require(re.fullmatch(r"-[0-9]{1,16}",expected_second) is not None and
                    int(expected_second)==second,"second_group_secret_mismatch")
        bot.preflight([first,second])
        events=[bot.parse(x) for x in selected]
        require(all(events) and {e.chat:e.text for e in events}=={first:MARK_A,second:MARK_B},
                "live_group_marker_mismatch")
        print("PASS expected bot and two distinct private non-topic groups; both real human markers",flush=True)
        accounts=credentials()
        with tempfile.TemporaryDirectory(prefix="skyski-two-rooms-") as directory:
            try:
                for i,(account,password) in enumerate(accounts):
                    stage=f"msn_login_{i+1}"
                    router=Router(Path(directory)/f"state_{i}.sqlite")
                    routers.append(router)
                    driver=CrossTalkDriver(router,account,TracedEndpoints(),Passport("xyz"))
                    drivers.append(driver)
                    driver.login(password)
                robot,peer_a,peer_b=drivers
                known={a for a,_ in accounts}
                require(all(not any(row.eligible and row.peer not in known for row in d.ns.contacts.values())
                            for d in drivers),"non_test_contact_present")
                pairs=[(robot,peer_a),(robot,peer_b),(peer_a,robot),(peer_b,robot)]
                require(all(d.ns.contacts.get(p.ns.account) and d.ns.contacts[p.ns.account].eligible
                            for d,p in pairs),"test_contacts_not_eligible")
                wait_for(drivers,lambda:all(d.ns.contacts[p.ns.account].online for d,p in pairs),
                         "online_presence_missing")
                print("PASS three dedicated CrossTalk accounts online",flush=True)

                stage="room_membership"
                robot.router.save_room("test-a","Telegram acceptance A",first)
                robot.router.save_room("test-b","Telegram acceptance B",second)
                control(drivers,robot,peer_a,"/join test-a","Joined test-a.")
                control(drivers,robot,peer_b,"/join test-b","Joined test-b.")
                mapping={first:("test-a",peer_a,MARK_A),second:("test-b",peer_b,MARK_B)}
                adapter=GroupAdapter(bot,robot.router)
                stage="two_group_telegram_to_msn"
                bot.selected=selected
                require(adapter.poll_once(timeout=0)==2,"both_live_group_updates_not_routed")
                for event in events:
                    room,peer,marker=mapping[event.chat]
                    rows=robot.router.admin_history("room",room)
                    require(len(rows)==1 and rows[0]["source"]=="telegram" and rows[0]["body"]==marker,
                            "room_history_mismatch")
                    expected=f"[TELEGRAM] {rows[0]['name']}: {marker}"
                    queued_send(drivers,robot,peer,
                                lambda body,peer=peer:history_has(peer,robot.ns.account,body),expected)
                require(robot.router.claim("msn") is None and robot.router.claim("telegram") is None,
                        "unexpected_cross_room_or_echo_delivery")
                for peer,own_marker,other_marker in ((peer_a,MARK_A,MARK_B),(peer_b,MARK_B,MARK_A)):
                    inbox=peer.router.admin_history("private",robot.ns.account)
                    require(sum(own_marker in r["body"] for r in inbox)==1 and
                            not any(other_marker in r["body"] for r in inbox),"msn_receiver_isolation_failed")
                print("PASS both real Telegram groups -> own MSN contact only; exact text and ACK; no cross-room or echo task",flush=True)

                stage="two_group_msn_to_telegram"
                nonce=uuid.uuid4().hex
                for group,(room,peer,_) in mapping.items():
                    # The second group's ID is shared only to that private group.
                    body=f"Skyski-MSN {room} 隔离验收 ✅ 中文 English {nonce}"
                    if group==second:
                        body+=f"\n测试群组 ID: {second}"
                    transmit(drivers,peer,robot,body,
                             lambda room=room,body=body:any(x["body"]==body for x in
                                 robot.router.admin_history("room",room)))
                    history=robot.router.admin_history("room",room)
                    require(len(history)==2 and history[-1]["body"]==body,
                            "outgoing_room_history_mismatch")
                    rendered=f"[MSN] {history[-1]['name']}: {body}"
                    bot.expected_send=(group,rendered)
                    bot.confirmed_send=False
                    before=robot.router.status()["deliveries"].get("sent",0)
                    require(adapter.send_one() and bot.confirmed_send and
                            robot.router.status()["deliveries"].get("sent",0)==before+1,
                            "expected_telegram_message_not_confirmed")
                    require(robot.router.claim("msn") is None and robot.router.claim("telegram") is None,
                            "unexpected_extra_group_send")
                    print(f"PASS MSN -> real Telegram group {room[-1].upper()} only; exact target and text confirmed",flush=True)
                stage="leave"
                for _,(room,peer,_) in mapping.items():
                    control(drivers,robot,peer,"/leave","Left "+room+".")
                print("PASS both MSN users left; actual two-group bidirectional isolation verified",flush=True)
                return 0
            finally:
                for driver in drivers:
                    driver.close()
                for router in routers:
                    router.close()
    except Exception as exc:
        reason=str(exc)
        if (not isinstance(exc,(AcceptanceError,WireError,TelegramFailure,DeliveryNotAttempted))
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,90}",reason)):
            reason=type(exc).__name__
        print(f"FAIL {stage}: {reason}",flush=True)
        for i,driver in enumerate(drivers):
            print(f"Protocol shape account {i+1}: "+" ".join(driver.ns.endpoints.trace),flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(run())
