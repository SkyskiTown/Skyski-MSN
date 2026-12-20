"""Opt-in live Web contact operation and account-control verification acceptance.

Use dedicated test accounts only, temporary DB, localhost admin API. Never
report addresses, challenge values, credentials, or arbitrary exceptions.
The test intentionally mutates only the two dedicated robot/peer pairs and
restores the original added state on success.
"""
import http.client
import json
import re
import secrets
import tempfile
import threading
import uuid
from pathlib import Path

from skyski_msn.core import Router
from skyski_msn.crosstalk import CrossTalkDriver, Rejected
from skyski_msn.msnp import WireError
from skyski_msn.passport import Passport
from skyski_msn.transport import DeliveryNotAttempted
from skyski_msn.web import AdminServer
from tools.check_crosstalk_private import (AcceptanceError, credentials, require,
    TracedEndpoints, wait_for, transmit, history_has)


def post(server,key,peer,operation):
    conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=5)
    try:
        conn.request("POST","/api/contact-action",json.dumps({"peer":peer,"operation":operation}),
                     {"Authorization":"Bearer "+key,"X-Skyski-Request":"1",
                      "Origin":server.origin,"Content-Type":"application/json"})
        res=conn.getresponse()
        doc=json.loads(res.read())
        require(res.status==200 and doc.get("status")=="queued","web_contact_action_not_queued")
        return doc["id"]
    finally:
        conn.close()


def state(driver,peer):
    return next((r for r in driver.router.contacts() if r["address"]==peer),None)


def latest(driver,ident):
    return next(x for x in driver.router.contact_actions() if x["id"]==ident)


def persisted(driver,peer):
    row=driver.ns.contacts.get(peer)
    return row.flags if row else 0


def run():
    stage="setup"
    drivers,routers=[],[]
    server=thread=None
    try:
        accounts=credentials()
        with tempfile.TemporaryDirectory(prefix="skyski-contact-live-") as directory:
            try:
                for i,(account,password) in enumerate(accounts):
                    stage=f"login_{i+1}"
                    router=Router(Path(directory)/f"state_{i}.sqlite")
                    routers.append(router)
                    driver=CrossTalkDriver(router,account,TracedEndpoints(),Passport("xyz"))
                    drivers.append(driver)
                    driver.login(password)
                robot,a,b=drivers
                peer=a.ns.account
                known={x for x,_ in accounts}
                require(all(not any(c.eligible and c.peer not in known for c in d.ns.contacts.values())
                            for d in drivers),"non_test_contact_present")
                require(all(robot.router.can_relay_contact(p.ns.account) for p in (a,b)),
                        "initial_dedicated_roster_missing")
                print("PASS dedicated live roster present",flush=True)

                key=secrets.token_hex(32)
                server=AdminServer(robot.router,key,0)
                thread=threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()

                def relogin():
                    robot.close()
                    robot.login(accounts[0][1])
                    for other in (a,b):
                        other.poll()

                def action(operation):
                    ident=post(server,key,peer,operation)
                    require(latest(robot,ident)["state"]=="pending","action_initial_state_incorrect")
                    if operation in ("delete","block"):
                        require(not robot.router.can_relay_contact(peer),"local_restriction_not_immediate")
                    for _ in range(2):
                        try:
                            require(robot.process_contact_action(),"admin_action_not_claimed")
                        except WireError as exc:
                            if str(exc)!="contact_mutation_requires_sync":
                                raise
                            relogin()
                        if latest(robot,ident)["state"]!="pending":
                            break
                    actual=latest(robot,ident)
                    if actual["state"]!="succeeded":
                        print(f"Contact action {operation}: {actual['state']} / {actual['reason']} / flags={persisted(robot,peer)}",flush=True)
                    require(actual["state"]=="succeeded","server_contact_action_not_confirmed")
                    # Check real durable server snapshot independently of ACK.
                    relogin()
                    flags=persisted(robot,peer)
                    require(robot.router._action_matches(operation,flags),"persisted_action_mismatch")
                    print("PASS authenticated Web "+operation+" and persisted real server flags",flush=True)

                stage="block"
                action("block")
                require(not robot.router.can_relay_contact(peer) and persisted(robot,peer)&4,
                        "blocked_contact_still_eligible")
                stage="unblock"
                action("unblock")
                require(robot.router.can_relay_contact(peer),"unblocked_contact_not_eligible")
                stage="delete"
                action("delete")
                require(not robot.router.can_relay_contact(peer) and not persisted(robot,peer)&3,
                        "deleted_contact_still_eligible")
                stage="add"
                action("add")
                require(robot.router.can_relay_contact(peer),"added_contact_not_eligible")

                # Prepare the second test account to represent a new incoming
                # contact. Retain AL for presence, remove FL directly (not an
                # admin delete, which must permanently prevent auto-add).
                stage="reverse_contact_preparation"
                target=b.ns.account
                flags=persisted(robot,target)
                if flags&1:
                    try:
                        robot.ns.modify_list("REM","FL",target)
                    except Rejected as exc:
                        if exc.code!="216":
                            raise
                relogin()
                row=robot.ns.contacts.get(target)
                require(row and row.flags&8 and not row.flags&1 and not row.flags&4,
                        "reverse_only_roster_not_confirmed")
                require(robot.router.can_verify_contact(target) and not robot.router.can_relay_contact(target),
                        "reverse_contact_policy_failed")
                wait_for(drivers,lambda:bool(b.ns.contacts.get(robot.ns.account)
                         and b.ns.contacts[robot.ns.account].online and b.router.can_relay_contact(robot.ns.account)),
                         "reverse_contact_cannot_reach_robot",seconds=20)
                print("PASS actual reverse-only applicant cannot relay",flush=True)

                stage="reverse_verification"
                def challenge():
                    return next((re.search(r"Reply /verify ([0-9a-f]{16}) within",r["body"])
                        for r in reversed(b.router.admin_history("private",robot.ns.account))
                        if re.search(r"Reply /verify ([0-9a-f]{16}) within",r["body"])),None)
                transmit(drivers,b,robot,"/verify",lambda:challenge() is not None)
                proof=challenge().group(1)
                require(not robot.router.admin_history("private",target) and
                        not robot.router.can_relay_contact(target),"unverified_message_exposed")
                transmit(drivers,b,robot,"/verify "+proof,
                         lambda:any(j["peer"]==target and j["source"]=="verified" and
                                    j["state"]=="pending" for j in robot.router.contact_actions()))
                ident=next(j["id"] for j in robot.router.contact_actions() if j["peer"]==target and j["source"]=="verified")
                for _ in range(2):
                    try:
                        require(robot.process_contact_action(),"verified_action_not_claimed")
                    except WireError as exc:
                        if str(exc)!="contact_mutation_requires_sync":
                            raise
                        relogin()
                    if latest(robot,ident)["state"]!="pending":
                        break
                require(latest(robot,ident)["state"]=="succeeded","verified_auto_add_not_confirmed")
                relogin()
                require(robot.router.can_relay_contact(target) and persisted(robot,target)&3==3,
                        "verified_add_not_persisted")
                wait_for(drivers,lambda:all(d.ns.contacts.get(p.ns.account) and
                         d.ns.contacts[p.ns.account].online for d,p in ((b,robot),(robot,b))),
                         "verified_peer_not_online")
                msg="Skyski verified new contact 中文 😀 "+uuid.uuid4().hex
                transmit(drivers,b,robot,msg,lambda:history_has(robot,target,msg))
                require(all(r["body"]!=proof and proof not in r["body"]
                            for r in robot.router.admin_history("private",target)),
                        "verification_nonce_leaked_to_history")
                print("PASS actual reverse applicant proved MSN account control; auto-add persisted; normal private message arrived",flush=True)
                print("PASS dedicated contacts restored to added state; no Telegram API",flush=True)
                return 0
            finally:
                if server is not None:
                    server.shutdown()
                    if thread:
                        thread.join(3)
                    server.server_close()
                for driver in drivers:
                    driver.close()
                for router in routers:
                    router.close()
    except Exception as exc:
        reason=str(exc)
        if (not isinstance(exc,(AcceptanceError,WireError,DeliveryNotAttempted)) or
            not re.fullmatch(r"[a-z][a-z0-9_]{0,90}",reason)):
            reason=type(exc).__name__
        print(f"FAIL {stage}: {reason}",flush=True)
        for i,d in enumerate(drivers):
            print(f"Protocol shape account {i+1}: "+" ".join(d.ns.endpoints.trace),flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(run())
