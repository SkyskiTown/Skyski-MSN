"""Opt-in live Web contact operation and account-control verification acceptance.

Use dedicated test accounts only, temporary DB, localhost admin API. Never
report addresses, challenge values, credentials, or arbitrary exceptions.
The test intentionally mutates only the two dedicated robot/peer pairs and
restores the original added state on success.
"""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import re
import secrets
import tempfile
import threading
import time
import os
import uuid
from pathlib import Path

from skyski_msn.core import Router
from skyski_msn.crosstalk import CrossTalkDriver, Rejected
from skyski_msn.msnp import WireError, WireIdle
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
                require(robot.router.can_relay_contact(a.ns.account) and (robot.router.can_relay_contact(b.ns.account) or robot.router.can_verify_contact(b.ns.account)),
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

                if os.environ.get("SKYSKI_CONTACT_CHECK_PHASE")!="verification-only":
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
    
                else:
                    print("Previously accepted four admin actions not repeated",flush=True)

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
                b.close()
                b.login(accounts[2][1])
                require(b.ns.contacts.get(robot.ns.account) and b.ns.contacts[robot.ns.account].eligible,
                        "applicant_forward_list_missing")
                print("PASS actual reverse-only applicant cannot relay",flush=True)

                stage="reverse_verification"
                # The applying user's client opens a real authenticated private
                # session. Unlike a forwarding worker, it may explicitly
                # initiate a chat even when cached presence briefly says FLN.
                # Receiver still uses the production verification gate.
                def caller(fn):
                    with ThreadPoolExecutor(max_workers=1) as worker:
                        pending=worker.submit(fn)
                        deadline=time.monotonic()+24
                        while not pending.done() and time.monotonic()<deadline:
                            robot.poll()
                            a.poll()
                        require(pending.done(),"applicant_switchboard_timeout")
                        return pending.result()
                def open_applicant():
                    endpoint,ticket=b.ns.switchboard(robot.ns.account)
                    return b._open(robot.ns.account,endpoint,ticket)
                sb=caller(open_applicant)
                require(caller(lambda:sb.send_text("/verify")) is True,"verification_request_not_acknowledged")
                proof=None
                deadline=time.monotonic()+12
                while time.monotonic()<deadline and proof is None:
                    robot.poll()
                    a.poll()
                    try:
                        response=sb.read_text(timeout=0.1)
                    except WireIdle:
                        continue
                    match=re.search(r"Reply /verify ([0-9a-f]{16}) within",response or "")
                    if match:
                        proof=match.group(1)
                require(proof is not None,"verification_challenge_not_received")
                require(not robot.router.admin_history("private",target) and
                        not robot.router.can_relay_contact(target),"unverified_message_exposed")
                require(caller(lambda:sb.send_text("/verify "+proof)) is True,"verification_response_not_acknowledged")
                wait_for([robot,a],lambda:any(j["peer"]==target and j["source"]=="verified" and
                                    j["state"]=="pending" for j in robot.router.contact_actions()),
                         "verified_contact_job_missing")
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
                b.close()
                b.login(accounts[2][1])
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
