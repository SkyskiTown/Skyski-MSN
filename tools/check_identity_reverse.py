"""Opt-in live MSN-initiated identity acceptance, using temporary databases.

The dedicated test MSN client is the initiator. After it actually receives
the private challenge, the consenting test operator is privately given that
challenge so they can redeem it as the human Telegram target. This handoff
is test-only, not production binding behavior. No group sends, update
acknowledgements, account password exposure, or roster changes.
"""
import os
import tempfile
import time
from pathlib import Path

from skyski_msn.core import Router, label
from skyski_msn.crosstalk import CrossTalkDriver
from skyski_msn.passport import Passport
from skyski_msn.telegram import TelegramBot, GroupAdapter, TelegramFailure
from tools.check_crosstalk_private import credentials, require, TracedEndpoints
from tools.check_identity_live import CODE


def select_probe(bot,updates,targets,now):
    """Require the same actual human as the previous explicit test request,
    plus a fresh /identity following that request. Fail closed if ambiguous.
    """
    previous={}
    probes=[]
    for row in updates:
        ev=bot.parse_identity_control(row)
        date=row.get("message",{}).get("date")
        if ev is None or type(date) is not int or not 0<=now-date<=3600:
            continue
        fields=ev.text.strip().split()
        if len(fields)==3 and fields[0].lower()=="/bind" and fields[1].lower()=="msn" and fields[2].lower() in targets:
            prior=previous.get(ev.actor)
            if prior is None or row["update_id"]>prior[0]:
                previous[ev.actor]=(row["update_id"],fields[2].lower())
        if fields==["/identity"] and now-date<=900:
            probes.append((row,ev))
    eligible=[(r,e,previous[e.actor][1]) for r,e in probes if e.actor in previous and r["update_id"]>previous[e.actor][0]]
    actors={e.actor for _,e,_ in eligible}
    require(len(actors)<=1,"ambiguous_human_identity_probe")
    return max(eligible,key=lambda x:x[0]["update_id"]) if eligible else None


def select_accept(bot,updates,actor,after,code):
    eligible=[]
    for row in updates:
        event=bot.parse_identity_control(row)
        if event is not None and event.actor==actor and row["update_id"]>after and event.text.strip()=="/bind accept "+code:
            eligible.append(row)
    return min(eligible,key=lambda x:x["update_id"]) if eligible else None


class TestBot(TelegramBot):
    def __init__(self,token):
        super().__init__(token,int(token.split(":")[0]))
        self.selected=None
        self.expected=None
        self.sent=0

    def _call(self,method,params,timeout=15):
        if method=="sendMessage":
            require(self.expected is not None and (params.get("chat_id"),params.get("text"))==self.expected,
                    "unexpected_telegram_private_send")
        result=super()._call(method,params,timeout)
        if method=="getMe":
            require(isinstance(result,dict) and str(result.get("username","")).lower()=="skyski_msn_bot",
                    "unexpected_telegram_bot")
        if method=="sendMessage":
            self.sent+=1
        return result

    def updates(self,offset,*,timeout=10):
        require(offset==0,"test_must_not_acknowledge_updates")
        rows=super().updates(offset,timeout=timeout)
        if self.selected is None:
            return rows
        require(self.selected in rows,"test_reply_not_available")
        return [self.selected]


def run():
    drivers=[];routers=[];stage="setup"
    try:
        accounts=credentials()
        token=os.environ.get("SKYSKI_TELEGRAM_TOKEN","")
        require(bool(token),"telegram_token_missing")
        bot=TestBot(token)
        bot.preflight()
        stage="select_private_probe"
        # Only process a matching explicitly opted-in human. Never consume
        # other updates, even if a queue is too large for a zero-offset read.
        targets={a for a,_ in accounts[1:]}
        selected=None
        until=time.monotonic()+60
        while selected is None and time.monotonic()<until:
            selected=select_probe(bot,bot.updates(0,timeout=0),targets,int(time.time()))
            if selected is None:
                time.sleep(2)
        require(selected is not None,"fresh_identity_probe_missing")
        probe,event,source_account=selected
        print("PASS fresh human private identity probe from the prior test participant",flush=True)
        test_accounts=[accounts[0],next(a for a in accounts[1:] if a[0]==source_account)]
        from tools.check_identity_live import real_control
        with tempfile.TemporaryDirectory(prefix="skyski-msn-initiated-") as td:
            try:
                for n,(account,password) in enumerate(test_accounts):
                    stage=f"authenticate_{n+1}"
                    router=Router(Path(td)/f"account_{n}.sqlite")
                    routers.append(router)
                    driver=CrossTalkDriver(router,account,TracedEndpoints(),Passport("xyz"))
                    drivers.append(driver)
                    driver.login(password)
                robot,peer=drivers
                known={a for a,_ in accounts}
                require(all(not any(c.eligible and c.peer not in known for c in d.ns.contacts.values()) for d in drivers),
                        "non_test_contact_present")
                require(all(d.ns.contacts.get(p.ns.account) and d.ns.contacts[p.ns.account].eligible
                            for d,p in ((robot,peer),(peer,robot))),"test_contacts_not_eligible")
                stage="msn_initiates"
                sb,reply=real_control(robot,peer,None,"/bind telegram "+str(event.actor),"Target:")
                match=CODE.search(reply)
                require(match is not None,"actual_msn_challenge_missing")
                code=match[1]
                require(robot.router.db.execute("SELECT count(*) FROM identity_requests").fetchone()[0]==1,
                        "pending_binding_missing")
                print("PASS actual authenticated MSN account initiated and received private one-time challenge",flush=True)
                stage="handoff_test_challenge"
                # This is the test MSN account owner's explicit code handoff to
                # the same human who sent the fresh identity probe, not an
                # automatic production relay of identity secrets.
                command="/bind accept "+code
                bot.expected=(event.actor,command)
                TelegramBot.send_identity_control(bot,event,command)
                print("PASS test-only challenge privately handed to the human Telegram target",flush=True)
                # Keep the issued challenge in the router DB, not tied to an
                # idle legacy Switchboard. Refresh both real rosters before
                # accepting the user's response. An idle NS/SB disconnect
                # must not terminate the human's five-minute test window.
                robot.close()
                peer.close()
                stage="await_human_acceptance"
                accepted=None
                # Five-minute issuance TTL in core; leave time for the final
                # checks and avoid retrying a command after expiry.
                until=time.monotonic()+240
                while accepted is None and time.monotonic()<until:
                    try:
                        accepted=select_accept(bot,bot.updates(0,timeout=0),event.actor,probe["update_id"],code)
                    except TelegramFailure as exc:
                        if exc.reason not in ("telegram_rate_limit","telegram_transport","telegram_request_failed"):
                            raise
                        # Read-only zero-offset probe, safe to retry boundedly.
                        time.sleep(min(10,max(2,exc.retry_after)))
                    if accepted is None:
                        time.sleep(3)
                require(accepted is not None,"human_acceptance_not_received")
                stage="refresh_msn_roster"
                for driver,(_,password) in zip(drivers,test_accounts):
                    driver.login(password)
                require(robot.router.can_relay_contact(source_account),"source_no_longer_eligible")
                stage="actual_telegram_acceptance"
                bot.selected=accepted
                bot.expected=(event.actor,"Identity bound. Use /identity to check the linked platforms.")
                require(GroupAdapter(bot,robot.router).poll_once(timeout=0)==0 and bot.sent==2,
                        "telegram_identity_reply_not_confirmed")
                def people():
                    return {(r["platform"],r["identity"]):r["person"] for r in robot.router.identities()}
                ids=people()
                require(ids["msn",source_account]==ids["telegram",str(event.actor)],"identity_mapping_not_persisted")
                require(robot.router.db.execute("SELECT count(*) FROM identity_requests").fetchone()[0]==0,
                        "one_time_request_not_consumed")
                print("PASS real human Telegram private redemption and confirmed target identity binding",flush=True)
                stage="name_and_history"
                sb,reply=real_control(robot,peer,None,"/identity","Display name:")
                actual=bot.parse_identity_control(accepted)
                require("Display name: "+label(actual.name) in reply and "telegram" in reply,"telegram_name_priority_failed")
                require(robot.router.db.execute("SELECT count(*) FROM messages").fetchone()[0]==0 and
                        robot.router.db.execute("SELECT count(*) FROM outbox").fetchone()[0]==0,
                        "control_content_entered_history_or_outbox")
                # No additional user action required: the actual MSN source
                # revokes its link using its authenticated private command.
                stage="unlink"
                real_control(robot,peer,sb,"/unbind","Identity unlinked.")
                require(people()["msn",source_account]!=people()["telegram",str(event.actor)],"unlink_not_saved")
                print("PASS Telegram name priority, no chat/outbox secret, actual MSN unlink",flush=True)
                print("PASS temporary test only; no group sends, roster writes or other update acknowledgements",flush=True)
            finally:
                for driver in reversed(drivers):
                    driver.close()
                for router in reversed(routers):
                    router.close()
        return 0
    except Exception as exc:
        # Only fixed exception class and a known-safe Telegram error reason.
        reason=exc.reason if isinstance(exc,TelegramFailure) else type(exc).__name__
        print("FAIL "+stage+"; "+reason+"; no private data or credentials logged",flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(run())
