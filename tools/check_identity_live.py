"""Explicit live identity test, limited to one fresh human private TG request.
All state is temporary; never print IDs, names, proofs or credentials.
No getUpdates acknowledgement, group send, roster mutation or ordinary chat.
"""
import os
import re
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from skyski_msn.core import Router, label
from skyski_msn.crosstalk import CrossTalkDriver
from skyski_msn.msnp import WireIdle
from skyski_msn.passport import Passport
from skyski_msn.telegram import TelegramBot, GroupAdapter
from tools.check_crosstalk_private import credentials, require, TracedEndpoints

CODE=re.compile(r"/bind accept ([A-Za-z0-9_-]{32}) within")


def select_request(bot,updates,targets,now):
    matches=[]
    for update in updates:
        event=bot.parse_identity_control(update)
        if event is None:
            continue
        date=update["message"].get("date")
        fields=event.text.strip().split()
        if (type(date) is int and 0<=now-date<=3600 and len(fields)==3
            and fields[0].lower()=="/bind" and fields[1].lower()=="msn"
            and fields[2].lower() in targets):
            matches.append((update,event,fields[2].lower()))
    require(len(matches)==1,"fresh_private_binding_request_missing_or_ambiguous")
    return matches[0]


class AcceptanceBot(TelegramBot):
    def __init__(self,token):
        super().__init__(token,int(token.split(":")[0]))
        self.selected=None
        self.proof=None

    def _call(self,method,params,timeout=15):
        if method=="sendMessage":
            require(self.selected is not None,"unselected_telegram_send")
            event=self.parse_identity_control(self.selected)
            require(event and params.get("chat_id")==event.actor and CODE.search(params.get("text","")),
                    "unexpected_identity_reply")
        result=super()._call(method,params,timeout)
        if method=="getMe":
            require(isinstance(result,dict) and str(result.get("username","")).lower()=="skyski_msn_bot",
                    "unexpected_telegram_bot")
        return result

    def updates(self,offset,*,timeout=10):
        require(offset==0,"test_must_not_acknowledge_updates")
        rows=super().updates(offset,timeout=timeout)
        if self.selected is None:
            return rows
        require(self.selected in rows,"test_request_not_available")
        return [self.selected]

    def send_identity_control(self,event,text):
        match=CODE.search(text)
        require(match is not None,"binding_challenge_missing")
        result=super().send_identity_control(event,text)
        self.proof=match[1]
        return result


def real_control(robot,peer,sb,command,expected):
    """Test client sends through actual switchboard. Pump the robot while
    waiting for the ACK, then inspect the received private control reply."""
    def pump(fn):
        with ThreadPoolExecutor(max_workers=1) as worker:
            result=worker.submit(fn)
            deadline=time.monotonic()+24
            while not result.done() and time.monotonic()<deadline:
                robot.poll()
            require(result.done(),"test_switchboard_timeout")
            return result.result()
    if sb is None:
        def open_chat():
            endpoint,ticket=peer.ns.switchboard(robot.ns.account)
            return peer._open(robot.ns.account,endpoint,ticket)
        sb=pump(open_chat)
    require(pump(lambda:sb.send_text(command)) is True,"test_command_not_acknowledged")
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        robot.poll()
        try:
            reply=sb.read_text(timeout=0.1)
        except WireIdle:
            continue
        if reply and expected in reply:
            return sb,reply
    require(False,"identity_reply_not_received")


def run():
    drivers=[];routers=[];stage="setup"
    try:
        accounts=credentials()
        token=os.environ.get("SKYSKI_TELEGRAM_TOKEN","")
        require(bool(token),"telegram_token_missing")
        bot=AcceptanceBot(token)
        bot.preflight()
        stage="select_private_request"
        selected,event,target=select_request(bot,bot.updates(0,timeout=0),{x[0] for x in accounts[1:]},int(time.time()))
        bot.selected=selected
        print("PASS fresh human private binding request for dedicated MSN account",flush=True)
        with tempfile.TemporaryDirectory(prefix="skyski-identities-live-") as td:
            try:
                for n,(account,password) in enumerate(accounts):
                    stage=f"authenticate_{n+1}"
                    router=Router(Path(td)/f"account_{n}.sqlite")
                    routers.append(router)
                    driver=CrossTalkDriver(router,account,TracedEndpoints(),Passport("xyz"))
                    drivers.append(driver)
                    driver.login(password)
                robot,*peers=drivers
                known={x[0] for x in accounts}
                require(all(not any(c.eligible and c.peer not in known for c in d.ns.contacts.values()) for d in drivers),
                        "non_test_contact_present")
                right=next(p for p in peers if p.ns.account==target)
                wrong=next(p for p in peers if p is not right)
                require(all(d.ns.contacts.get(p.ns.account) and d.ns.contacts[p.ns.account].eligible
                            for p in peers for d,p in ((robot,p),(p,robot))),"test_contacts_not_eligible")
                stage="private_telegram_challenge"
                require(GroupAdapter(bot,robot.router).poll_once(timeout=0)==0 and bot.proof,
                        "private_control_did_not_issue_challenge")
                print("PASS actual Telegram private response with one-time challenge; no room relay",flush=True)
                stage="wrong_msn_target"
                real_control(robot,wrong,None,"/bind accept "+bot.proof,"Invalid or expired binding code.")
                print("PASS wrong authenticated MSN account cannot redeem code",flush=True)
                stage="correct_msn_target"
                sb,_=real_control(robot,right,None,"/bind accept "+bot.proof,"Identity bound.")
                def people():
                    return {(r["platform"],r["identity"]):r["person"] for r in robot.router.identities()}
                ids=people()
                require(ids["msn",target]==ids["telegram",str(event.actor)] and ids["msn",wrong.ns.account]!=ids["msn",target],
                        "wrong_identity_mapping")
                sb,reply=real_control(robot,right,sb,"/identity","Display name:")
                require("Display name: "+label(event.name) in reply and "telegram" in reply,"telegram_name_priority_failed")
                real_control(robot,right,sb,"/bind accept "+bot.proof,"Invalid or expired binding code.")
                require(robot.router.db.execute("SELECT count(*) FROM messages").fetchone()[0]==0 and
                        robot.router.db.execute("SELECT count(*) FROM outbox").fetchone()[0]==0,
                        "control_content_entered_history_or_outbox")
                print("PASS real dual-platform proof, target isolation, one-time code, Telegram display priority",flush=True)
                stage="unlink"
                require(robot.router.unlink_identity("msn",target),"unlink_failed")
                require(people()["msn",target]!=people()["telegram",str(event.actor)],"unlink_not_saved")
                print("PASS temporary binding revoked; no group sent or other updates acknowledged",flush=True)
            finally:
                for driver in reversed(drivers):
                    driver.close()
                for router in reversed(routers):
                    router.close()
        return 0
    except Exception:
        print("FAIL "+stage+"; see offline tests; no credential or private text logged",flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(run())
