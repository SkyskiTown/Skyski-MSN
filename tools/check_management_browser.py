"""Optional Chromium browser check of the actual local owner UI.

Requires Playwright and an installed Chromium executable. Uses synthetic
accounts and fake MSN/Telegram transport; no public network access.
"""
import argparse
import hashlib
from pathlib import Path
import tempfile
import time
from threading import Event
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"tests")]
from playwright.sync_api import sync_playwright,expect
from client_config import ClientConfig
from client_runtime import ClientRuntime
from connection_manager import ConnectionManager
from unified_host import UnifiedHost,TelegramConfig
from telegram_bridge import Binding
from telegram_bot import TelegramBot
from test_client_runtime import configs,PEER,wait_for
from test_telegram_bridge import Api,BridgeClient,BOT,USER,DEST,TOKEN,update
from identity_book import Identity
from test_unified_host import ManagementFixture,KEY


def check(chromium,screenshot=None):
    unavailable=Event()
    class RecoveryApi(Api):
        def __call__(self,method,params,timeout):
            if method in ("getMe","getUpdates") and unavailable.is_set():
                return 503,b"temporary test outage"
            return super().__call__(method,params,timeout)
    fake=RecoveryApi();clients=[]
    with tempfile.TemporaryDirectory() as tmp:
        def runtime(*a,**kw):
            def client(*args,**kwargs):
                result=BridgeClient(*args,**kwargs)
                clients.append(result)
                return result
            return ClientRuntime(*a,**kw,_manager_factory=lambda p,b:ConnectionManager(p,b,_client_factory=client))
        with UnifiedHost(ClientConfig(*configs()),Path(tmp)/"state",
                         telegram=TelegramConfig(BOT,(Binding(USER,*DEST,receive=True),)),telegram_token=TOKEN,
                         _runtime_factory=runtime,_bot_factory=lambda token,bot:TelegramBot(token,bot,_request=fake)) as host:
            wait_for(lambda:host.adapter_status()["telegram"]=="running")
            web=ManagementFixture(host)
            try:
                url="http://127.0.0.1:"+str(web.server.server_port)
                with sync_playwright() as p:
                    browser=p.chromium.launch(executable_path=chromium,headless=True)
                    try:
                        page=browser.new_page(viewport={"width":1280,"height":850})
                        errors=[];page.on("pageerror",lambda error:errors.append(str(error)))
                        page.goto(url)
                        page.locator("#key").fill(KEY)
                        page.get_by_role("button",name="解锁").click()
                        expect(page.locator("#workspace")).to_be_visible(timeout=10000)
                        expect(page.locator("#state")).to_have_text("离线")
                        unavailable.set()
                        expect(page.locator("#adapters")).to_contain_text("正在自动恢复",timeout=10000)
                        page.set_viewport_size({"width":390,"height":844})
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),"recovery state mobile overflow"
                        unavailable.clear()
                        expect(page.locator("#adapters")).to_contain_text("运行中",timeout=10000)
                        page.set_viewport_size({"width":1280,"height":850})
                        page.locator("#identity-subject").fill(str(USER))
                        page.get_by_role("button",name="签发绑定码").click()
                        expect(page.locator("#identity-result")).to_be_visible()
                        proof=page.locator("#identity-code").input_value()
                        assert proof.startswith("绑定 "),proof
                        fake.updates=[update(1,proof,**{"from":{"id":USER,"is_bot":False,"first_name":"<img id=identity-xss>"}})]
                        wait_for(lambda:host.identities.find(Identity.telegram(BOT,USER)) is not None)
                        page.get_by_role("button",name="刷新身份").click()
                        expect(page.locator("#identities")).to_contain_text("<img id=identity-xss>")
                        expect(page.locator("#identity-xss")).to_have_count(0)
                        page.get_by_role("button",name="刷新授权").click()
                        expect(page.get_by_role("button",name="授权",exact=True)).to_be_visible()
                        page.get_by_role("button",name="授权",exact=True).click()
                        expect(page.get_by_role("button",name="撤权",exact=True)).to_be_visible()
                        page.locator("#password").fill("fixture")
                        page.locator("#consent").check()
                        page.get_by_role("button",name="连接",exact=True).click()
                        expect(page.locator("#state")).to_have_text("在线",timeout=10000)
                        expect(page.locator("#contacts")).to_contain_text(PEER,timeout=10000)
                        page.locator("#identity-source").select_option(index=1)
                        page.locator("#identity-platform").select_option("msn")
                        page.locator("#identity-subject").fill(PEER)
                        page.get_by_role("button",name="签发绑定码").click()
                        expect(page.locator("#identity-instructions")).to_contain_text("先使用")
                        link=page.locator("#identity-code").input_value()
                        assert link!=proof
                        fake.updates=[update(2,link,**{"from":{"id":USER,"is_bot":False,"first_name":"TG Browser"}})]
                        wait_for(lambda:any(method=="sendMessage" and "源身份" in params["text"] for method,params in fake.calls))
                        clients[-1].events=[("message",PEER,"MSN Browser",link)]
                        wait_for(lambda:host.identities.find(Identity.msn(*DEST)) is not None)
                        expect(page.locator("#contacts")).to_contain_text("TG Browser",timeout=10000)
                        expect(page.locator("#events")).not_to_contain_text(link)
                        page.get_by_role("button",name="选择",exact=True).click()
                        page.get_by_role("button",name="打开会话",exact=True).click()
                        expect(page.locator("#events")).to_contain_text("ready",timeout=10000)
                        page.locator("#body").fill("I will kill you")
                        page.get_by_role("button",name="发送",exact=True).click()
                        expect(page.locator("#feedback")).to_contain_text("消息被本地内容规则阻止，未发送",timeout=10000)
                        expect(page.locator("#body")).to_have_value("I will kill you")
                        page.locator("#body").fill("Browser test <script>not HTML</script>")
                        page.get_by_role("button",name="发送",exact=True).click()
                        expect(page.locator("#events")).to_contain_text("sent",timeout=10000)
                        expect(page.locator("#body")).to_have_value("")
                        # Simulate a retained remote message containing markup.
                        # The browser must render it as text, not create DOM.
                        host.runtime._append("message",host.runtime.snapshot().connection,
                                             (PEER,"remote","<img id=remote-xss src=x>"))
                        expect(page.locator("#events")).to_contain_text("<img id=remote-xss src=x>",timeout=10000)
                        expect(page.locator("#remote-xss")).to_have_count(0)
                        # Actual browser controls, authenticated loopback API
                        # and owner runtime; only the external MSN transport is fake.
                        new_peer="browser-fixture@example.invalid"
                        page.get_by_role("button",name="刷新身份").click()
                        page.locator("#identity-source").select_option("")
                        page.locator("#identity-platform").select_option("telegram")
                        page.locator("#identity-platform").select_option("msn")
                        expect(page.locator("#identity-auto")).to_be_checked()
                        page.locator("#identity-subject").fill(new_peer)
                        page.get_by_role("button",name="签发绑定码").click()
                        expect(page.locator("#identity-result")).to_be_visible(timeout=10000)
                        expect(page.locator("#identity-instructions")).to_contain_text("使用目标身份向桥接账户")
                        expect(page.locator("#identity-instructions")).to_contain_text("服务端确认好友添加")
                        auto_code=page.locator("#identity-code").input_value()
                        auto_dest=(DEST[0],DEST[1],new_peer)
                        digest=host.identities.pending_msn_offer(*auto_dest)
                        assert digest and auto_code.startswith("绑定 ")
                        assert hashlib.sha256(auto_code.split(" ",1)[1].encode("ascii")).hexdigest()==digest, "Browser proof did not match the current offer"
                        clients[-1].events=[("binding_message",new_peer,"New friend",auto_code,digest)]
                        auto_row=page.locator(".contact").filter(has_text=new_peer)
                        expect(auto_row.get_by_role("button",name="选择",exact=True)).to_be_enabled(timeout=10000)
                        expect(auto_row).to_contain_text("状态待确认")
                        expect(page.locator("#events")).to_contain_text("binding_chat_enabled",timeout=10000)
                        expect(page.locator("#events")).not_to_contain_text(auto_code)
                        page.once("dialog",lambda dialog:dialog.accept())
                        auto_row.get_by_role("button",name="删除",exact=True).click()
                        expect(auto_row).to_have_count(0,timeout=10000)
                        page.locator("#new-contact").fill(new_peer)
                        page.get_by_role("button",name="添加",exact=True).first.click()
                        row=page.locator(".contact").filter(has_text=new_peer)
                        expect(row).to_contain_text("联系人",timeout=10000)
                        expect(row.get_by_role("button",name="选择",exact=True)).to_be_disabled()
                        page.once("dialog",lambda dialog:dialog.accept())
                        row.get_by_role("button",name="屏蔽",exact=True).click()
                        expect(row).to_contain_text("已屏蔽",timeout=10000)
                        page.once("dialog",lambda dialog:dialog.accept())
                        row.get_by_role("button",name="解除屏蔽",exact=True).click()
                        expect(row.get_by_role("button",name="屏蔽",exact=True)).to_be_visible(timeout=10000)
                        page.set_viewport_size({"width":390,"height":844})
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),"contact controls mobile overflow"
                        page.once("dialog",lambda dialog:dialog.accept())
                        row.get_by_role("button",name="删除",exact=True).click()
                        expect(row).to_have_count(0,timeout=10000)
                        page.set_viewport_size({"width":1280,"height":850})
                        if screenshot:
                            page.screenshot(path=screenshot,full_page=True)
                        page.set_viewport_size({"width":390,"height":844})
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),"mobile overflow"
                        expect(page.locator("#workspace")).to_be_visible()
                        page.get_by_role("button",name="断开",exact=True).click()
                        expect(page.locator("#state")).to_have_text("离线")
                        page.locator("#password").fill("bad-test-password")
                        page.locator("#consent").check()
                        page.get_by_role("button",name="连接",exact=True).click()
                        expect(page.locator("#state")).to_contain_text("认证未通过",timeout=10000)
                        expect(page.locator("#password")).to_have_value("")
                        expect(page.locator("#events")).not_to_contain_text("secret error")
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),"login diagnostic mobile overflow"
                        # The live adapter must pause on a suspicious
                        # server-dated update, and the UI must explain why.
                        fake.updates=[update(3,"clock fixture",date=int(time.time())+3600)]
                        expect(page.locator("#adapters")).to_contain_text("Telegram 游标待检查",timeout=10000)
                        assert host.adapter_status()["telegram"]=="cursor_review"
                        expect(page.locator("#telegram-diagnostic")).to_contain_text("系统时钟")
                        expect(page.locator("#telegram-retry")).to_be_visible()
                        # Operator fixes the clock/suspicious server batch; the
                        # same safe ledger is reopened, not cleared or reset.
                        fake.updates=[]
                        # An existing webhook is a separate, read-only
                        # blocker. Verify the actual UI without leaking URL.
                        fake.webhook_url="https://example.invalid/private-hook"
                        page.locator("#telegram-retry").click()
                        expect(page.locator("#telegram-diagnostic")).to_contain_text("已配置 Webhook",timeout=10000)
                        expect(page.locator("#telegram-diagnostic")).not_to_contain_text("private-hook")
                        expect(page.locator("#telegram-retry")).to_be_visible()
                        fake.webhook_url=""
                        page.locator("#telegram-retry").click()
                        expect(page.locator("#adapters")).to_contain_text("运行中",timeout=10000)
                        expect(page.locator("#telegram-retry")).to_be_hidden()
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),"cursor diagnostic mobile overflow"
                        page.get_by_role("button",name="锁定界面").click()
                        expect(page.locator("#unlock")).to_be_visible()
                        expect(page.locator("#events")).to_be_empty()
                        expect(page.locator("#identities")).to_be_empty()
                        expect(page.locator("#identity-code")).to_have_value("")
                        assert not errors,errors
                    finally:
                        browser.close()
            finally:
                web.close()
    print("Management Chromium desktop/mobile, login, add/remove/block/unblock contact, chat, send/ACK, grant, identity enrollment/two-sided proof/rename, automatic contact and lock checks passed.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium",required=True)
    parser.add_argument("--screenshot")
    args=parser.parse_args()
    check(args.chromium,args.screenshot)
