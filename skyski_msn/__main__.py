"""Explicit development commands, never automatically log into a service."""
import argparse
import os
import sys
from pathlib import Path
from .core import Router,RuleError,address
from .msnp import dispatch_preflight,WireError
from .telegram import TelegramBot,TelegramFailure
from .web import AdminServer
from .crosstalk import EndpointPolicy,EndpointRejected,Notification,CrossTalkDriver
from .passport import Passport,PassportResponseError
from .runtime import Runtime


def main(argv=None):
    parser=argparse.ArgumentParser(prog="skyski_msn")
    sub=parser.add_subparsers(dest="action",required=True)
    serve=sub.add_parser("serve",help="Local offline development administration")
    serve.add_argument("--state-dir",default="state")
    serve.add_argument("--port",type=int,default=8776)
    sub.add_parser("preflight-crosstalk",help="Credential-free dispatch VER only")
    def legacy_options(command):
        command.add_argument("--crosstalk-profile",choices=("xyz","gay"),default="xyz")
        command.add_argument("--approved-server-ip",action="append",default=[],
                             help="Additional independently verified public CrossTalk IP")
        command.add_argument("--acknowledge-legacy-plaintext",action="store_true",
                             help="MSNP legacy sessions and chat do not use transport encryption")
    login=sub.add_parser("check-crosstalk-login",help="Real robot login, roster sync, then disconnect")
    legacy_options(login)
    live=sub.add_parser("run",help="Explicit experimental live group bridge")
    legacy_options(live)
    live.add_argument("--bot-id",type=int,required=True)
    live.add_argument("--state-dir",default="state")
    live.add_argument("--port",type=int,default=8776)
    tg=sub.add_parser("preflight-telegram",help="Read-only identity, webhook and group checks")
    tg.add_argument("--bot-id",type=int,required=True)
    tg.add_argument("--group-id",type=int,action="append",default=[])
    args=parser.parse_args(argv)
    try:
        if args.action=="preflight-crosstalk":
            print(dispatch_preflight())
            print("Login, roster and message exchange NOT verified.")
            return 0
        if args.action=="preflight-telegram":
            bot=TelegramBot(os.environ.get("SKYSKI_TELEGRAM_TOKEN"),args.bot_id)
            print(bot.preflight(args.group_id))
            print("No update consumed, acknowledged or message sent.")
            return 0
        if args.action in ("check-crosstalk-login","run"):
            if not args.acknowledge_legacy_plaintext:
                raise RuleError("legacy_plaintext_acknowledgement_required")
            account=os.environ.get("SKYSKI_CROSSTALK_ACCOUNT")
            password=os.environ.get("SKYSKI_CROSSTALK_PASSWORD")
            if not account or not password:
                raise RuleError("crosstalk_account_password_required")
            account=address(account)
            def endpoints():
                return EndpointPolicy(args.crosstalk_profile,approved_ips=args.approved_server_ip)
            def passport():
                return Passport(args.crosstalk_profile)
            if args.action=="check-crosstalk-login":
                notification=Notification(account,endpoints(),passport())
                try:
                    rows=notification.login(password)
                    print("CrossTalk login and roster synchronization completed; contacts:",len(rows))
                    print("No chat message sent or forwarded.")
                finally:
                    notification.close()
                return 0
        directory=Path(args.state_dir)
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        router=Router(directory/"bridge.sqlite")
        runtime=None
        try:
            if args.action=="run":
                bot=TelegramBot(os.environ.get("SKYSKI_TELEGRAM_TOKEN"),args.bot_id)
                runtime=Runtime(router,bot,lambda:CrossTalkDriver(router,account,endpoints(),passport()),password)
            with AdminServer(router,os.environ.get("SKYSKI_MSN_ADMIN_KEY"),args.port,runtime=runtime) as server:
                if runtime is not None:
                    runtime.start()
                    print("Experimental live bridge:",server.origin,flush=True)
                    print("Use dedicated test accounts and test groups only.",flush=True)
                else:
                    print("Offline development management:",server.origin,flush=True)
                    print("No external service is started.",flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
        finally:
            if runtime is not None:
                runtime.stop()
            router.close()
    except (ValueError,RuleError,PermissionError,WireError,TelegramFailure) as exc:
        # Do not emit arbitrary socket/credential/config error body.
        reason=exc.reason if isinstance(exc,TelegramFailure) else str(exc) if isinstance(exc,(RuleError,WireError)) else "local_configuration_invalid"
        print("Failed:",reason,file=sys.stderr)
        if isinstance(exc,EndpointRejected):
            print("Service endpoint:",exc.public_host,exc.public_port,file=sys.stderr)
        if isinstance(exc,PassportResponseError):
            print("Authentication response format:",exc.safe_description,file=sys.stderr)
        return 1
    except OSError:
        print("Failed: local_io_error",file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main())
