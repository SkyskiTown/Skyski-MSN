"""Explicit development commands, never automatically log into a service."""
import argparse
import os
import sys
from pathlib import Path
from .core import Router,RuleError
from .msnp import dispatch_preflight,WireError
from .telegram import TelegramBot,TelegramFailure
from .web import AdminServer


def main(argv=None):
    parser=argparse.ArgumentParser(prog="skyski_msn")
    sub=parser.add_subparsers(dest="action",required=True)
    serve=sub.add_parser("serve",help="Local offline development administration")
    serve.add_argument("--state-dir",default="state")
    serve.add_argument("--port",type=int,default=8776)
    sub.add_parser("preflight-crosstalk",help="Credential-free dispatch VER only")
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
        directory=Path(args.state_dir)
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        router=Router(directory/"bridge.sqlite")
        try:
            with AdminServer(router,os.environ.get("SKYSKI_MSN_ADMIN_KEY"),args.port) as server:
                print("Offline development management:",server.origin,flush=True)
                print("No external service is started.",flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
        finally:
            router.close()
    except (ValueError,RuleError,PermissionError,WireError,TelegramFailure) as exc:
        # Do not emit arbitrary socket/credential/config error body.
        reason=exc.reason if isinstance(exc,TelegramFailure) else str(exc) if isinstance(exc,(RuleError,WireError)) else "local_configuration_invalid"
        print("Failed:",reason,file=sys.stderr)
        return 1
    except OSError:
        print("Failed: local_io_error",file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main())
