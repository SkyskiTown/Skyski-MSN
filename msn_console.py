"""Local interactive diagnostic client. No default login or network listener."""
import argparse
from concurrent.futures import CancelledError
import getpass
import os
import sys
import unicodedata
import warnings

from client_config import load_config
from crosstalk_preflight import check_crosstalk,NEXUS_URL
from client_runtime import ClientRuntime, EventGap, RuntimeOperationError
from msnp_wire import ProtocolError
from telegram_bot import TelegramBot, TelegramError


def safe_display(value):
    """Do not allow incoming names/control characters to affect the terminal."""
    return "".join(c if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else f"\\u{ord(c):04x}"
                   for c in str(value))


def hidden_password(prompt):
    if not sys.stdin.isatty():
        raise RuntimeOperationError("interactive_terminal_required")
    # Do not fall back to echoed input when terminal password entry is unavailable.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise RuntimeOperationError("hidden_password_unavailable") from None


COMMANDS = ("status | connect crosstalk | connect selfhost | contacts | open <peer> | "
            "send <peer> <text> | events | disconnect | quit")


def run_console(config, *, input_fn=input, password_fn=hidden_password, output=print,
                runtime_factory=ClientRuntime):
    """Run local diagnostic commands. The selected connection is explicit."""
    runtime = runtime_factory(config.primary, config.backup,outbound_policy=config.outbound_policy).start()
    profiles = {"crosstalk": config.primary}
    if config.backup:
        profiles["selfhost"] = config.backup
    cursor = 0
    output("MSN diagnostic console. No service is connected automatically.")
    output(COMMANDS)
    status = 0
    try:
        while True:
            try:
                line = input_fn("msn> ").lstrip()
                command, _, arg = line.partition(" ")
                arg = arg.lstrip()
                if command != "send":
                    arg = arg.rstrip()
                if not command:
                    continue
                if command in ("quit", "exit"):
                    break
                if command == "help":
                    output(COMMANDS)
                    continue
                snap = runtime.snapshot()
                if command == "status":
                    output("State: " + snap.state +
                           (" | " + snap.connection.provider if snap.connection else "") +
                           (" | " + snap.error if snap.error else ""))
                    continue
                if command == "events":
                    try:
                        batch = runtime.events(cursor)
                    except EventGap as exc:
                        output(f"Event gap: history before {exc.oldest} expired. "
                               "No old message will be resent. Type events again to view retained records.")
                        cursor = exc.oldest - 1
                        continue
                    for record in batch.records:
                        source = record.connection.provider if record.connection else "runtime"
                        data = " | ".join(safe_display(x) for x in record.data)
                        output(f"{record.sequence} [{source}] {record.kind}" +
                               (f" | {data}" if data else "") +
                               (f" | delivery={record.delivery.generation}" if record.delivery else "") +
                               (f" | {record.error}" if record.error else ""))
                    cursor = batch.cursor
                    continue
                if command == "connect":
                    if arg not in profiles:
                        output("Service is not configured; choose crosstalk or selfhost.")
                        continue
                    if snap.connection is not None or snap.state in ("connecting", "stopping", "stopped"):
                        output("Disconnect the current service before selecting another.")
                        continue
                    profile = profiles[arg]
                    output("Selected: " + arg + " | " + safe_display(profile.account))
                    output("Authentication: " + safe_display(profile.profile.auth_endpoint))
                    output("MSNP TCP is unencrypted. Verify this endpoint and service permission before proceeding.")
                    if input_fn("Type CONNECT to confirm this one login attempt: ") != "CONNECT":
                        output("Login cancelled.")
                        continue
                    password = password_fn("Password (hidden): ")
                    try:
                        ref = runtime.connect(arg, password=password, allow_legacy_tcp=True).result()
                        output("Authenticated " + ref.provider + "; waiting for contact synchronization.")
                    finally:
                        del password
                    continue
                ref = snap.connection
                if ref is None:
                    output("No active connection.")
                    continue
                if command == "contacts":
                    for contact in runtime.contacts(ref).result():
                        output(f"{safe_display(contact.account)} | {safe_display(contact.nickname)} | "
                               f"{contact.presence} | allowed={contact.allowed} eligible={contact.eligible}")
                elif command == "open" and arg:
                    runtime.open_chat(ref, arg).result()
                    output("Chat requested. Check events for ready before sending.")
                elif command == "send":
                    peer, sep, body = arg.partition(" ")
                    if not sep or not body:
                        output("Usage: send <peer> <text>")
                        continue
                    delivery = runtime.send_text(ref, peer, body).result()
                    output(f"Submitted {delivery.generation}; check events for ACK/unknown. Do not resend automatically.")
                elif command == "disconnect":
                    runtime.disconnect(ref).result()
                    output("Disconnected. Check events for unconfirmed delivery.")
                else:
                    output(COMMANDS)
            except RuntimeOperationError as exc:
                output("Operation failed: " + exc.code)
            except CancelledError:
                output("Operation cancelled before it started.")
            except (ValueError, ProtocolError, PermissionError):
                output("Invalid or unauthorized operation.")
    except (EOFError, KeyboardInterrupt):
        output("Stopping diagnostic client.")
    finally:
        try:
            runtime.shutdown(timeout=30)
            output("Runtime stopped. No automatic retry.")
        except TimeoutError:
            output("Runtime still stopping; any unconfirmed delivery is uncertain. Do not resend automatically.")
            status = 1
    return status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", help="Password-free local JSON configuration")
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--check-config", action="store_true", help="Validate only; never connect")
    mode.add_argument("--preflight-crosstalk", action="store_true",
                      help="One credential-free HTTPS Nexus and MSNP9 VER check; no login")
    mode.add_argument("--preflight-telegram", type=int, metavar="BOT_ID",
                      help="Read-only getMe and getWebhookInfo using TELEGRAM_BOT_TOKEN; never poll or send")
    args = parser.parse_args(argv)
    if args.preflight_telegram is not None:
        if args.config is not None:
            parser.error("Telegram preflight does not read the MSN configuration")
        try:
            bot=TelegramBot(os.environ.get("TELEGRAM_BOT_TOKEN"),args.preflight_telegram)
        except ValueError:
            print("Telegram configuration invalid: check local token and bot ID.",file=sys.stderr)
            return 2
        try:
            bot.identify()
            print("Telegram bot identity verified.")
            active=bot.webhook_active()
        except TelegramError as exc:
            print("Telegram preflight failed: "+exc.reason,file=sys.stderr)
            return 1
        print("Webhook: "+("active (long polling unavailable)" if active else "not configured"))
        print("No updates read, acknowledged or sent. Other pollers and real message delivery: not tested.")
        return 1 if active else 0
    if args.preflight_crosstalk:
        if args.config is not None:
            parser.error("Preflight does not read a configuration file")
        result=check_crosstalk()
        print("CrossTalk credential-free preflight (no account login)")
        print("Nexus "+NEXUS_URL+": "+result.nexus)
        print("Dispatch MSNP9 VER: "+result.dispatch)
        print("Authentication and service permission: not tested")
        return 0 if result.ok else 1
    if args.config is None:
        parser.error("--config is required unless running a preflight")
    try:
        config = load_config(args.config)
    except (OSError, ValueError, TypeError, PermissionError):
        print("Invalid or unreadable configuration. No connection attempted.", file=sys.stderr)
        return 2
    if args.check_config:
        print("Configuration valid (offline). Configured services: " +
              ("crosstalk, selfhost" if config.backup else "crosstalk"))
        return 0
    return run_console(config)


if __name__ == "__main__":
    sys.exit(main())
