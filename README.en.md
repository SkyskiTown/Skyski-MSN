# Skyski-MSN

[简体中文](README.md) | [Requirements](docs/REQUIREMENTS.md) | [Development status](docs/STATUS.md)

**Experimental development version — not production-ready.** The clean rewrite includes a direct CrossTalk MSNP9/TWN driver, roster synchronization, private Switchboard management, Telegram group adapter, durable router and supervised runtime. Three dedicated CrossTalk accounts passed real login, mutual contact setup, persistent nonempty roster, online presence, bidirectional private text, /rooms, /join, /switch, /leave controls, same-room MSN fanout without sender echo, and cross-room isolation on Windows GitHub Actions on 2026-12-20. Bidirectional relay involving two real private non-topic Telegram test groups and two MSN contacts, including cross-room isolation, also passed. Live contact add/remove/block/unblock and verified reverse-applicant automatic addition also passed. Sustained production operation remains unverified. Local protocol/socket and simulated API tests are not evidence of live message delivery.

## Next steps

1. Live three-account CrossTalk login, roster, bidirectional private messages, room fanout and isolation passed; live bidirectional relay using a dedicated Telegram test group passed; real CrossTalk offline catch-up, restart persistence, and supervised reconnect after a real socket interruption also passed; two live Telegram groups and their isolation passed; verify sustained two-worker operation and remaining administration and integration requirements.
2. Contact add/remove/block/unblock via the Web API and verified automatic addition passed live checks; browser interaction and sustained runtime remain to be accepted.
3. MSN–Telegram binding, unlinking and name priority are implemented; the real Telegram-initiated MSN-accepted flow passed; reverse initiation passed offline tests and remains pending live acceptance. A trusted Minecraft server adapter, actual TGBridge interoperability and Console SSO/MFA remain pending.
4. Independently accept resilience, Windows installation and Linux deployment.

## Scope

One CrossTalk robot connects MSN contacts to multiple separate Telegram groups. Every room corresponds to exactly one group, never a private chat, channel or topic. Each MSN contact can join only one room at a time. Email chat is out of scope.

## Local development

Python 3.11 or newer; no external Python packages.

```sh
python -m unittest discover -s tests -v
```

On Windows PowerShell:

```powershell
$env:SKYSKI_MSN_ADMIN_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
python -m skyski_msn serve
```

On Linux:

```sh
mkdir -p state
chmod 700 state
export SKYSKI_MSN_ADMIN_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m skyski_msn serve
```

Open http://127.0.0.1:8776 and enter the generated key. Never expose this local development service or key publicly. The console does not log into either network.

For Linux Docker, provide the same private environment variable and run `docker compose up -d --build`. Host networking and the private named volume are intended for Linux local development only. Use native Python on Windows. Container verification is a CI job; no Docker run was performed in the local coding environment.

Read-only probes: `python -m skyski_msn preflight-crosstalk` and `python -m skyski_msn preflight-telegram --bot-id YOUR_BOT_ID --group-id YOUR_NEGATIVE_GROUP_ID` (provide your real IDs and the token via `SKYSKI_TELEGRAM_TOKEN`). The first negotiates a protocol version, not login; the second reads bot/group configuration without consuming updates or sending messages. Neither is an end-to-end test.

## Experimental live run (real CrossTalk and two test groups verified)

Use only dedicated test accounts/groups. The official CrossTalk homepage has published an account security incident and password-reset notice; review the service status before logging in. Legacy notification/switchboard transport is plaintext; only Passport password exchange uses verified HTTPS. Never reuse a personal password or publish credentials.

Configure an enabled Telegram test room in the offline administration UI then stop it. Privately set the environment variables `SKYSKI_CROSSTALK_ACCOUNT`, `SKYSKI_CROSSTALK_PASSWORD`, `SKYSKI_TELEGRAM_TOKEN`, and `SKYSKI_MSN_ADMIN_KEY`. Do not put actual tokens/passwords into repository files or command arguments. Make sure the Telegram bot can read and send group messages.

```sh
python -m skyski_msn check-crosstalk-login --acknowledge-legacy-plaintext
python -m skyski_msn run --bot-id YOUR_BOT_ID --acknowledge-legacy-plaintext
```

The login check actually signs in and sets presence but sends no chat. The live run validates all enabled Telegram group destinations before logging into CrossTalk; a new enabled group requires restart and preflight. The default CrossTalk profile is the official main guide's .xyz endpoint; the official lightweight guide's .gay profile is an explicit option. Any additional legacy backend IP must be independently verified and explicitly approved with `--approved-server-ip`. Untrusted Passport redirects and TLS verification failures are never bypassed.

### Contact management

In live mode, the local administration UI supports viewing contacts and presence, adding, removing, blocking and unblocking. Completion requires confirmation against a full server roster. After adding the robot, a reverse-only applicant can send `/verify` in a private conversation, then send `/verify CODE` in that same conversation within five minutes. Normal private messaging and room access become available only after account control and persisted roster changes are confirmed. Administrator-deleted or blocked contacts cannot bypass restrictions using this flow. No account password is requested; this is not Telegram or Minecraft identity binding.

### Cross-platform identity binding

Binding is optional and does not change room membership or history access. In separate private conversations with the bot, send `/identity` to obtain the exact ID of each account. Initiate with `/bind telegram NUMERIC_ID` or `/bind msn MSN_ACCOUNT`; the bot privately returns a five-minute one-time code. From the specified target account, send `/bind accept CODE` privately to complete the binding. `/bind cancel` cancels an initiated request; `/unbind` separates the current identity. Never publish the code or provide passwords. Telegram private conversations handle identity controls only; ordinary private messages are not relayed. Name priority is Minecraft > Telegram > MSN, and historical records are not rewritten. The administrator can inspect and revoke links, but cannot forcibly create one. Minecraft has a trusted UUID adapter contract and local tests, but real commands are disabled until the adapter is integrated; names in TGBridge messages are not credentials.

See [protocol design and verification limits](docs/PROTOCOL.md).

The previous implementation remains in `archive/outdated/main` and `archive/outdated/develop`. No production release has been made.
