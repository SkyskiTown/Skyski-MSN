# Skyski-MSN

[简体中文](README.md) | [Requirements](docs/REQUIREMENTS.md) | [Development status](docs/STATUS.md)

**Development version — not production-ready.** This is a clean rewrite. The router, durable queue, local administrator UI, Telegram group API adapter and private MSN Switchboard primitives are implemented with offline tests. CrossTalk login, live roster synchronization, end-to-end relay, TGBridge and Console integration still require implementation and real-service validation.

## Next steps

1. Implement and verify CrossTalk authentication, notification sessions, roster and private conversations.
2. Connect adapters to a supervised runtime and test real bidirectional messaging in a dedicated Telegram group.
3. Verify existing TGBridge integration, end-user identity binding, and Console SSO/MFA.
4. Finish and independently accept management, resilience, Windows installation and Linux deployment.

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

The previous implementation remains in `archive/outdated/main` and `archive/outdated/develop`. No production release has been made.
