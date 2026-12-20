# CrossTalk direct transport / 直接连接

## Reference material
- CrossTalk official main patching guide: https://www.crosstalk.im/guides/patching
- CrossTalk lightweight patching guide: https://diet.crosstalk.im/guides/patching
- CrossTalk service notices: https://www.crosstalk.im/
- MSNP historical authentication: https://wiki.nina.chat/wiki/Protocols/MSNP/MSNP8/Authentication
- TWN: https://wiki.nina.chat/wiki/Protocols/MSNP/Tweener
- Roster: https://wiki.nina.chat/wiki/Protocols/MSNP/MSNP8/Getting_Details
- Challenges: https://wiki.nina.chat/wiki/Protocols/MSNP/MSNP8/Challenges
- Switchboards: https://wiki.nina.chat/wiki/Protocols/MSNP/MSNP8/SBAuthentication
- MSNP9 extensions: https://www.hypothetic.org/docs/msn/research/msnp9.php
- Telegram Bot API: https://core.telegram.org/bots/api

The protocol documentation is historical. The implementation is original, not a copied legacy client and not a standalone MSN server. These references do not prove that the current service accepts every command or authentication field.

## Design
- Explicit profile selected from the two official guides. Login uses a trusted TLS Nexus and only exact approved Passport hostnames. Windows Actions credential-free discovery confirmed the .xyz Nexus advertises `https://ctas.login.ugnet.xyz/login2.srf`; the endpoint uses a distinct certificate-verified HTTPS connection. Arbitrary hosts or redirects remain disallowed. Authentication-Info accepts the legacy bare parameter list or explicit Passport1.4 scheme and a quoted or unquoted opaque ticket; explicit failure, malformed or duplicate fields and missing tickets are rejected. Successful HTTP alone is not login; NS USR OK remains mandatory. Historical TWN tickets and chat are still transmitted over unencrypted legacy MSNP sockets, not end-to-end encrypted.
- Limit notification and switchboard connection targets to public IPv4 addresses resolved from the selected CrossTalk service domain or independently verified IPs explicitly approved by the operator; do not trust arbitrary NS-provided targets. Real xyz Dispatch returned NS port 1864, so allow 1863 and 1864 only on those trusted addresses. The real XFR SB returned port 1865; this port is restricted to Switchboard connections on the same approved public IPv4 set. Current service may require additional independently verified backends or a separately verified Passport endpoint. Do not disable these checks as a convenience.
- Negotiate MSNP9, login, commit a complete roster snapshot and then act on presence and list updates. A partial roster cannot revoke existing data. Eligibility requires the contact to be on the robot's forward list and not blocked. Reverse-only contact requests never automatically grant room access. The local Web management API submits durable operations to the MSN worker and treats actual server roster confirmation as success. A reverse-only applicant may send `/verify`, receive a short-lived random challenge over its private switchboard and reply with `/verify CODE` within five minutes to prove control of the CrossTalk account. It remains ineligible until the server confirms the forward and allow lists. Local block/delete policy overrides this path. The challenge is not retained in chat history; it is not cross-platform identity binding.
- One authenticated private switchboard per eligible contact (or a restricted verification-only conversation for a reverse applicant) with bounded handles, text frames and ACK/NAK. No group switchboard is bridged. The runtime generates per-driver unique event IDs; the legacy protocol has no reliable global stable incoming message identifier for cross-session deduplication.
- Separate Telegram and MSN workers use the transactional router and persistent delayed queue. Known pre-send failures or explicit structured Telegram rate-limit responses may safely return to the pending state. An ambiguous write/response is recorded unknown and is not automatically repeated. Group target validation occurs at startup and immediately before sending. A newly enabled group requires fresh startup validation.
- The web development key and plaintext legacy transport are not appropriate for production without additional safeguards.

## Verification boundary
Local tests exercise protocol frames over a real local socketpair and a deterministic HTTP fixture. They do not prove that CrossTalk's public service accepted login, that Telegram delivered a message, or that Minecraft/TGBridge is connected. Real message validation requires a reachable network, dedicated CrossTalk robot account with test contacts, a dedicated Telegram bot and separate test group(s), plus actual service observations. The original local development runner could not resolve the CrossTalk dispatch host. Windows Actions subsequently authenticated the dedicated robot and synchronized an empty roster successfully. No chat was sent or forwarded.


## Windows GitHub Actions dedicated login check

The Windows connectivity probe negotiated an actual MSNP9 version on the .xyz dispatch and obtained an actual HTTPS Nexus response. The discovered approved login endpoint returned HTTP 500 to an unauthenticated GET. That is not a login test and is not evidence that the dedicated account is invalid.

The opt-in dedicated login workflow accesses only two temporary repository Actions secrets: `SKYSKI_CROSSTALK_ACCOUNT` and `SKYSKI_CROSSTALK_PASSWORD`. It runs the existing `check-crosstalk-login` command on Windows and prints success counts or fixed error reasons, not credentials, roster names or messages. It does not send a message. Only an explicit change to `tools/crosstalk-login.request` on develop (or manual launch if available) starts the workflow. Remove temporary secrets after verification. Do not put account information into the request file, source, commit messages, or logs.


On 2026-12-20, the dedicated Windows login workflow [passed](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50586625291) with a real account. The service returned an empty contact list (count 0). This demonstrates the login and initial synchronization boundary, but not real messages, nonempty contacts or Telegram groups. The accompanying [49-test CI matrix](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50586625266) passed all five jobs.


## Identity control boundary

MSN identity commands are accepted only in the eligible contact's authenticated one-to-one Switchboard. Telegram identity commands are accepted only for direct human private messages with matching positive sender/chat IDs; ordinary private messages, group commands, forwarded messages, topics and bot senders cannot redeem a binding. Private control replies are never placed in the relay outbox; failures do not automatically repeat an ambiguous send. The initiating account supplies the exact target platform ID; only the specified independently authenticated target can redeem the SHA-256-hashed five-minute single-use token. A link cannot merge two identities on the same platform. Revocation, group changes and loss of MSN eligibility cancel relevant requests. No identity link authorizes additional room/history/admin access. Linked names use observed Minecraft > Telegram > MSN, never claimed nicknames. Minecraft requires a trusted server-side online-mode UUID source; a TGBridge bot message is not player identity proof. The adapter contract is disabled by default and no public HTTP endpoint grants Minecraft identity. Existing legacy plaintext transport limits still apply.
