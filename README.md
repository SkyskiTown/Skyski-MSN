# Skyski-MSN

**统一 MSN 客户端：首选直接连接 CrossTalk，自建 MSN 服务仅作为备用。** 两者共用 MSNP 客户端、消息桥接和管理界面。Escargot 已取消接入；使用 CrossTalk 不需要安装、启动或依赖自建服务。

## 下一步计划

当前优先完成 **Telegram ↔ CrossTalk**，暂缓 Minecraft、Email 与自建备用服务。实际账号验收步骤与安全前置条件见 [Telegram/CrossTalk 验收](docs/TG-CROSSTALK-ACCEPTANCE.md)。在本机使用 `python msn_console.py --preflight-crosstalk` 可先检查官方 Nexus 与 MSNP9 版本协商；不需要账号、密码或其他配置，不进行实际登录。

1. 完善共用客户端并确认 CrossTalk 官方现行认证端点与第三方客户端使用规则。使用经许可的测试账户正常联调登录、联系人、双向消息、退出与单次重新登录（不做公共服务压力测试）。
2. 完善独立的自建备用服务，验证其兼容共用客户端。备用服务独立部署、默认不启用，不自动转移公共服务的账号、密码、联系人或未确认消息。
3. 接入 Telegram 双向桥接、Skyski Suite 的 Email / Console 及 Spigot 26.3 Minecraft 身份；完善独立跨平台绑定、自动添加联系人及聊天授权。统一名称按 MC > TG > MSN，Email 不参与显示名。MSN 授权独立于邮箱权限；验证投递、去重、权限撤销和断线恢复。见 [跨平台身份与绑定设计](docs/IDENTITY-BINDING.md)。
4. 完成 Windows 图形管理和 Linux Docker/Web 管理，界面风格与现有 Email 项目协调。通过完整安全审查、跨平台实机、集成及真实服务功能回归后，才发布正式版本。

## 当前进度：统一宿主、本机 Web 管理及桥接

- `msn_client.py`：共用 MSNP8/9 客户端，实现派发/通知/聊天连接、联系人同步、显式允许的私人会话、纯文本消息与确认事件。
- `crosstalk.py`：首选公共服务的兼容入口；`service_profile.py` 固定 CrossTalk 候选端点、独立配置备用服务的地址及端口。
- `connection_manager.py`：同一时刻只连接明确选择的一个服务，切换和重新登录使用全新连接标识及单独输入的凭据。旧连接指令无法路由至新连接；未知投递不自动发送第二次。
- `client_runtime.py`：由单一后台线程管理协议连接，提供线程安全的命令、联系人视图、状态及事件接口；启动本身不会连接服务。
- `identity_book.py`：独立持久身份库、MC > TG > MSN 显示名称选择、按认证来源分隔身份、定向一次性证明与双端确认；已接入本机 Web 签发、TG、获准 MSN 私聊及专用陌生 MSN 验证会话；明确启用自动添加的定向证明经过服务器 FL/AL 完整确认后可开启聊天，TG 来源也需先提交证明才可自动授权。MC / Email 真实验证适配器仍待开发。见 [身份与绑定](docs/IDENTITY-BINDING.md)。
- 新添加 MSN 好友尚未收到在线状态时显示“状态待确认”；通过服务端 FL/AL 完整确认及本地授权后，允许一次普通会话邀请，等待正确对端加入后才发送。未知状态下邀请失败不会循环重试；成功加入的会话才重新获得下一次普通邀请机会，明确离线/隐身会取消在途旧邀请。
- 同一获准好友同时发起私聊时，在本地 CAL 尚未发出前优先接收已到达的有效邀请；双方均已发送 CAL 时按规范化账号排序消解未加入会话的冲突。保留已建立或有未确认消息的会话，迟到的 XFR 不再复活被替代的请求；不重复发送未知消息。
- 已建立的普通私聊在真正空闲 5 分钟后回收；配置的聊天槽位全满时，优先释放至少空闲 1 分钟的最旧普通会话，不主动中断待 ACK、正在握手、绑定验证、半帧或分段组装中的会话。
- 在 `config.json` 的 `crosstalk` 或可选 `selfhost` 账户配置中设置 `"max_sessions": 16`（整数 1–128，未配置默认为 16，重启后生效）。这是客户端资源保护，不是已验证的官方 CrossTalk 配额，也与联系人总数无关；首次真实联调建议保留默认，按实际服务器能力和资源适量调整。
- TG → MSN 调度一次查询当前 Bot、账户及授权版本的每条路由最早待发任务，每轮最多检查 32 条路由并轮转；每个联系人维持 FIFO，先读取 TG 控制命令。实际取得进展后下一次长轮询缩短到 1 秒，否则保持 5 秒。
- `outbox.py`：可选 SQLite 持久化任务、Email/Telegram 用户独立 MSN 授权、幂等请求、一次性派发及 ACK 状态；不自动启用或重投未知任务。
- `telegram_bot.py` 与 `telegram_bridge.py`：Telegram Bot API HTTPS 客户端、显式私聊绑定以及双向桥接适配器；仅离线回归通过，未进行真实 Bot 联调。
- Telegram 实网联调前可在本机（已设置私有 `TELEGRAM_BOT_TOKEN`）执行 `python msn_console.py --preflight-telegram <Bot数字ID>`，只读验证 Bot 身份和 Webhook 状态，不获取、确认或发送消息；Web 管理显示固定故障诊断，排除故障后可单独重新启动已停止的 Telegram 适配器，保持 CrossTalk 会话及原数据库。
- Telegram 适配器启动、手动恢复及 API 故障恢复时只读检查 Bot 身份和 Webhook；已设置 Webhook 时暂停长轮询并显示明确原因，不修改其配置或确认更新。单条发送若收到结构化且错误码匹配的 Telegram 400/403 拒绝，只记录该条未送达并继续其他消息；认证、轮询、无效响应及未知结果仍按原规则处理，不自动重发。
- MSNP 私聊入站支持候选 CrossTalk 源码中的分段文字格式：按消息 ID 完整重组后才交给绑定验证和桥接，限制片数、大小、并发及等待时间。在线轮询不会阻塞等待同一 TCP 帧的后续片段；出站仍保持旧版 MSN 单条 1200 字节含 MIME 头的保守限制，不自动拆分。
- 在线 TCP 流中已完整解码的帧先于其后方的超时半帧按序处理；有效 ACK 不会仅因尾部半帧超时被丢弃。普通聊天及通知事务在已解码的有限缓冲耗尽后仍执行原超时；身份验证和撤权不延迟。后台有已解码积压时取消每帧之间固定 50 ms 的队列等待，仍在每轮先处理一条管理命令。
- Telegram 工作线程遇到本地 MSN 命令队列暂时满载时自动退避恢复；若 Telegram 发送已完成但本地结果写入暂忙，只补写该投递元数据，不重复 HTTP 发送。/status 按当前绑定区分 MSN 离线、同步中、其他账户、好友不可用、私聊握手/就绪与双向待发数量。
- TG → MSN 尚未认领的待发任务自本地入队 24 小时起过期，清除正文、保留幂等请求编号，/status 明确显示未发送的过期结果；不改变 Email 的待发保留规则或已经开始的投递。
- TG 收件采用独立 SQLite 待发队列，已授权普通私聊最长保留 24 小时；实际派发复查授权及在线好友资格，未知结果不重投；Telegram 临时网络故障自动恢复，不重新登录仍在线的 CrossTalk。长时间休眠后避免过期高游标误确认随机新编号；旧库/时钟歧义暂停 Telegram 并提供安全恢复说明。详见 [Telegram](docs/TELEGRAM.md)。
- `email_adapter.py`：兼容现有 Suite Email 私有 IM 接口、双密钥与独立授权、版本冲突、整用户撤权、队列派发及出站状态。入站历史、旧 UI 请求去重及完整 Email/Console 联调仍待开发。
- `outbound_policy.py`：参考 CrossTalk 条款的本地统一出站检查及防刷屏规则，支持管理员追加短语和域名拒绝清单。见 [MSN 出站内容规则](docs/OUTBOUND-POLICY.md)。
- `unified_host.py` 与 `management_web.py`：单一 MSN runtime、Email 和 Telegram 工作线程、本机 Web 管理及显式连接，默认不登录；Dockerfile / Compose 为 Debian/Linux 开发部署。
- `client_config.py` 与 `msn_console.py`：无密码配置与本地交互式诊断入口，用于后续经许可的真实服务普通功能联调；没有 Web 监听或默认登录。
- `passport_twn.py`：明确指定 HTTPS 认证地址，证书和主机名验证、不跟随认证重定向；`crosstalk_preflight.py`：显式无凭据核查 Nexus 返回值以及 MSNP9 支持，仅检查已知固定入口，不追随服务广告地址。
- `msnp_*.py`：协议编解码和传输，按服务和端口角色核验跳转地址，CrossTalk 不允许连接私有 IP。
- `tests/`：独立协议帧、局部套接字、故障注入、权限及服务切换回归，无需容器、数据库、真实账户或公共服务。
- `upstream.json` 与 `tools/audit_candidate.py`：保留 AZUL 候选镜像的可追溯源码核验，不安装、不执行、不部署 AZUL；旧自建实验留在 Git 历史中。

**当前仅完成离线协议和管理核心验证。** MSN 联系人添加、删除、屏蔽和解除屏蔽已实现离线协议及 Web 管理，绑定语句自动添加与 TG 双向动态授权已通过离线协议测试；均尚待真实服务验收。见 [联系人管理](docs/CONTACTS.md)。 自建备用服务端本身、真实 CrossTalk 账户联调、Telegram 真实服务、真实 Email/Console 组合联调、独立 Windows 桌面 GUI 及真实 Linux Docker/Web 部署尚未完成验收；不能作为生产版使用。

调用示例及边界见 [共用客户端架构](docs/CLIENT-ARCHITECTURE.md)、[后台运行及本地联调](docs/RUNTIME.md)、[持久化投递与独立授权](docs/OUTBOX.md)、[Telegram 桥接](docs/TELEGRAM.md)、[Email 接入](docs/EMAIL.md)、[统一宿主及本机管理](docs/UNIFIED-HOST.md)，历史协议审查见 [直接客户端审查](docs/DIRECT-CLIENT-AUDIT.md)。

完整项目复查结果与未验收功能见 [全量审查记录](docs/FULL-REVIEW.md)。

## 离线回归

Python 3.11 或 3.12，无额外运行依赖（候选 AZUL 源码核验需要 Python 3.12）。

```bash
git clone https://github.com/SkyskiTown/Skyski-MSN.git
cd Skyski-MSN
git switch develop
python -m unittest discover -s tests -v
python msn_console.py --config config.example.json --check-config
```

**这不是生产部署教程。** 不应在 CI 中输入真实凭据或连接公共服务。

CrossTalk 派发域名为 `ms.msgrsvcs.ctsrv.xyz`；认证候选地址 `https://ctas.login.ugnet.xyz/login2.srf` 来自固定镜像的设置与 HTTP 路由，尚未核实为现行生产 HTTPS 端点。未确认前不要使用真实密码。历史 MSNP TCP 未加密，即使密码通过 HTTPS 发送，通知令牌与聊天内容仍可能暴露；必须显式接受风险，不用于敏感信息。登录可能让其他旧客户端会话下线。

旧 Bridge 和 Suite 仓库不受本次改动影响。
