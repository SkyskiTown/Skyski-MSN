# 直接客户端审查与验收边界

**后续方向更新：** CrossTalk 为首选，自建 MSN 为独立备用；共用客户端与连接管理的最新契约见 [共用客户端架构](CLIENT-ARCHITECTURE.md)。本页保留第一轮协议审查记录，Escargot 不再纳入后续开发。

## 来源与范围

本轮从用户原有的 [Skyski-MSN-Bridge 固定提交](https://github.com/SkyskiTown/Skyski-MSN-Bridge/tree/c1b12948c8ddfbff79ac4eb0cf0785b21227d98b) 提取协议模块，非复制 AZUL 服务端。AZUL 第三方镜像由 upstream.json 固定版本，仅用于参考协议格式；官方当前源码与公共实例尚未得到验证。旧自建服务端代码留在 b424c7e 的历史中，不再作为当前运行路径。

## 逐模块审阅及修复

| 文件 | 复核内容与修复 |
| --- | --- |
| msnp_login.py | 明确第三方客户端身份而非伪装 MSN Messenger；验证事务号、账号、阶段及跳转 |
| msnp_connect.py | 分开 DP 与 NS 白名单；显式允许 legacy TCP；禁止 DP 请求票据、重复重定向；失败关闭套接字 |
| passport_twn.py | 支持镜像 rver/wp challenge 与无空格的 Passport1.4 返回、opaque ticket；拒绝重复状态、注入、HTTPS 跳转和密码泄漏 |
| msnp_transport.py | 帧超时、发送边界、EOF、构造失败释放资源 |
| msnp_wire.py | UTF-8 好友名、TCP 分帧与字节长度、跨 MSG 分段重组、消息上限、重复 MIME header、错误编码和控制字符；默认 repr 不含票据与消息 |
| msnp_roster.py | 快照计数、群组、联系人阻止状态、第三方身份不虚构产品密钥、MSNP8 无参数 QNG |
| msnp_dispatch.py | 服务隔离、SB 端口、联系人与本地授权双重校验；不自动接入陌生邀请 |
| msnp_session.py | 单一联系人的 USR/CAL/JOI 或 ANS/IRO 会话；拒绝群聊与错误发送者；ACK 不代表已读 |
| crosstalk.py | 上述组件接线，DNS 解析后固定公网地址、独立端口、收发/授权撤销、同步/消息/心跳超时；一次登录，不自动重试 |

旧 Worker 的 Bridge 数据库/投递测试没有移植为虚假的直接客户端通过项，原测试保留在旧 Bridge 仓库。新测试基于固定镜像中的真实格式编写独立原始字节帧，不依靠被测编码器生成 server fixtures。以 socketpair 测试实际字节流，认证 HTTP 使用注入返回值；证书校验配置检查不是一次真实服务 TLS 握手。没有对公共服务发出任何测试连接，也没有验证真实账号。

## 客户端调用契约

- `CrossTalkClient(account, allow_legacy_tcp=True, confirmed_auth_endpoint=..., allowed_peers=...)` 仅在端点与风险确认后创建；可由运营者明确添加经核实的公网 IPv4 作为重定向例外。密码只通过 `login(password)` 传入，不读取文件或环境默认值。
- `login` 完成认证后发起 SYN；定期调用 `poll(timeout=0.5)` 处理状态直到 `online`。单线程所有者，不支持多个线程直接调用。每秒调用 poll；网络操作超时可能使单次 poll 超过其 select 等待参数。
- `open_chat(peer)` 请求已上线且获本地授权的联系人；收到 `("ready", peer)` 后可发送。
- `send_text(peer, text)` 返回 (事务 ID, 即时事件列表)，随后继续 poll 处理确认。ACK = 服务器确认，不是对端已读；NAK 或中途断线 = unknown，不自动重发。
- `set_allowed_peers(peers)` 更新授权并立即关闭撤销的会话，返回受影响事件。
- `poll` 发生通知通道异常时关闭全部连接并抛出异常；`last_close_events` 保留故障前已处理事件与不确定的未确认投递。正常结束调用 `close()` 并处理其返回事件。
- 未实现持久化去重、重新连接后自动恢复、群聊、离线消息、附件、头像和 P2P 功能。MSNP 不具有现代端到端加密；不能宣称密码 HTTPS 等于整个聊天安全。

## 真实服务验收门槛

确认官方连接与允许使用第三方客户端的规则；经批准在专用测试账户正常登录、两个方向发送与接收、退出及单次再次登录。再验证实际联系人状态、账号被拒绝不会触发循环、消息失败不会重复发送。其后逐个审查备用服务、旧 Bridge、Telegram、Email/Console、Windows GUI、Docker/Web 管理。当前未通过这些线上/集成验收，不发布生产版本。

## 跨平台首次 CI 修复

[首次直接客户端 CI 50432678186](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50432678186)：两个 Linux 任务通过，两个 Windows 任务失败。日志中的 test_valid 发生 Blob mismatch: sample.py：Windows 测试夹具由文本模式写入 CRLF，而 Git 转换为 LF。修复夹具使用二进制写入与独立 Git 配置，并新增换行不一致拒绝测试。没有放宽原始 Git blob 核验，也没有排除 Windows 测试。
