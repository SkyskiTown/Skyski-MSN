# 共用 MSN 客户端与备用连接管理

## 开发方向

- 主服务：直接接入 CrossTalk 公共 MSN 服务。
- 备用：自建 MSN 服务，独立部署，与主服务共用客户端。是否启动、配置、切换由管理员明确决定；不是主服务的依赖。
- 删除 Escargot 开发计划以及当前运行代码中的该服务路由。
- Telegram 双向桥接与 Email 独立授权已有离线适配器；后续进行真实 Email/Console 联调、Windows GUI、Linux Docker/Web 管理。

本阶段没有启动任何服务器，没有公共服务真实账户联调。允许自建服务配置并不等于备用服务器已完成建设。

## 结构

```text
Windows GUI / Linux Web (planned) / Telegram / Email (offline adapters)
                    |
               ClientRuntime
                    |
            ConnectionManager
                    |
               MsnClient
                    |
       selected ServiceProfile (one active)
             /                 \
        CrossTalk        self-host backup
```

`ServiceProfile` 区分服务、派发/通知/聊天端口、精确的认证 URL 和明确批准的重定向 IPv4。CrossTalk 端点固定且不允许私有网络。自建服务由管理员配置独立域名与认证 URL；其 TCP 私有地址仅在显式启用 `allow_private_network=True` 时允许 RFC1918/loopback，禁止 link-local、保留地址等。运行时固定已验证的派发 DNS IPv4，不根据服务器过来的跳转任意解析其他域名。认证 URL 使用系统信任的 TLS 证书且检查主机名；不能绕过证书验证。鉴于 TCP 本身不加密，请只在接受风险的适当环境使用。

## 离线配置示例（不连接任何服务）

下面使用保留的示例域名，不是部署脚本。自建服务的端口与认证路径须符合后续实际服务实现；将示例主机替换为**你的服务器地址**。必须先确认 CrossTalk 官方现行认证端点。以下代码不读取密码、不发起网络连接：

```python
from connection_manager import AccountConfig, ConnectionManager
from service_profile import AUTH_ENDPOINT, ServiceProfile

primary = AccountConfig(
    ServiceProfile.crosstalk(confirmed_auth_endpoint=AUTH_ENDPOINT),
    "primary@example.invalid",
    allowed_peers={"friend@example.invalid"},
)
backup = AccountConfig(
    ServiceProfile.selfhost(
        dispatch_host="msn.example.invalid",
        confirmed_auth_endpoint="https://login.example.invalid/login2.srf",
    ),
    "backup@example.invalid",
    allowed_peers={"backup-friend@example.invalid"},
)
manager = ConnectionManager(primary, backup)
assert manager.active is None
```

备用配置可省略。后续适配层使用 [ClientRuntime](RUNTIME.md)，由它创建单一所有者线程并序列化命令；直接使用 ConnectionManager 仍须由可信的单一所有者线程调用。Web/GUI 必须先完成用户身份认证及管理员角色校验。连接引用是路由隔离标识，不是用户授权凭证。此代码尚未实现 Web 会话或长期凭据存储。独立 Email 用户级授权见 [Email 适配器](EMAIL.md)。

## 连接、发送和退出契约

- 显式 `connect("crosstalk", password=..., allow_legacy_tcp=True)`，或在主动断开当前连接后显式 `connect("selfhost", password=..., allow_legacy_tcp=True)`。不同服务应使用不同账户凭据；管理器不保存密码、不重试、不自动迁移。
- `connect` 只完成认证并发起联系人同步，返回 `ConnectionRef`。调用 `poll(ref)` 直到 `online`，再开聊天。定期 poll（至少每秒一次）。任何曾经的连接引用在断开后均不可用，即使账号相同、服务重新连接。
- `open_chat(ref, peer)` 仅对在线、服务器联系人及本地允许对象发起；等待 `ready` 事件后 `send_text(ref, peer, content)`，返回唯一的 `DeliveryRef` 和即时事件。
- 同一获准好友的双向邀请可能交叉。对端 RNG 在本地 XFR 返回或 CAL 发出前到达时，优先接受已到达的普通邀请；若已有 CAL 在途，使用双方规范化账号的字典序（较小账号发起，较大账号接受）处理尚未加入的出站会话。已经建立的聊天、等待 ACK 的聊天、验证专用聊天及正在接受的其他邀请不被重复 RNG 替换。接受新邀请后，仍须匹配并消费旧 XFR 响应，但不连接其旧票据；不同好友的请求互不取消。该策略仅确定本客户端行为，不能保证其他 MSN 客户端采用相同策略。
- 普通私聊与验证会话共用本地账户配置 `max_sessions` 槽位（默认 16，允许整数 1–128，重启生效，不是 CrossTalk 服务器配额）。已加入且无待确认正文、无接收缓冲/分段组装的聊天，5 分钟未收发时关闭；满额时至少空闲 1 分钟的最旧合资格聊天优先回收一个。关闭前重新检查本地缓冲和 TCP 可读性；不主动回收握手、验证、待 ACK、半帧及未完成文字组装。仅关闭对应聊天 Socket，不影响通知登录、其他会话或持久化任务。下一条消息可依当前授权正常重新开聊天。若全部会话活跃则等待槽位，不突破容量。TCP 关闭与远端新数据到达不能保证原子，远端未经客户端完整接收的内容无法保证恢复。
- 在线轮询中，已完整解码的有限帧队列在尾部半帧读超时前后仍按序交付；缓冲耗尽立即执行原读超时检查、关闭相应 Socket。普通聊天握手/ACK 及通知事务超时在已解码缓冲耗尽时复查，防止同一批次后方正确匹配的响应被前方其他完整帧吞掉；缓冲期间不继续 recv，不延长原截止时间。陌生人绑定证明截止和本地撤权仍立即生效。明确登录的阻塞读取规则不变；不能恢复未完整收到或解码失败的帧。
- 后续 poll 产生 `sent`（服务器 ACK、不是已读）、`unknown`（发送可能成功但未确认）、`message`（联系人、昵称、文本）等事件。每个事件携带连接引用；发送结果携带唯一应用级投递标识，旧聊天的数字事务号不能被当作全局唯一 ID。
- 本地允许名单通过 `set_allowed_peers(ref, peers)` 修改，撤销会关闭对应会话、拒绝原先尚未完成的邀请；重新添加联系人不会复活已撤销请求。名单在当前管理器生命周期内保持，不跨服务传播，未做磁盘持久化。
- `disconnect(ref)` 返回未确认消息及关闭事件，清除当前连接。通知连接异常会关闭客户端并抛出，`manager.last_events` 保存关闭前的事件与不确定投递。调用者必须在下一次连接前处理这些事件，不得自动重投。
- 不支持同时激活两个服务、后台自动切换、持久化消息重放、用户级权限管理、多人聊天、文件传输。备用服务需要真实独立部署后再验收，不能当前这套离线测试当作服务端实现。

## 本阶段审查

| 文件 | 改动与测试重点 |
| --- | --- |
| service_profile.py | 不可变服务配置；独立域名、认证 URL、角色端口、IP 校验、私有网络策略 |
| msn_client.py | 提取共享客户端，按明确选择的 profile 连接；原有 CrossTalk 协议测试保持；处理撤销和过期套接字 |
| crosstalk.py | 保留 CrossTalk 原有构造接口，仅作为共用协议实现入口 |
| connection_manager.py | 单所有者线程、服务/账号/连接代次隔离、投递 ID、断线不自动回退/重发 |
| msnp_dispatch.py | 只支持 CrossTalk 与 selfhost；撤销后重新授权不会复活在途邀请 |
| passport_twn.py | 更严格的认证 URL 字面校验，不接受隐藏空白等输入 |
| tests/ | 既有回归保留、新增真实本地 socketpair 备用协议帧、服务切换、授权撤销、连接异常、同账号跨服务隔离等 |

离线套接字测试使用独立编写原始服务端帧与注入 HTTPS 返回值。测试不会连接外部服务，不代表真实 CrossTalk 或自建服务端已上线。后续必须确认实际服务协议、正常功能联调与综合安全审计。
