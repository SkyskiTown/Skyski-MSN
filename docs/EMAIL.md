# Skyski Suite Email 接入（开发版）

这不是 MSN 服务端，而是现有 Email 后端与共用 MSN 客户端之间的私有 HTTP 适配器。CrossTalk 仍是首选直连，自建服务仅为显式选择的备用，Escargot 不再接受。适配器与 Telegram 使用同一 ClientRuntime/SQLite 投递模型；不得开启两个进程同时写同一出站库。

## 已对接的现有接口

按 Suite Email 开发分支源码 `d98bf98192081b2eab7a09a3c57d09e31d85123f` 的 `apps/email/instant_messaging.py` 和工作区 UI 核对：

- 普通用户：`POST /v1/im/contacts`、`/v1/im/send`、`/v1/im/history`。Email 后端已从登录会话确定 `email:<用户ID>`；本适配器只接受受信任后端持有网关密钥的请求。
- 管理员：`POST /v1/admin/grant-snapshot`、`/v1/admin/grant-version`、`/v1/admin/grant`、`/v1/admin/revoke-actor`。授权同时核对 SQLite 持久化的全局授权版本、actor 版本；冲突 HTTP 409，必须重新读取并明确操作，不自动重试。
- 联系人目录由本地账号配置中的 `allowed_peers` 产生，不从公共服务自动公开全部联系人。Email 每位用户仍须独立获准；一个服务/账户的授权不能迁移到另一个服务/账户。删除或更换配置中的联系人/账户后，重启将撤销已删除路由的 Email 授权并取消未派发任务；重新加入联系人不会恢复旧授权。
- 账户撤权取消所有该 Email actor 的 pending 任务；即使原来没有授权也推进版本，阻止滞后授权。已开始的网络操作不可召回。原 Email 的 Console 撤权同步机制需在实际组合环境验证。
- 普通用户只能查询本人且当前已授权的联系人及对应出站状态。当前历史接口**只提供该用户的出站任务状态**，正文以占位符显示，不保留已认领/取消消息的内容，入站历史尚未接入 Email。ACK 表示服务器确认，不是接收者已读。
- 现有 Email 请求不包含 request_id，后端不自动重试发送。本接口也不重发；每次旧版独立 POST 仍是新任务。新调用者可显式传入唯一的 `request_id`（按 actor 去重，相同 ID 不同正文/路由返回 409）；旧 UI 的请求级幂等仍需在后续 Email 更新中实现。发生超时或状态不明时应查历史，不能直接重发。
- 按 MSNP 1200 字节 MIME 载荷上限校验消息（不是 1200 个汉字，Email 旧界面允许输入 4000 字符，超限请求会拒绝）。
- 当前 API 不支持旧 Bridge 的 Telegram 联系人路由，也不迁移旧 Bridge DB；Telegram 独立绑定使用现有 Telegram 适配器。未修改 Suite 和旧 Bridge 仓库。

## 本地联调方式（非生产部署）

1. 先停止旧 Bridge 私有 API 和传输，备份配置及旧数据库。使用一个单独的私密目录和**新客户端出站库**。旧 Bridge 的数据库、联系人、用户授权不能直接导入或替换；管理员需要明确重新授权。
2. 将 `config.example.json` 复制为本地 `config.json` 并填入经过确认的 MSN 帐户、服务端认证地址及允许开放的联系人。不得将真实凭据提交到仓库。当前 CrossTalk 认证地址仍是候选，未核实前不要输入真实密码。
3. 在 Email 后端和新适配器的私有进程环境中设置同一对不同的 `BRIDGE_IM_GATEWAY_KEY` 和 `BRIDGE_IM_ADMIN_KEY`。每个应使用独立、安全随机生成的 32–256 位 URL 安全字符，不与 Console/Email 其他密钥共用；不在浏览器、命令行参数或日志中暴露。Email 开启 `BRIDGE_IM_ENABLED=true`，并将 `BRIDGE_IM_PORT` 设置为相同端口（默认 8765）。
4. 先保持离线，验证联系人注册、授权、拒绝、入队与撤权。下面的命令**不登录 MSN、不会启动 MSN 服务端**，只启动私有 Email 适配器：

   ```sh
   python email_adapter.py --config config.json --outbox private-data/outbox.sqlite
   ```

5. 在认证端点及许可核实、账户已获批准并完成离线检查后，停止上述进程，可显式添加 `--connect crosstalk` 作一次前台登录，输入确认词及本地隐藏密码。备用则需显式改为 `--connect selfhost`，不会自动切换。运行过程中根据当前连接状态、联系人权限与聊天就绪状态派发持久化任务；只有服务器 ACK 才标记 sent，unknown 不重投。历史 MSNP TCP 不加密，避免发送敏感信息。
6. 适配器仅监听 IPv4 127.0.0.1，用不同 Bearer 密钥区分网关和管理角色，拒绝非回环 Host、浏览器 Origin、重复 JSON 字段、超限请求，禁止访问日志及原始异常输出。它不是面向用户的 Web 登录服务，不能公开端口或代理到公网。Email 与适配器目前需要同一网络命名空间；普通分离 Docker 回环并不互通。新的 [统一宿主](UNIFIED-HOST.md) 可在一个进程同时启用 MSN、Email 及 Telegram，并提供本机 Web 管理。独立 Windows 桌面程序与实际部署仍待验收。

停用 Email/Console 用户后，已有任务的撤销依赖 Email 成功通知本适配器。两端失联、轮询尚未发现停用的窗口中，先前已入队任务可能发出；需要立即停止外发时，应先停止 MSN 传输。未知投递不会自动重试。出站库未加密，待发送正文及状态信息需通过私人目录、ACL 和备份权限保护（见 [OUTBOX](OUTBOX.md)）。

## 验证边界

本地回归使用实际 HTTP 回环监听、真实 SQLite、真实单线程运行时和本地 socketpair MSNP 字节流。覆盖双密钥、伪造 actor 命名空间、错误 Host/Origin、授权双版本和全 actor 撤权、跨服务隔离、历史访问隔离、重复请求 ID、配置更改、旧 v1 库迁移、队列至 MSG/ACK、未知状态和关闭。另有可选跨仓库联调工具（需要 Suite 源码及其 Python 依赖）：

```sh
python tools/check_suite_email_integration.py --suite /path/to/Skyski-Suite
```

本地已运行该工具，执行原版 Email 的 IM 路由处理函数和 `requests` HTTP 传输，包括管理员授权、普通用户发送、历史状态与停用账户撤权。测试身份、Email 数据库及 MSN 对端使用合成样本，未运行完整 Email 应用、浏览器、中间件、Console 服务或 Docker。没有在公共 CrossTalk 或 Telegram 服务登录/发送；未完成正式端到端验收。
