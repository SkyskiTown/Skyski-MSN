# 统一运行宿主与本机 Web 管理（开发版）

**启动宿主不是启动 MSN 服务端。** 共享 ClientRuntime 是 CrossTalk / 自建备用客户端；首选 CrossTalk，备用必须由所有者显式选择，绝不自动切换。未核实 CrossTalk 当前正式认证端点之前，不要输入真实密码。

## 功能

- 同一进程、单一 ClientRuntime、单一持久化出站数据库；MSN 协议、Email 私有 HTTP 网关与 Telegram 桥接分别处理，所有 MSN socket 和出站库仍由单一 owner 线程拥有。
- 独立工作线程防止 Telegram 长轮询阻塞 MSN 协议轮询，Telegram API 临时故障或本地 MSN 命令队列暂忙时显示 recovering，使用有上限的指数退避及 Telegram 有效限流等待自动恢复，不更换 MSN 连接、不重复发送结果未知的消息；TLS、认证、冲突、无效响应和本地存储等永久错误显示 failed，并提供固定诊断。排除原因后可点击“仅重试 Telegram”启动已退出的工作线程，不影响原 MSN 登录、游标及持久化授权；Token 或配置变化仍须正常停止宿主。/healthz 在适配器恢复、启动或失败时返回 503，但本机管理、MSN 本地聊天和其他正常适配器仍可使用。管理员仍须明确登录已断开的 MSN 账户，不会自动回退到自建服务。Email 派发器异常停止时拒绝新增发送请求，仍保留状态查询和撤权入口。
- 本机管理界面支持连接、断开、联系人列表、打开私人聊天、文字发送、事件/ACK、Telegram 私聊授权及撤权。连接/发送绑定当前连接代次，旧界面命令不会发送到另一个服务。Email 用户级授权继续在原 Email 管理界面执行。支持 MSN 服务端联系人添加、删除、屏蔽、解除屏蔽的离线协议流程（真实服务尚待验收）；已接入本机一次性验证码签发、跨平台身份列表、显示名称优先级；基于明确的定向身份验证自动添加陌生好友及 TG 动态授权已完成离线验证，仍待真实服务验收。Telegram 授权不等于 MSN 服务端联系人变更。见 [联系人管理](CONTACTS.md)。
- 静态 Telegram 私聊绑定须指定已经开放的 MSN 联系人，并由管理员单独授权。动态绑定经定向双端证明和好友确认后，可从 Web 及 TG 查看状态和撤权；离线动态绑定亦可撤销。重新启用 Telegram 时核对配置，撤销已移除或更改的绑定（包括旧 Bot 的绑定），取消相关未派发任务；不恢复旧授权。仅关闭 Telegram 功能不主动撤销既有授权。
- 启动默认离线，不发起 MSN 登录；只有显式启用 Telegram 时才连接 Telegram API。关闭时停止接受请求、停止适配器并等待工作线程退出，再关闭 MSN 连接和数据库。已开始的 HTTP/MSNP 写入不能撤回；网络调用超时/未获 ACK 时不得盲目重发。

## Windows 或 Linux 本地运行

先在私人目录中建立配置，可从 `config.example.json` 复制为本地 `config.json`。认证地址仍需核实；没有真实账号联调时仅作离线管理测试。请自行设置一个安全随机的、独立 32–256 位 URL 安全字符管理密钥，私下写入进程环境变量 `SKYSKI_MSN_ADMIN_KEY`。可以本地使用 Python 的 `secrets.token_urlsafe(48)` 生成。不要提交或分享真实密钥。

```sh
python management_web.py --config config.json --state-dir private-data
```

目录需要仅所有者可访问（POSIX 0700 / Windows 私人 ACL）。打开 **http://127.0.0.1:8776/**，输入独立管理密钥解锁。选择 MSN 服务、核对认证地址、明确接受旧版 TCP 风险、输入密码后才进行一次登录。仅使用本机或受信任 SSH 本地端口转发；不将界面反代到公网，不修改监听地址。请使用精确的 127.0.0.1 而非其他主机名。

身份绑定：TG 私聊发送 /id 后，刷新身份列表，选择“新联系人”或已验证的源身份，输入目标 Telegram 数字用户 ID / MSN 地址并签发绑定码。陌生 MSN 目标须勾选自动添加。现有联系人的绑定须先从所选源身份私聊发送，再从目标身份私聊发送；不要将验证码发到群聊或其他联系人的聊天中。刷新身份查看关联结果，关联成功不代表聊天权限已启用。详见 [跨平台身份与绑定](IDENTITY-BINDING.md)。

管理页面发出一次显式登录，HTTP 返回 202 表示请求已提交；登录状态、同步、聊天 ready 与最终 ACK 在页面显示。锁定界面会清除浏览器记忆的管理密钥和消息视图，不会断开宿主或其他窗口。页面事件只保存在运行时内存，事件过期时显式提示重新同步；直接 Web 发送目前不是持久化桥接任务。超时不确认成功，勿自行重发。正文或显示名作为文本呈现，不作为 HTML。

- `--enable-email`：启动同一宿主内的 Email 回环 API，默认端口 8765。设置独立且不同的 `BRIDGE_IM_GATEWAY_KEY` 与 `BRIDGE_IM_ADMIN_KEY`，不能复用 Web 管理密钥，也必须遵循原 Email/Console 密钥隔离要求。参见 [EMAIL.md](EMAIL.md)。
- `--telegram-config telegram.json`：显式启用 Telegram 轮询。参考 `telegram.example.json`，修改绑定使其与实际配置联系人一致，在私有环境设置 `TELEGRAM_BOT_TOKEN`。配置文件不允许 Token 字段。启动宿主后，在管理页面刷新 Telegram 授权列表并独立授权；真实 Bot/真实 MSN 组合联调仍待完成。
- 可通过 `--management-port` / `--email-port` 修改端口；接口仍只监听 IPv4 127.0.0.1。每个 HTTP 连接有 12 秒总网络读写截止时间（另有 3 秒 socket 空闲超时）；超时关闭客户端 socket，不代表已交给运行时的操作被撤销。
- 按 Ctrl+C 正常停止。Linux SIGTERM 同样执行关闭流程。不在关闭完成前强制杀死进程，也不并行启动旧 Email 独立适配器或另一实例使用同一数据库。

本机 Web 管理在 Windows 也可以用普通浏览器运行；**尚未提供独立 Windows 桌面程序、安装包与后台开机服务。**

## Debian / Linux Docker

使用 Dockerfile 与 compose.yaml。容器运行共享客户端和私有管理界面，不运行 MSN 服务端。Compose 使用 Linux host 网络使 127.0.0.1 私有接口可被同一网络命名空间的 Email 调用；没有公网映射端口。不要使用普通 bridge 网络后把内部接口公开到公网。分离网络的 Email 容器及 Windows Docker Desktop 并非此配置的支持目标。

在项目目录创建私有的 config 与 data 目录：

```sh
mkdir -m 700 config data
cp config.example.json config/config.json
```

将自己的账户和允许联系人填入 `config/config.json`，设置本地私密 `.env`（权限 0600）：`SKYSKI_UID`、`SKYSKI_GID` 为可访问目录的非 root Linux 用户 ID/group ID，`SKYSKI_MSN_ADMIN_KEY` 为随机独立密钥。宿主机管理员和 Docker 管理员可以看到容器环境，故不将秘密放入 GitHub、镜像或公开日志。容器文件系统只读，data 为单独持久化可写挂载，config 只读挂载。

```sh
docker compose up -d --build
docker compose logs msn
```

默认只启动管理界面、保持 MSN 离线且不访问 Telegram。若需要 Email 或 Telegram，在本地 Compose 覆盖文件的 command 列表中保留原有四项参数，然后明确增加 `--enable-email` 和/或 `--telegram-config`、`/config/telegram.json`。并在私密 .env 添加对应密钥或 Bot Token。停止容器使用 `docker compose stop`，不要删除持久化数据目录。Docker 正常停止留出 60 秒等待外部调用和数据库关闭；极端 DNS / 网络中断可能超过该时限，不能保证外部调用即时取消。

例如远程 Debian 主机可经已有可信 SSH 会话将本地 8776 端口转发到主机的 127.0.0.1:8776，再在浏览器打开本机精确地址。管理 API 使用独立 Bearer key、精确 Host/Origin、专用请求头及 CSP，不使用 Cookie、浏览器持久存储或公网认证。它不是公用多租户 Web 站点；本机被入侵、代理配置不当或密钥泄露仍可影响账户安全。旧 MSNP TCP 内容和令牌可能明文传输；出站 SQLite 数据亦未加密。

## 回归验证

- 标准库测试：四组 Windows/Linux × Python 3.11/3.12。新增真实 HTTP 回环、单 runtime/两适配器共享、关闭/重启、授权和失效代次、跨源访问拒绝、Telegram 错误隔离、移除绑定撤权、长轮询停止。
- 可选真实 Chromium UI 检查：`python tools/check_management_browser.py --chromium /path/to/chrome`；仅本地合成账号，实际页面交互，桌面/移动宽度、发送与 ACK、授权、标记文本不作为 HTML、断开/锁定。需要 Playwright 与浏览器。
- Docker 实际构建/启动/停止测试：`bash tools/docker_offline_smoke.sh`；不连接公共服务。CI 启用二者，结果以该次运行记录为准，不把本机缺失 Docker/Chromium 的情况记作本机通过。
- 真实 CrossTalk 登录、Telegram Bot 及完整 Email/Console、不同实际 OS 上的图形体验、备用服务端本身尚未完成验收；当前为开发版。
