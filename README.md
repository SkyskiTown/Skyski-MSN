# Skyski-MSN

[English](README.en.md) | [需求与验收标准](docs/REQUIREMENTS.md) | [开发状态](docs/STATUS.md)

> **实验性开发版本，尚不可上线。** 已实现房间路由、持久队列、本机 Web 管理、CrossTalk MSNP9/TWN 登录及会话驱动、Telegram 群组适配器与运行监督器。已在 Windows GitHub Actions 上完成三个专用 CrossTalk 账号的真实登录、互加联系人、非空名单持久化、在线状态、双向私聊收发、房间 /rooms、/join、/switch、/leave 指令、同房间 MSN 联系人转发（真实收到消息，不回显发送者）及跨房间隔离（2026-12-20）；已完成两个真实私密非话题 Telegram 测试群与两位 MSN 联系人的双向群聊转发及跨群隔离验收。联系人增加、删除、屏蔽、解除屏蔽，以及真实反向申请者验证后自动添加均已完成专项真实验收。没有使用旧版实现。

## 下一步计划

1. 三个专用 CrossTalk 账号已通过真实登录、名单、私聊及多人房间转发/隔离；已完成指定真实 Telegram 测试群双向互联；真实 CrossTalk 离线补发、队列重启恢复及因真实套接字中断的监督器自动重连已验收；两个真实 Telegram 群聊双向互联与隔离已通过；下一步验证长时间双 worker 运行及其它管理和集成需求。
2. 已实现并真实验收 Web 管理 API 的联系人增删、屏蔽、解除屏蔽和 CrossTalk 账号控制证明后自动添加；管理页面视觉交互及常驻运行待验收。
3. MSN 与 Telegram 的双端身份绑定、解除绑定及名称优先级已实现，Telegram 发起 → MSN 接受与 MSN 发起 → Telegram 接受的真实双端专项验收均通过；Minecraft 的可信服务端适配器、TGBridge 实际互联与 Console SSO/二步验证仍待完成。
4. 验收真实断线恢复、Windows 一键安装、Debian Docker 正式部署及其余需求。

## 用途

一个 CrossTalk 机器人账号与多个 Telegram 群组互联。机器人以一对一私聊为 MSN 联系人的入口。每一个互联房间对应一个独立群组，不使用 Telegram 私聊、频道或话题作为转发目标。不接入 Email 聊天。

## 本地开发（Windows / Linux）

Python 3.11+，仅使用标准库。从仓库根目录执行：

```sh
python -m unittest discover -s tests -v
```

Windows PowerShell：

```powershell
$env:SKYSKI_MSN_ADMIN_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
python -m skyski_msn serve
```

Linux：

```sh
mkdir -p state
chmod 700 state
export SKYSKI_MSN_ADMIN_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m skyski_msn serve
```

仅从本机访问 http://127.0.0.1:8776 。使用同一启动终端环境中的随机密钥，登录后可管理本地房间和历史。请勿公开管理端口或密钥。当前管理端使用临时开发密钥，**不是** Console 的统一登录。使用 `serve` 离线模式时，消息回复只进入本地持久化队列，不会发送到外部。

## Debian / Linux Docker（开发）

在宿主机使用私密的随机密钥，运行 `docker compose up -d --build`。配置采用 Linux host 网络，服务只监听回环地址；具名卷保存数据库。Windows 应使用原生 Python 开发方式。容器用于本地开发，不是正式一键安装程序。当前环境未安装 Docker，容器测试交由 CI 执行。

## 只读连接预检查

```sh
python -m skyski_msn preflight-crosstalk
python -m skyski_msn preflight-telegram --bot-id YOUR_BOT_ID --group-id YOUR_NEGATIVE_GROUP_ID
```

将占位符替换成自己的机器人 ID / 群组 ID，通过环境变量 `SKYSKI_TELEGRAM_TOKEN` 提供 Telegram Token。CrossTalk 预检查只进行 Dispatch 协议版本协商，不登录；Telegram 预检查不取走更新、不修改 webhook、不发消息。预检查成功不代表实机互联成功。请使用独立的测试账号与群组。

## 实验性联机（真实 CrossTalk 与双测试群互联已验证）

仅使用专用测试账号及群组；不要使用日常账号密码，不要将密钥写进 Git、命令行参数、截图或日志。CrossTalk 官方主页发布过账号安全事故与重置密码公告，注册/登录前应查看最新服务说明。历史 MSNP9 通知与聊天线路为明文 TCP；仅 Passport 密码认证使用证书验证的 HTTPS。**不提供端到端加密保证。**

1. 先用 `serve` 创建并启用测试房间，配置真实 Telegram 群组负数 ID，然后停止 `serve`。
2. 在本机私密环境中设置 `SKYSKI_CROSSTALK_ACCOUNT`（机器人账号）、`SKYSKI_CROSSTALK_PASSWORD`、`SKYSKI_TELEGRAM_TOKEN` 和 `SKYSKI_MSN_ADMIN_KEY`。不要把真实值提交仓库。确认机器人具有读取测试群消息和发送消息的权限。
3. 执行真实账号登录检查（会登录并更新在线状态，但不发送消息；这不是只读探测）：

```sh
python -m skyski_msn check-crosstalk-login --acknowledge-legacy-plaintext
```

4. 登录检查通过后，使用真实机器人数字 ID 替换占位符，并在测试群启动实验性互联：

```sh
python -m skyski_msn run --bot-id YOUR_BOT_ID --acknowledge-legacy-plaintext
```

`run` 启动前核验所有已启用群组，拒绝话题、频道、私聊，以及未预检查的群组。有新启用群组时先停止程序，在离线管理端配置后重新启动。管理员界面仍仅本机临时密钥。失败状态不会冒充送达；明确未发送的请求进入延迟队列，不确定结果不会自动重发。服务端拒绝账号密码时停止自动重试，等待人工检查。

默认使用官方主站指南的 `.xyz` 服务配置；另有官方轻量站指南的 `.gay` 配置，可显式指定 `--crosstalk-profile gay`。如果服务重定向给独立后端 IP，默认拒绝未知地址；仅在独立核实其属于 CrossTalk 后通过 `--approved-server-ip` 指定。不会跳过 TLS 验证或自动向陌生 Passport 域名发送密码。

### 联系人管理

联机运行时，管理员可在本机 Web 管理页面查看联系人及状态、添加、删除、屏蔽、解除屏蔽；操作以服务端完整名单确认结果为准。尚未加入名单的反向申请者可在添加机器人后，与机器人私聊发送 `/verify`，收到短时随机验证码后，在同一私聊中按照提示发送 `/verify 验证码`（五分钟内）。确认账号控制权且服务器保存联系人后才开放正常私聊和房间指令；管理员删除或屏蔽的联系人不能通过这个流程绕过限制。验证不需要提供账号密码，也不代表 Telegram / Minecraft 跨端身份绑定。

### 跨平台身份绑定

绑定完全自愿，不改变房间参与权限或历史访问权限。分别在 MSN 和 Telegram 与机器人私聊发送 `/identity`，获取各自的准确账号 ID。发起方发送 `/bind telegram 数字ID` 或 `/bind msn MSN账号`，机器人只向发起者私聊回复五分钟内有效的一次性验证码。在指定目标账号的机器人私聊中发送 `/bind accept 验证码` 才会完成绑定。`/bind cancel` 取消本人发起的请求，`/unbind` 解除当前平台身份与其他平台的绑定。不要把验证码发到群里；不需要提供密码。Telegram 私聊仅受理身份控制指令，不转发普通私聊，也不接入 Email。绑定后的显示名称优先 Minecraft > Telegram > MSN；历史原始记录不会重写。管理员可以在联系人与身份页面查看绑定关系或解除绑定，不能直接强制建立关系。Minecraft 仅已有可信 UUID 适配器接口与本地测试，尚未开放真实命令，不信赖 TGBridge 转发文本中的昵称。

详细见 [连接设计及验收限制](docs/PROTOCOL.md)。

旧版分支保留在 `archive/outdated/main` 和 `archive/outdated/develop`。正式版尚未发布。
