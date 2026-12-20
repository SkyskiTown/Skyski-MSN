# Skyski-MSN

[English](README.en.md) | [需求与验收标准](docs/REQUIREMENTS.md) | [开发状态](docs/STATUS.md)

> **开发中，尚不可上线。** 当前版本是全新实现的离线开发基础。已实现房间路由、持久队列、Web 管理基础和 Telegram 群组 API 适配器；尚未完成 CrossTalk 真实登录、联系人同步及全链路联调。没有使用旧版实现。

## 下一步计划

1. 完成真实 CrossTalk 登录认证、服务器重定向、联系人状态、私聊会话生命周期。
2. 将 Telegram 和 CrossTalk 适配器接入实际运行监督器，使用专用测试群组验证双向转发。
3. 完成现有 TGBridge、双端身份绑定与 Console SSO/二步验证集成。
4. 完成管理、自动恢复、Windows 一键安装、Debian Docker 部署及各模块独立验收。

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

仅从本机访问 http://127.0.0.1:8776 。在另一终端显示刚生成的密钥，登录后可管理本地房间和历史。请勿公开管理端口或密钥。当前管理端使用临时开发密钥，**不是** Console 的统一登录。消息回复只进入本地持久化队列；不会发送到外部。

## Debian / Linux Docker（开发）

在宿主机使用私密的随机密钥，运行 `docker compose up -d --build`。配置采用 Linux host 网络，服务只监听回环地址；具名卷保存数据库。Windows 应使用原生 Python 开发方式。容器用于本地开发，不是正式一键安装程序。当前环境未安装 Docker，容器测试交由 CI 执行。

## 只读连接预检查

```sh
python -m skyski_msn preflight-crosstalk
python -m skyski_msn preflight-telegram --bot-id YOUR_BOT_ID --group-id YOUR_NEGATIVE_GROUP_ID
```

将占位符替换成自己的机器人 ID / 群组 ID，通过环境变量 `SKYSKI_TELEGRAM_TOKEN` 提供 Telegram Token。CrossTalk 预检查只进行 Dispatch 协议版本协商，不登录；Telegram 预检查不取走更新、不修改 webhook、不发消息。预检查成功不代表实机互联成功。请使用独立的测试账号与群组。

旧版分支保留在 `archive/outdated/main` 和 `archive/outdated/develop`。正式版尚未发布。
