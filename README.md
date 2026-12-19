# Skyski-MSN

**开发目标：直接连接现有 CrossTalk MSN 服务，不自行部署 CrossTalk AZUL 服务端。** 本项目当前为实验性客户端协议核心，尚未通过公共服务真实账户联调，不能视为正式可用的 MSN Bridge。

## 下一步计划

1. 对照公开协议资料与固定的 CrossTalk 候选镜像，修复客户端认证、联系人、在线状态、私人聊天和消息确认。离线回归测试通过后，确认官方现行连接地址及第三方客户端许可。
2. 使用经许可的两个专用测试账号进行普通功能联调（一次登录、收发、退出、单次重新登录；不测试压力或反复失败重试）。不上传账号密码、票据或真实聊天记录。
3. 审查并移植 Escargot、Telegram 及原 Bridge 的持久化投递与权限机制；接入 Skyski Suite 的 Email / Console，独立授权，不默认开放联系人。
4. 完成 Windows 图形管理和 Linux Docker/Web 管理；通过各平台实机、权限隔离与完整消息路由回归后才考虑发布。

## 本阶段：直接客户端

- `crosstalk.py` 直接客户端：派发/通知/聊天连接、联系人同步、显式允许的私人会话、纯文本消息与确认事件。
- `passport_twn.py`：明确指定的 HTTPS 认证地址，证书和主机名验证、不跟随认证重定向。
- `msnp_*.py`：MSNP8/9 协议及传输。端口分别为 1863、1864、1865；仅接受经核对的公开 IPv4 重定向，不能自动连接内网或任意域名。
- `tests/`：独立协议帧、局部套接字、故障注入、认证与权限测试；无需容器、数据库或服务端。
- `upstream.json` 与 `tools/audit_candidate.py`：只保留候选镜像的可追溯源码核验，不安装、不执行、不部署 AZUL。旧自建实验留在 Git 历史中。

## 离线回归

Python 3.11 或 3.12，无额外运行依赖（旧候选源码核验需要 Python 3.12）。

```bash
git clone https://github.com/SkyskiTown/Skyski-MSN.git
cd Skyski-MSN
git switch develop
python -m unittest discover -s tests -v
```

**这不是生产部署教程。** 不应在 CI 中输入真实凭据或连接公共服务。

公开文档中的派发域名为 `ms.msgrsvcs.ctsrv.xyz`；认证候选地址 `https://ctas.login.ugnet.xyz/login2.srf` 来自固定镜像的设置与 HTTP 路由，尚未核实为现行生产 HTTPS 端点。未确认前不要使用真实密码。历史 MSNP TCP 未加密，即使密码通过 HTTPS 发送，通知令牌与聊天内容仍可能暴露；必须显式接受风险，不用于敏感信息。登录可能让其他旧客户端会话下线。

客户端没有自动重试或上线后台服务，调用方法和事件契约见 [直接客户端审查](docs/DIRECT-CLIENT-AUDIT.md)。旧 Bridge 和 Suite 仓库未在本次改动中修改。
