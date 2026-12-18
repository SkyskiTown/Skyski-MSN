# Skyski-MSN

独立的 MSN / Windows Live Messenger 自建服务端开发项目，优先采用 CrossTalk AZUL。当前为实验性开发，尚无可部署、已验收的服务端版本。

## 下一步计划

1. 完成候选镜像依赖、默认配置、网络出口及安全审计，确认安全的 MSN-only 测试路径。
2. 为 Debian / Docker 建立独立数据库、域名及现代 HTTPS 认证的隔离实验环境。不得使用真实账号、生产数据或旧凭据。
3. 两个测试账户端到端验证实际服务器登录、双向消息、联系人、退出与重连后，再接入 Skyski Suite 现有 Bridge、Email 和 Console。

## 当前进度

- 固定 [第三方 AZUL 候选镜像](https://github.com/CubeNotFound/CrossTalk-AZUL-fork/tree/3b5543c34c74a34c25e232daf2962c9b7133cbec)，已核验 725 个 Git 文件和 125 个 Python 源文件语法。
- 本仓库保存独立核验工具及候选补丁，不重新分发 AZUL 完整源码，也不声称镜像为官方最新版。
- 已定位 Brutus 和 ins-client 依赖的导入位置，并为非开发模式准备最小延迟导入补丁。仅验证补丁可应用，未运行 AZUL。
- 详细结果与阻塞见 [候选源码检查](docs/AZUL-AUDIT.md)。新增 [隔离实验环境](docs/LAB.md)，用于真实模块导入与空数据库初始化验收；远程结果待 CI。

## 本地复现（仅核验，不启动上游）

要求 Git、Python 3.12+，建议 Debian。在 Git Bash 或 Linux shell 中运行：

```bash
git clone https://github.com/SkyskiTown/Skyski-MSN.git
cd Skyski-MSN
git switch develop
git clone --no-recurse-submodules https://github.com/CubeNotFound/CrossTalk-AZUL-fork.git candidate
git -C candidate checkout --detach 3b5543c34c74a34c25e232daf2962c9b7133cbec
python3 -m unittest discover -s tests -v
python3 tools/audit_candidate.py candidate
git -C candidate apply --check ../patches/0001-defer-development-brutus-import.patch
```

请勿将该流程视为服务端安装教程。开发使用 `develop`，`main` 不包含尚未批准的实验功能；原 [Skyski-MSN-Bridge](https://github.com/SkyskiTown/Skyski-MSN-Bridge) 保留。

**重要：**历史 MSN 协议的明文连接适合内网或私有 VPN 实验，不应直接公开。不要绕过 TLS 验证，不连接公共 CrossTalk，不使用真实账户，不执行压力测试，不上传凭据或聊天记录。
