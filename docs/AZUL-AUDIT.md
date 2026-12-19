# CrossTalk AZUL 候选镜像检查（历史记录）

**已更正方向：** 这份记录描述旧的自建服务端实验；该实验已退出当前开发路径，保留作协议参考和历史追溯。当前目标为 [直接客户端](DIRECT-CLIENT-AUDIT.md)，无需部署 AZUL。下方原有计划、补丁和实验文件均属于旧版本，不能视为当前使用说明。

## 来源

- 官方项目：https://crosstalk.im/ ；官方源码入口 https://git.ugnet.xyz/CrossTalk/azul 在前一轮无法访问。
- 第三方镜像：https://github.com/CubeNotFound/CrossTalk-AZUL-fork
- 固定提交：`3b5543c34c74a34c25e232daf2962c9b7133cbec`，2026-11-26。
- Git tree：`8f9dd299147665b2217f3fb5c219e69509072ad2`。
- 候选 `settings.py` 声明版本 0.7.0-dev；`LICENSE` 为 CC BY-NC 4.0。完整源码未重新分发。候选镜像的完整作者署名、历史、第三方资源及官方安全修订仍需核对。非商业限制不得忽略。
- 所有候选补丁针对上述固定版本；与上游官方项目无隶属关系。补丁不更改上游许可。

## 2026-12-19 本地检查

| 项目 | 实际结果 |
| --- | --- |
| Git clone（正常证书校验） | 成功 |
| Git fsck | 通过 |
| HEAD / tree / 文件 Git blob 哈希 | 725 / 725 匹配 |
| Python AST 语法解析 | 125 / 125 通过 |
| 本仓库核验工具单元测试 | 8 / 8 通过 |
| 最小 Brutus 补丁 git apply --check | 通过 |
| AZUL 运行 / 真实账户联调 | 未执行 |
| 完整源码安全审计、Docker 实机部署 | 未完成 |

上述结果仅证明该候选镜像获取及静态核验成功，不是对官方真实性、安全性或运行兼容性的保证。

## 依赖阻塞

- `deps.txt` 有 Brutus、ins-client 两个未固定提交的官方 Git 依赖，镜像尚未取得。其他 PyPI 依赖也有多项未固定版本，不能直接视为可重现安全构建。
- `run_all.py` 的主启动路径无条件引入 `core/http.py`，其 Brutus 顶层导入会使未启用开发 TLS 的进程也需要该依赖。候选补丁只把导入移入原有 devmode 分支，不移除开发模式 TLS，也不伪造 TLS 或身份认证。普通模式的 HTTPS 必须由经验证的现代 TLS 终止提供。
- `front/irc/entry.py` 的 Brutus 导入在 IRC 相关分支内；`util/ins_link.py` 有 insclient 顶层导入。完整 Python 文件静态搜索仅发现这三个直接导入位置。不能由此断言动态加载、数据库或账号管理路径不需要它们。
- 不创建假 insclient / Brutus 模块，不声称其功能已经实现。后续先核对禁用 INS、IRC、管理界面及非 MSN 协议是否足以安全运行，并审计账号初始化路径。

## 配置与网络风险

- `settings.py` 默认多个公共 CrossTalk 域名、MySQL/MariaDB DSN 占位、INS、非 MSN 协议、管理界面，且有弱占位口令。不得直接按默认设置启动。
- `front/msn/entry.py` 的 dispatch、notification、switchboard 分别监听 1863、1864、1865，监听地址为所有接口；HTTP 由 `core/http.py` 注册。实验必须通过独立的隔离网络约束入站和出站，不能只依赖配置开关。
- 静态检查发现若干公共域名直接出现在后端及 MSN 协议源码中，以及默认头像、广告和 CRL 外部地址使用。需要逐项核对并隔离网络依赖，不能仅替换 settings.py。
- 本轮未安装依赖、未执行候选源代码、未启动数据库或服务器，也未访问公共 CrossTalk 服务。下一步在隔离环境完成最小实验配置和启动契约，之后再做两个合成测试账户的普通功能测试。

## 第二轮修复：Python 与隔离实验

[首次 CI 50358485909](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50358485909) 的核验工具 8 项测试通过、候选镜像获取成功，但 Python 3.11 在 `front/msim/ctrl.py:615` 的同引号嵌套 f-string 处报告语法错误。后续静态核验和补丁检查因此未完成。原版候选不支持本项目所用 Python 3.11 语法检查；改为 Python 3.12，而非忽略失败或排除该文件。

本地 Python 3.12.16 重新核验 725 个 Git 文件及 125 个 Python 文件；15 项本项目单元测试通过，原补丁通过适用性检查。新增仅 MSN 的实验配置生成器及隔离 Docker 验收任务。当前执行环境没有 Docker/MariaDB，无法进行本地真实依赖及数据库运行测试；远程 CI 结果必须单独核对。
