# 隔离实验环境（非生产）

## 目标与边界

只验证固定 AZUL 候选版本的真实 Python 模块导入和空 MariaDB 数据库初始化。不是正式服务端部署教程，不启动协议监听，不连接公共 CrossTalk，不使用第三方账户。

- Python 3.12；上一轮 3.11 CI 发现上游使用了 Python 3.12 f-string 语法。
- 先核对候选镜像的 725 个文件与 125 个 Python 源文件，再在独立临时目录应用 Brutus 延迟导入补丁。
- `tools/prepare_lab.py` 生成 `config/settings_local.py`，仅允许保留的 `.test` 域名；不覆盖已存在的配置。不将实际密码写入文件或 Git。
- 只启用 MSN；禁用 INS、管理界面及其他历史协议、调试日志、压力测试、NAT relay、ICQ direct connection。实验配置不证明源码不存在硬编码外部 URL。
- `lab/requirements.in` 是待验证的最小直接依赖候选清单，并非锁定文件。保留上游要求的 HLL 1.3.1（旧版 C 扩展，可能需要编译），不使用虚假统计或认证模块掩盖错误。
- 真实模块导入在 `--network none`、无特权、容器源码只读的环境执行；数据库阶段使用单独 `--internal` Docker 网络且不发布主机端口。随机凭据及空数据库随测试销毁。构建依赖镜像和拉取 MariaDB 基础镜像需要网络，运行阶段不访问互联网。
- 使用真实 MariaDB 11.4 而非 SQLite 来验证当前上游的 MySQL 类型与排序规则。

## CI 验收

CI 将分别显示静态审核与隔离实验结果。实验任务依次执行：

1. 拉取固定提交并重新核验、应用候选补丁、生成隔离配置。
2. 使用 PyPI 依赖构建临时 Python 3.12 镜像，执行 pip check。
3. 在完全无网络的容器中导入真实启动模块、MSN dispatch/notification/switchboard 与 HTTP 路由模块，检查是否意外引入缺失的 Brutus / insclient。
4. 在不对外发布端口的内部网络中，初始化真实 MariaDB 的业务数据库及统计数据库两次，确认表结构完整、迁移无遗漏并且用户数为零。

目前仅本仓库配置生成器 7 项测试及核验工具 8 项测试在本地真实执行通过；Docker 运行和实际 MariaDB 初始化没有在本地执行。远程 CI 未确认通过前，不启用服务。

下一阶段才会测试两名合成用户登录和收发、真实 HTTP/TLS 和 MSN 网络边界。不会复用真实账号或将隔离配置用于公网。
