# Telegram ↔ CrossTalk 首阶段验收与本地操作

范围仅为独立 CrossTalk 客户端与 Telegram Bot 私聊文字消息。无须运行自建 MSN 服务、Email、Minecraft 或另一套 MSN 客户端。真实服务验收须由管理员主动完成，CI 不连接真实服务。

## 真实服务前置条件（2026-12-19 核对）

- [CrossTalk 官方补丁指南](https://www.crosstalk.im/guides/patching) 和 [简洁版官方指南](https://diet.crosstalk.im/guides/patching) 均列出当前 .xyz 派发域名与 Passport Nexus 主机 pp.login.ugnet.xyz；仍没有证明候选 HTTPS TWN 登录地址当前可用。固定源码镜像的 front/msn/http/other.py 中 Nexus 响应声明 DALogin，settings.py 中是候选认证域名，不能等同于生产配置。新增下述显式无凭据检查，不自动更换认证地址，不跳过 TLS 证书检查。
- [CrossTalk 0.6 公告](https://crosstalk.im/blog/post/5) 说明新账户需要验证邮箱，并更新了 MSNP challenge 和反垃圾策略。客户端声明自身标识，不模拟官方客户端规避限制。
- [2026-11-13 安全公告](https://crosstalk.im/blog/post/6) 说明 CrossTalk 用户数据库曾泄露。必须先在官方站点修改旧账户密码；其他站点复用该密码的也应修改。使用独立的低权限测试账号，避免任何私人数据。
- [服务条款](https://crosstalk.im/tos) 要求合规内容、尊重隐私、防垃圾消息并标识 AI 生成内容。自动桥接只接受已授权一对一私聊，不能假定条款允许所有第三方接入；请在实网测试前确认该使用场景和具体 TWN HTTPS 端点得到官方许可。
- Telegram Bot 从官方 @BotFather 创建。Bot Token、CrossTalk 密码与本机管理密钥必须保持独立，绝不放入 GitHub、公开日志、聊天记录或测试用例。Telegram 用户自己先向 Bot 发起私聊。不要把 Bot 加入群聊获取信息。

## 第零步：不登录的网络兼容性诊断

在实际运行 Skyski-MSN 的机器上（有服务访问权限时），从仓库根目录执行一次：

```sh
python msn_console.py --preflight-crosstalk
```

Windows PowerShell 可直接运行；Linux/Docker 如需在已构建镜像内执行，使用 `docker compose exec msn python /app/msn_console.py --preflight-crosstalk`（如果本地 Compose 服务名称不同，请替换为对应名称）。该命令不读取本地账户配置，不启动 Web、TG 或自建服务，不要求密码，不提交 CVR、USR 或认证票据，也不跟随重定向。

- Nexus：仅向官方指南列出的 pp.login.ugnet.xyz 发起 HTTPS GET，路径由候选源码 佐证为 /rdr/pprdr.asp，检查 TLS 证书、单一 PassportURLs 头与唯一 DALogin。只有原候选 HTTPS 主机及路径完全一致（或相同的传统无协议前缀值）才显示 matched。不显示/访问不同的广告地址。
- Dispatch：解析官方 MSN 派发域名，仅使用批准的公共 IPv4，一次 TCP 连接、单个 VER 命令并校验 MSNP9 协商结果。显示 msnp9_supported 后立即关闭，未发送账户、密码或登录票据。
- 两项都通过时退出码 0；任何一项未通过退出码 1。TLS、网络、域名解析、限流、版本不匹配和认证端点不匹配均提供固定诊断。若 HTTPS Nexus 不支持现代 TLS 或无法到达，不改用 HTTP；向 CrossTalk 官方确认地址及第三方客户端许可。
- 通过仅表明当前网络可访问这一 Nexus 响应且派发端报告 MSNP9 支持，不证明账户认证、联系人同步、消息收发、服务条款许可或真实 Bot 可用。不能把预检当作实际登录验收。

本轮公开网页资料已核对，官方样例 INI 文件与 Nexus 的实时响应头无法由搜索工具读取；尚无真实网络预检结果，CI 仅验证离线模拟及 socketpair 传输。

## 本机准备（仅在确认上项后进行）

1. 按 [统一宿主](UNIFIED-HOST.md) 建立私人目录与管理密钥。复制 `config.example.json` 为本地 `config.json`，仅保留 CrossTalk 配置，填测试账户；自动绑定目标可不预填 allowed_peers。
2. 复制 `telegram.dynamic.example.json` 为本地 `telegram.json`，把示例 Bot ID 换成真实 Bot ID（Token 冒号之前的数字）；初始 bindings 为空，不预设静态授权。
3. 在本机私密进程环境配置 `TELEGRAM_BOT_TOKEN`、`SKYSKI_MSN_ADMIN_KEY`。不要将 Token 写入 JSON 或命令历史。运行：

   ```sh
   python management_web.py --config config.json --state-dir private-data --telegram-config telegram.json
   ```

4. 用浏览器打开 http://127.0.0.1:8776/，使用本机管理密钥解锁。确认 Telegram 处于运行中；核对 CrossTalk 的官方认证端点与账号许可，再明确接受旧 MSNP TCP 未加密的风险，输入密码连接。初始好友同步成功后才进入下一步。

## 正常功能验收（仅两个经双方同意的测试账户）

| 步骤 | 预期结果 |
|---|---|
| TG 用户私聊发送 /start 或 /id | 只回复自己的数字 ID 和帮助，不向 MSN 转发。 |
| 管理员签发 TG 身份绑定码，TG 用户发送 | 身份列表出现可信 TG 显示名，无聊天授权。 |
| 管理员选择该 TG 来源，目标为陌生 MSN 地址，勾选自动添加 | TG 先发新绑定语句，再由目标 MSN 发同一语句；等待服务端好友 FL/AL 完整确认。 |
| 验证完成后 TG 发送 /status | 显示授权启用；Web 好友列表可选择该联系人，动态授权可查阅。 |
| 新添加好友尚未推送在线状态（候选协议行为，离线测试覆盖） | Web 显示状态待确认；发送首条普通 TG 文字时，在完整授权后发一次正常邀请。对端加入前不发送正文；若服务器拒绝则保留待发并等待明确状态或重新同步，不循环邀请。离线/隐身通知取消旧的在途请求。 |
| 双向各发一条普通测试文字 | TG → MSN 确认 ACK；MSN → TG 由真实 Bot 收到，均不得串入其他私聊。/status 的“服务器已确认”并非已读。 |
| 两端几乎同时发起私聊（仅双方同意的测试账号） | 两个本项目客户端使用统一的邀请仲裁；已有聊天或未确认发送不被新邀请替换。真实其他客户端的处理可能不同，需要记录联调结果，不保证所有旧客户端自动收敛。 |
| 聊天断开而通知连接仍在线（离线故障注入） | 未确认的出站任务变为 unknown，不重投；新聊天即使复用相同 MSNP 数字事务号，也只确认属于自身的唯一持久投递。 |
| 使用支持较长文字的 MSN 客户端发送一条正常纯文字（不超过 Telegram 单条上限） | 若对端按 MSNP 分段，应完整重组后只显示/转发一条，不传送部分正文。TG → MSN 仍执行 1200 字节含 MIME 头的保守出站上限，不自动拆分。异常分段、重复帧和跨 UTF-8 字节边界只在离线测试中验证。 |
| TCP 接收分片 / 半帧等待（仅离线模拟） | 单一未完成聊天帧不阻塞其他已就绪会话和通知通道。超时关闭对应聊天 socket，未确认出站标记 unknown；通知通道失效时安全断线，不自动切换服务。 |
| 临时断开 CrossTalk 后 TG 发送一条普通测试文字 | 显示待发送；仅在相同账号重新同步该好友后派发一次，不自动切换备用。 |
| Telegram 工作线程不可用时由已授权 MSN 好友发送一条普通测试文字 | 已被客户端接收且有效的消息先存为待发；临时 Telegram 故障自动恢复，仍在线的 MSN 连接不重建。重新检查好友资格后派发，过期或已认领结果未知的消息不重投；永久认证等错误需管理员介入。 |
| Telegram 恢复期间收到 /stop | 已读取的撤权指令在认领待发消息前执行；不重放已提交的控制回复。 |
| Bot 长时间无更新（离线模拟跨越随机编号周期） | 不使用过期高 offset 确认新编号；跨代次相同编号的不同消息分别处理；崩溃恢复沿用原代次且不重复入队。旧库或时钟歧义暂停 Telegram 派发并显示诊断。不要为测试而修改正在运行机器的时钟或真实服务游标。 |
| Web 屏蔽/删除、撤权，或 TG 执行 /stop | 后续消息不得发送，未派发任务取消；已开始的发送不能撤回；重新添加/解除屏蔽不能复活授权。 |
| 安全内容规则验证 | CI 使用合成拒绝用例；真实服务不要发送违规内容来测试过滤，离线测试也覆盖超长文字、队列满、Telegram 403 和受限长轮询重试。本地拒绝要明确提示未发送。 |
| 正常关闭后重新启动 | 数据保留；登录仍须明确操作。不得自动重投结果未知的消息。 |

若官方服务不向未经添加的好友交付 RNG 私聊邀请，先使用该服务正规好友请求机制，不能绕过服务隐私设置。记录测试日期、匿名化状态、客户端/服务版本和现象，而不是保存真实消息、账号、验证码、票据、Token 或密码。

## 验收状态

以上实际公开服务步骤尚未执行。当前完成离线 TCP socket 协议、实际回环 HTTP、Telegram 模拟 API、SQLite 持久化、双方身份验证、Windows/Linux CI 和本机 Web 的相应回归。授权 TG 收件路由的待转发文字可跨进程重启恢复（最长 24 小时），普通 Web 事件仍仅在内存保留；仅普通私聊文字支持，附件/语音/图片、历史补发等不在本阶段功能验收范围。Telegram 当天的可用性、CrossTalk 0.6 生产兼容性及真实收发须按上述步骤验证。
