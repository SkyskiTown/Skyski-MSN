# 开发状态 / Development status

本项目为从零重写的开发版本。真实 CrossTalk 三账号登录、名单、私聊收发、基础房间指令、同房间 MSN 转发与隔离已完成阶段验收；两个真实私密 Telegram 测试群的双向互联及隔离亦已通过；真实 CrossTalk 离线补发、持久队列恢复与监督器自动重连亦通过；Web 管理 API 联系人增删、屏蔽、解除屏蔽及反向申请者验证自动添加亦已通过真实专项验收；长时间双 worker 运行及其他管理集成仍待验证。

## 已实现、可离线测试
- SQLite 事务房间路由、联系人参与状态、公开/加码/隐藏房间、单房间、群间隔离。
- 群聊/私聊存储、参与区间历史授权、管理端私聊回复入队。
- 持久待发队列、自有事件去重、离线补发限额、房间暂停/退出取消待发；确定未发送的请求按目标延迟重试，其他目标不阻塞，同目标保序；重启时把不确定发送标记 unknown。支持 v1/v2/v3 数据库增量迁移至 v4，保留历史、队列和已观察身份；废弃旧实验验证请求。
- Telegram Bot API HTTPS 群聊适配器，预检查和发送前群组类型验证，过滤私聊、频道、话题、自身和未配置机器人；真实 API 明确 429 响应重新排队。
- CrossTalk MSNP9/TWN 直接会话：Passport HTTPS、受限服务器重定向、通知服务器登录、完整联系人快照、在线状态变化、CHL/QRY、PNG/QNG；真实双账号登录、非空联系人快照与在线状态已验证；其他实际服务器行为仍待验证。
- 私聊调配：RNG/ANS、XFR/USR/CAL、一对一参与者限制、文本 MIME、ACK/NAK；联系人列表变更 ADD/REM、持久化管理操作、Web API 及真实名单确认；反向申请者须使用 /verify 证明账号控制权才能自动添加，未验证时不允许转发。管理员删除/屏蔽限制优先。
- MSN 与 Telegram 私聊身份控制命令：精确目标账号、一次性五分钟验证码、双方实际会话身份校验、名称优先级、取消/解除绑定、管理员仅可撤销。可信 Minecraft UUID 入口默认禁用，等待真实服务端适配器。
- 本机密钥管理界面（四类导航，中英、三主题），基本管理 API；实验性双 worker 运行监督器、实际连接状态、退避、认证拒绝停止重试。未配置真实账号时保持离线。
- Python 跨平台测试矩阵与 Docker 开发镜像测试工作流。

## 验收记录
第一批：GitHub Actions 五个工作任务通过（Windows/Linux Python 3.11/3.12、Docker 开发服务）。
第二批：本地 44 项单元/协议集成测试通过。包含真实本地 Socket 登录/名单/收发对测、模拟 Telegram Bot API 群聊双向路由、失败拒绝、延迟重试、重连监督及迁移测试。实际无凭据 CrossTalk 预检查在当前开发环境遇到 DNS 解析失败；没有使用真实账户密码或机器人 Token，没有联机发送消息。第二批 GitHub Actions 的 Windows/Linux Python 3.11/3.12 及 Docker 五个任务均已通过。

第三批：GitHub Actions Windows 实际网络检查，.xyz Dispatch DNS、TCP/1863、MSNP9 VER、Passport DNS、证书校验 TLS、Nexus HTTP 200 均通过。实际 Nexus 返回 ctas.login.ugnet.xyz 已加入精确 HTTPS 允许列表，45 项本地测试通过。对该登录地址发送无 Authorization 的 HTTPS 请求时收到 HTTP 500，证明线路可达但不能证明认证成功；无凭据工作流如实失败。另一个 .gay 配置的 DNS 未解析。本次没有使用实际账户密码或发送消息。专用账号测试工作流已准备，配置两项临时 GitHub Actions Secrets 后需要显式触发，正常开发提交不会触发登录。

第四批：2026-12-20 使用专用机器人账号的 GitHub Actions Windows **真实登录测试成功**，实际返回 `CrossTalk login and roster synchronization completed; contacts: 0`，未发送或转发任何消息。已根据真实服务修正通知端口 1864、Passport 登录目标和认证头兼容性。联系人为 0，因此不能把空列表同步通过视为非空名单、在线状态更新或真实私聊收发已验收。49 项本地测试及同提交的五个跨平台/Docker CI 任务均通过。
- 登录验收：[GitHub Actions #50586625291](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50586625291)
- 跨平台验收：[GitHub Actions #50586625266](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50586625266)

第五批：实际双账号登录与互相添加联系人成功，重新登录后双方非空名单（各 1 人）及在线状态已验证。第一次反向 ADD 返回 216，但第二次重登确认双方实际名单均有 FL/AL/RL，不能将第一次响应视为添加失败或盲目重试。真实私聊第一次尝试被本地安全策略拒绝，实际 XFR SB 返回端口 1865；已限定为可信 IP 上的 Switchboard 专用端口，仍需继续实测消息。本次脚本错误地读取了第三账号的环境变量名，未进行多人联机验收（第七批修正）。
- [首次验证 #50606826376](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50606826376)
- [名单与在线状态验证 #50607029898](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50607029898)

第六批：2026-12-20 Windows 真实双账号验收成功。双方通过实际 Switchboard 消息取得 ACK，接收端数据库核对了完整中英文及 Emoji；机器人由实际私聊接收 /rooms、/join、/leave 并返回响应。房间内消息生成正确的虚拟 Telegram 目标任务，并排除了发送者回显，但没有调用 Telegram API、没有向任何真实群组发送消息。本次第三账号环境变量名称拼接错误，多联系人转发与跨房间隔离尚未进行真实联机验收（第七批修正）。同提交本地 49 项测试与 Windows/Linux Python 3.11/3.12、Docker 五项 CI 全部通过。
- [真实私聊验收 #50607180732](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50607180732)
- [跨平台验收 #50607180717](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50607180717)

第七批：2026-12-20，Windows 三个专用 CrossTalk 账号联机验收通过。此前错误地将第三账号的环境变量命名为 TEST_2_ACCOUNT/TEST_2_PASSWORD；实际配置为 TEST_ACCOUNT_2/TEST_PASSWORD_2，已修正并增加回归测试。四个机器人与测试联系人方向的名单均已确认，服务器返回 216 时通过重新登录的名单确认实际持久化，而非盲目重试。两个测试联系人与机器人真实双向私聊均取得 ACK 且接收端文本完全匹配；两人加入同一房间后，实际收到另一人经机器人转发的消息，无发送者回显任务；第二联系人通过 /switch 切换房间后，未生成跨房间 MSN 任务，随后两人实际 /leave 成功。Telegram 仅验证虚拟目标的本地队列，未调用真实 API。51 项本地测试及同提交五项跨平台/Docker CI 全部通过。
- [三账号真实验收 #50608353546](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50608353546)
- [跨平台验收 #50608353539](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50608353539)

第八批：2026-12-20，真实 Telegram 群聊与三个 CrossTalk 专用账号联机验收成功（第二次运行）。第一次已验证机器人身份及无 webhook，但未唯一识别测试群；用户随后在私密测试群发送明确指向机器人的命令与普通文字标记。只处理这条真实 Bot API 人类消息，未读取后确认旧更新、未转发其他群消息。两个 MSN 联系人实际加入与该群映射的临时房间，均收到来自真实 Telegram 的完整文字（协议 ACK 与接收端记录核对）；其中一位 MSN 联系人实际发送合成文字，真实 Telegram API 返回正确目标群与完整文本，另一 MSN 联系人也实际收到；随后两人 /leave。群聊 ID 只随合成测试消息发到该私密群，未发布至日志。54 项本地测试及同代码提交的五个跨平台/Docker CI 任务通过。此为单群短时真实联机验收，不等于生产部署。
- [真实 Telegram ↔ CrossTalk 验收 #50614501956（第二次运行）](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50614501956/attempts/2)
- [跨平台验收 #50614501878](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50614501878)

第九批：2026-12-20，三个真实 CrossTalk 专用账号离线与恢复验收通过。联系人断开真实连接后，机器人通知状态及 SQLite 联系人状态均标为离线；发送三条实际私聊房间文本后，保留最近两条待补发，第一条仍留在历史中但发送任务过期；重复注入已知的本地事件 ID 时未生成第二条记录或发送任务（这是对稳定 ID 去重的程序级检查，不是网络全局去重证明）。机器人关闭真实会话及 SQLite 后重新登录并重开数据库，仍保留房间成员和待发记录；联系人重登上线，按顺序实际收到两条消息各一次，旧消息未发送。再次离线并等待真实墙钟过了配置的 5 秒限制后，消息送达任务过期而历史保留。最后实际中断已认证的通知服务器套接字，生产 MSN 运行监督器自动检测故障、重新认证并实际接收新私聊。无真实 Telegram API 调用；采用临时测试房间和数据库。54 项本地测试及同提交五个 Windows/Linux/Docker CI 任务通过。
- [真实离线与恢复验收 #50615976163](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50615976163)
- [跨平台验收 #50615976123](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50615976123)

第十批：2026-12-20 Windows 双真实 Telegram 群聊及三个 CrossTalk 专用账号联机验收通过。通过已配置的第一群 ID 与第二群专用人类命令、同一发送者的两条明确普通文字标记，校验两个不同的私密非话题群和机器人的可读权限。两位 MSN 联系人分别加入不同房间；真实 A 群文字仅送达 A 联系人，B 群文字仅送达 B 联系人（逐项 ACK、接收端历史核对，无跨群或回显任务）；两位 MSN 联系人各自反向发出合成消息，Telegram API 确认完整文本及各自正确目标群，未生成额外发送任务，之后均 /leave。第二群 ID 只发到其本身的私密群。57 项本地测试及同提交五项跨平台/Docker CI 全部通过。仅针对指定两群短时验收，没有常驻部署或消费/确认其它更新。
- [双真实群隔离验收 #50618448078](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50618448078)
- [跨平台验收 #50618448033](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50618448033)

第十一批：2026-12-20，三个专用 CrossTalk 账号的真实联系人管理专项验收。第一次测试中 ADD 收到 216，重新登录的完整名单证明仅部分操作已落实；修复仅在新快照确认已执行步骤后继续其余步骤一次，其他不确定状态保持人工审核。第二次通过已认证的本机 Web HTTP API 发起屏蔽、解除屏蔽、删除、添加，四项均经服务器完整名单确认；该次工作流随后因为验证申请者的 Switchboard 暂不可用而整体失败。第三次仅重测自动验证：真实反向申请者未验证时不能转发，通过实际私聊收到随机验证码并回复后，重新登录确认服务器保存 FL/AL，普通私聊实际送达，验证码不进入聊天记录。三个测试账号的联系人状态均恢复至已添加；本批未调用 Telegram API。66 项本地测试通过，两个代码修订的全部五项 Windows/Linux/Docker CI 工作任务通过。本机开发 Web API 已鉴权测试，但尚未进行浏览器视觉验收、Console 登录及完整常驻验收。账号控制验证不是跨平台身份绑定。
- [真实 Web 四项名单管理（后续验证失败，整体红） #50620312541](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50620312541)
- [真实反向申请者验证专项（通过） #50620552010](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50620552010)
- [跨平台 CI #50620312524](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50620312524)
- [最终代码修订 CI #50620552043](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50620552043)

第十二批：MSN 与 Telegram 双方绑定、撤销及互联管理界面已实现。验证码仅存哈希，不进入 Skyski-MSN 聊天历史或待发队列，私聊控制答复直接发送，不确定时不自动重发。发起方指定准确账号，目标必须从独立的已验证平台会话提交验证码；错账号、过期、重用、既有平台冲突、MSN 屏蔽、请求已取消时拒绝。解绑或身份组变更会撤销相关待验证请求。Minecraft > Telegram > MSN 的名称优先、未绑定原名、历史不改写均有本地回归测试；Minecraft 仅可信适配器契约及模拟测试，未真实连接 TGBridge。77 项本地测试及 JS 语法检查通过；Windows/Linux Python 3.11/3.12 与 Docker 五项 CI 全部通过。2026-12-20 Windows 真实双端专项验收通过：用户实际通过 Telegram 机器人私聊发起绑定至专用 MSN 账号，真实 Telegram API 私聊返回一次性验证码，错误的独立已认证 MSN 账号实际私聊提交后被拒绝，指定 MSN 账号实际提交并成功绑定。真实 MSN `/identity` 响应核对 Telegram 名称优先、重复验证码被拒绝；核对机器人数据库中无控制指令/验证码的历史或发送任务，随后解除临时绑定。未向群聊发送消息、未确认其他 Telegram 更新、未修改联系人名单。本批真实验收的是 Telegram 发起、MSN 接受路径；反向真实验收见第十三批。
- [真实身份绑定验收 #50621971789](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50621971789)
- [跨平台 CI #50621801792](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50621801792)

第十三批：2026-12-20，MSN 发起、Telegram 接受的真实联机专项通过。第一轮收到同一人类 Telegram 测试参与者的明确私聊 `/identity`，实际 MSN 私聊发起并实际收到验证码，再由专用 MSN 测试客户端将验证码进行仅限测试的私下交接，但等待期间异常中断；未验收到用户接受。测试脚本改为发出挑战后关闭空闲旧会话，独立等待真实人类目标提交，重新登录并刷新真实 MSN 名单后处理该用户的明确回复。本次实际 MSN 账号发起、目标 Telegram 人类私聊提交、Bot API 实际回复及绑定持久化核对均通过。MSN 实际 `/identity` 确认 Telegram 显示名称优先，机器人数据库中无聊天记录/待发验证码，实际 MSN `/unbind` 后临时绑定解除。全程没有发送群消息、修改联系人名单或确认其他 Telegram 更新。测试专用验证码交接仅用于授权的专项验收，不属于生产绑定行为。79 项本地测试及最终代码修订全部五项 Windows/Linux/Docker CI 通过。
- [第一次反向联机验收（等待阶段中断） #50622480784](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50622480784)
- [真实 MSN 发起 → Telegram 接受验收（通过） #50622703257](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50622703257)
- [最终跨平台 CI #50622703283](https://github.com/SkyskiTown/Skyski-MSN/actions/runs/50622703283)

## 尚未完成 / Not accepted
- **持续运行验收。** 两个真实 Telegram 群的双向通信与隔离、真实 CrossTalk 离线状态/补发、SQLite 队列恢复及 MSN 监督器自动重连已通过；Telegram 网络故障恢复或完整生产常驻服务尚未验收。
- 联系人管理页面浏览器视觉交互及生产常驻调度验收。MSN 协议不提供稳定的全局消息 ID；重连跨会话的重复消息不保证识别。
- Telegram worker 的真实网络故障恢复、发送限速与防回环的完整实机验收；待发容量为 10,000 条，达到上限时记录故障，不宣称已送达。
- 现有 TGBridge API/配置兼容、MC 端身份验证及实际三端绑定、Console SSO/二步验证/停用联动；Web 历史分页/搜索等完整交互。
- Windows 一键安装及自启、正式 Linux 部署、健康监控及完整日志管理。
- 历史永久保留指数据库不主动清理聊天记录；不等于备份保障。已开始的网络发送可能在暂停/退出时仍然完成，待发队列则会取消。
