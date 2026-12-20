# Telegram ↔ MSN 私聊桥接

本阶段实现 Telegram Bot API 的实际 HTTPS 客户端及桥接运行接口。连接 CrossTalk 仍由共享 MSN 客户端负责，自建备用只在管理员主动选择时使用。**默认没有启动任何 Telegram 或 MSN 连接，也没有使用真实账号做联调。**

## 安全范围

- 管理员明确配置一对一绑定：一个 Telegram 私聊用户对应一个 MSN 服务、账号及联系人。同一服务的同一联系人不允许同时绑定多个 Telegram 用户；避免不同用户之间分享私人消息。
- 仅接受来自 Telegram API 的正常私聊文字消息，核对 chat.id 与 from.id、is_bot=false；拒绝群组、匿名发送者、机器人、非文本内容和超长消息。斜线命令由 Bot 本地处理，不进入 MSN。
- 来源 actor 为 telegram:<bot_id>.<user_id>；账号/服务/联系人授权独立于 Email。配置绑定本身不授予 MSN 权限；私聊中的一次性身份绑定语句先由独立身份库处理，不作为普通消息转发，失败不创建权限。管理员还必须调用 runtime.grant_actor；发送时仍需 MSN 允许名单和联系人状态许可。
- MSN → Telegram 静态路由另需绑定 receive=True，动态路由需双端证明；两者均需当前来源授权及有效 MSN 联系人。候选 CrossTalk 分段私聊先在当前 Switchboard 内按 ID 重组完整字节，收到有效完整纯文字后才允许绑定验证或持久化入队；未完成、冲突、超界、超时或非文字分段不转发、不入队。已通过 MSN 本地解码、但超过 Telegram 单条文本长度的消息不转发（不截断、不令桥接退出），仍可在本地事件中查看。派发前再次核对授权版本、相同服务及账户与当时有效的好友状态。授权前收到、撤权前尚未认领的消息都不补发。断线后待发保留，重新登录原账户并确认好友资格才可派发；缺少或屏蔽好友时取消。
- Telegram Bot API 固定 api.telegram.org:443，验证 TLS 证书及主机名，不跟随重定向。getMe 必须匹配管理员配置的 Bot ID；启动及 API 故障恢复后另用只读 getWebhookInfo 检查是否已配置 Webhook。Token 不写入数据库、配置文件或错误事件。
- 仅启用长轮询（不修改/删除现有 webhook）。同一个 Bot 不应同时运行其他轮询程序或数据库路径；本地 SQLite 独占仅约束同一路径。直接调用 poll_updates 时，只对可恢复网络错误、指定 5xx 和短 429 延迟最多尝试三次。统一宿主的监督工作线程在启动或运行期遇到临时传输故障、429、500/502/503/504 时进入 recovering 状态，按 1、2、4、8、16、32、60 秒退避（之后最多每 60 秒尝试一次，若 Telegram 提供较长的有效 retry_after 则等待更久；429 至少等待 5 秒）。网络/API 故障恢复时重新核对 getMe 的 Bot ID，继续使用原数据库及已提交 offset，且等待可被停止事件立即打断。本地 MSN 命令队列满的 runtime_busy 按同一有上限退避恢复，但已认证 Bot 不因单纯本地拥堵重复 getMe；其他本地异常仍交管理员。已认领的 MSN → TG 投递若获得 HTTP 结果后仅本地终态写入暂忙，工作线程保留一个待提交的消息 ID 及终态，在读取后续命令/认领新消息前重试同一幂等写入，不再次发送正文；原 API 限流等待和永久错误分类不被本地拥堵覆盖。终止时尽力写入该结果；进程崩溃或 runtime 已关闭时仍按未知结果恢复。TLS 错误、身份不符、401/409、无效成功响应或本地持久化错误不自动重试；交管理员处理。不自动修改 webhook、不重发任何已认领结果未知的发送。只有 sendMessage 收到 HTTP 400/403、JSON ok=false 且整数 error_code 与 HTTP 状态一致时，才作为该条发送的明确拒绝；其他路由继续运行，拒绝不重发。控制回复遭此拒绝也不终止桥接；读取、认证、轮询的同类错误及不可靠响应仍按全局故障处理。
- 每个 Telegram 更新完成持久化入队或明确拒绝后，才持久化 offset。处理批次前先提交持久化游标代次与观察时间；入队完成但游标未写入时重收更新，由 MSN outbox 中包含该代次的请求编号幂等化，不会再建任务。根据官方 Bot API，未接收更新最长保留 24 小时，至少一周无新更新时下一个编号可能随机产生。距最近一次可处理更新的观察时间达到 48 小时时，改用不确认旧编号的 offset=0 探查；空批次或包含可靠新消息日期的批次才开始新代次。旧编号不会直接确认较小的新编号，跨代次重复编号不误去重。服务器已过期的消息无法恢复。
- TG → MSN 待发调度按当前 Bot、活动服务/账号、授权 epoch 一次查询每条路由的最早待发任务，再与当前绑定匹配。单轮最多检查 32 个路由、循环改变起点，保留每路由 FIFO；撤权及最终发送仍由同一 runtime 复查。每一轮均先读取控制指令，上一轮发生实际消息进展或成功开启聊天时下一次长轮询 1 秒，否则 5 秒，离线积压本身不会持续触发快速轮询。
- TG → MSN 待发正文从本地持久入队起保留 24 小时；过期或时钟回拨导致创建时间在未来时取消未认领任务并清除正文，/status 显示“待发送已过期（未发送）”。重启/升级不会重新计时，保留原请求编号及终态以避免重复发送；已认领、待 ACK 或其他终态不因过期清理改写。
- MSN → Telegram 独立持久化收件队列不依赖 Web 内存事件游标。统一宿主在 Bot 工作线程启动之前配置收件，即使 Telegram 暂不可用也能保存已接收、已授权且选择收件的文字；临时 Telegram 故障会自动恢复而无须重启宿主或重新登录仍在线的 CrossTalk；永久错误仍需管理员处理。每轮先读取 Telegram 更新及控制指令，再派发消息；收到的 /stop 优先撤销，尚未读取的指令不能保证生效。每轮最多认领 10 条 MSN → Telegram 待发消息；Telegram 不可用时暂停两方向的自动派发，MSN 本地聊天仍独立处理。新启用的路由不会重放启用前的历史。发送前一次性认领并在 SQLite 事务中清除正文；崩溃或 HTTP 响应丢失标记 unknown、不自动重发。认领完成后即进入不可保证撤回的发送边界。收件 opt-out、禁用 Telegram 或授权失效时取消相应未认领消息。待发送正文未经加密，仅保存在管理员私人 SQLite，24 小时过期，每来源最多 1000 条、全库最多 10000 条；满时记录 telegram_inbox_full 固定错误事件，不阻断 MSN 本地聊天。终态只保留元数据（7 天且最多 10000 条）。不保证尚未进入运行时的远端消息、磁盘故障或协议对端重复发来的帧可以恢复或去重。SQLite 不保存 Token。

实际统一宿主启动与配置可见 [统一宿主](UNIFIED-HOST.md)。该入口支持本机 Telegram 授权管理。

## 真实服务诊断与手动恢复

`python msn_console.py --preflight-telegram <Bot数字ID>` 使用私有环境变量 `TELEGRAM_BOT_TOKEN`，只调用 `getMe` 与 `getWebhookInfo`；不获取或确认更新、不发送消息、不修改 webhook。见 [验收步骤](TG-CROSSTALK-ACCEPTANCE.md)。

Web 管理状态区对停止的工作线程提供固定诊断（已配置 Webhook、身份不匹配、认证失败、TLS、HTTP 409 长轮询冲突、响应不合法、游标待核对或本机故障等），不转述服务器错误文本。排查完成且先前工作线程已退出时，可点击“仅重试 Telegram”；该操作不重新登录 CrossTalk，不清除授权、游标或其他队列，不重复派发 unknown。重新打开原 ledger 后仍须重新校验 Bot 身份、Webhook 状态及游标。若已有 Webhook，须先由管理员确认其用途并处理原有集成；适配器不会获取或确认更新、删除或设置 Webhook，也不会显示其 URL。实际其他长轮询消费者仍可能在启动后产生 409。正在运行或自动恢复时不允许启动另一工作线程；修改 Token/配置仍须正常停止宿主。不建议反复点击试错、清库、删除 Webhook 或绕过 TLS。

## 长期休眠、时钟异常与旧数据库升级

- 升级前正常停止整个宿主并备份私人状态目录（包括 telegram.sqlite、outbox.sqlite、identities.sqlite），不要单独删除游标库或降级运行旧代码。Telegram ledger 从 schema 0/1 事务迁移至 2，保留 offset、旧代次 0 的原请求编号及既有投递结果；outbox schema 不变。
- 新版无消息超过 48 小时、包括离线重启时，不携带过期高 offset 开始长轮询。重启或临时故障不重置正常未过期的代次。过期重置前检查新批次中的 Telegram message.date，防止本机时钟突然提前以后误回放旧消息。系统应保持准确的 UTC 时间；明显回拨或服务器消息日期超前亦暂停。
- 旧库没有观察时间：首次使用 offset=0 探查。返回的编号均不低于旧 offset 时保留原代次以防止重投已入队任务；空批次则安全开始新代次。若存在较低编号，无法自动判断它是旧未确认更新还是新编号，不能直接确认或重新处理。Web 显示“Telegram 游标待检查（已暂停，见部署文档）”，健康检查返回 503；仅 Telegram 派发暂停，CrossTalk 本地会话不被断开，也不切换备用服务。
- 若出现上述状态，先检查系统日期与时区（校准系统时钟，不修改数据库），在 Web 中撤销任何不再需要的路由，正常停止宿主后重启。如仍是旧库编号歧义，保留全部数据库，不贸然清除旧游标；停止向 Bot 发送新内容，待现有 Telegram 未确认更新超过官方 24 小时保留期后再启动。这可能放弃服务端仍未处理的更新，因此应先确认相关用户知情，需重新发送的消息由本人重新发送。不会清掉本地已入队任务或重新发送已知/未知终态；仍需核对 /status 中真实投递状态和授权。旧库无时间戳时不能保证识别所有历史编号碰撞；新的观察时间与代次用于后续运行，不代表能够恢复之前已经丢失的更新。

## 可信本地集成入口

下例是未来管理员/服务应用使用的接口，不是立即执行的生产部署教程。需要先确认 CrossTalk 官方端点、合法的测试账号以及 Telegram Bot。不要将真实 Token 提交至 GitHub 或聊天。

```python
import os
from threading import Event
from client_runtime import ClientRuntime
from telegram_bot import TelegramBot
from telegram_bridge import Binding, TelegramBridge

# primary / backup 来自已核对过的本地客户端配置。
# 使用仅管理员可访问的目录；Windows 需设置 ACL。
runtime = ClientRuntime(primary, backup, outbox_path="private-data/outbox.sqlite").start()
# 由管理员主动调用 runtime.connect(...)，不从 Telegram 自动登录。
bot_id = 12345  # 示例，替换为自己的 Bot ID
user_id = 98765 # 示例，替换为经验证的私人 Telegram 用户 ID
binding = Binding(user_id, "crosstalk", "owner@example.invalid",
                  "friend@example.invalid", receive=True)
runtime.grant_actor(binding.actor(bot_id), *binding.destination).result()
bot = TelegramBot(os.environ["TELEGRAM_BOT_TOKEN"], bot_id)
stop = Event()
try:
    with TelegramBridge(runtime, bot, "private-data/telegram.sqlite", [binding]) as bridge:
        bridge.run(stop)  # 由可信宿主显式启动；停止时设置 stop
finally:
    runtime.shutdown()
```

统一宿主使用未启动的桥接实例直接调用 run，让启动时的临时 Telegram 故障也进入恢复；上述手动 with 入口仍要求第一次 getMe 和 getWebhookInfo 成功且 Webhook 未启用。运行线程须独立于 MSN 后台所有者。Telegram 请求的超时会使停止等待延迟；不要把 stop 已设置当作线程已退出。命令失败、权限撤销、切换备用服务时，未完成且未过期的任务保留原路由及实际状态；只有 pending 且聊天可用的授权任务自动走一次持久化派发。当前没有自动发回 Telegram 的“已读”或“送达”通知，不能把 MSN ACK 当作已读。

Bot API 参考：https://core.telegram.org/bots/api （getMe、getWebhookInfo、getUpdates、sendMessage）。本阶段只使用上述公开接口，CI 通过注入的本地模拟返回验证协议、TLS 配置、权限、去重、错误处理、游标断点与双向桥接，不连接 Telegram 或 CrossTalk 公共服务。

## 自动验证路由

除静态配置外，启用 MSN 自动添加时，选择已验证 TG 来源、完成准确双端证明且收到服务器 FL/AL 确认后，独立动态路由可双向收发。与静态路由冲突时不自动授权；自动路由即使在 CrossTalk 离线时也可查看、撤权和持久入队；实际派发必须等待同一服务及账户确认好友 FL/AL 且未屏蔽。重连快照缺失时撤权、取消待发，不盲目重加。撤权后需新的双端证明，不允许直接复活旧路由。真实 Telegram/CrossTalk 联调尚未完成。见 [身份绑定](IDENTITY-BINDING.md)。

## 私聊命令及状态

- /start、/help、/id：仅向当前私聊用户回复自己的数字 ID 及说明。
- /status：同一 owner 命令及同一路由的 SQLite 快照显示本人当前授权、MSN/好友/私聊状态、双向待发及在途总数、每方向最多五项最近投递记录。历史与计数在查询时按 actor/服务/账号/联系人隔离；不显示私聊正文、MSN 地址、任意请求 ID 或其他路由信息。区分离线、同步、不同账户、联系人缺失/屏蔽/本地未授权、离线隐身/状态待确认、等待聊天槽位、握手、待 ACK 与就绪；明确显示内容拒绝、限流、过期未发送、服务器确认（不是已读）和结果未知。状态是查询时快照，并非未来送达承诺。
- 私聊自动邀请的短时冷却属于当前连接代次，管理员显式重新连接后不继承之前连接的冷却；本地命令队列满未真正提交邀请不消耗冷却。仍保留发送限额、服务端正常检查及不自动切换规则。
- 显式缩减本地联系人允许名单时，移除目标的 Telegram 授权及未派发任务同步撤销，包括仅发不收的静态绑定；重新允许该联系人不能复活旧任务/授权。
- /stop：撤销本人的路由授权并取消尚未派发的任务，不删除 MSN 好友、不恢复过去的授权。动态路由需重新双端验证；静态路由需管理员确认。
- 已配置路由被本地内容规则、授权、旧版 MSN 字节上限或待发队列容量阻止时回复固定提示；为防刷屏，控制回复按用户与 Bot 全局限额，过密时不保证回复，权限撤销仍有效。
- 为避免重发控制回复，确认 Telegram 更新游标后才发提示，结果未知不重复发送。/stop 先执行撤权，再确认更新；失败提示不等于撤权成功。

实际使用与真实账户验收见 [Telegram/CrossTalk 首阶段验收](TG-CROSSTALK-ACCEPTANCE.md)。
