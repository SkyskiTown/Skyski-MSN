# Telegram ↔ MSN 私聊桥接

本阶段实现 Telegram Bot API 的实际 HTTPS 客户端及桥接运行接口。连接 CrossTalk 仍由共享 MSN 客户端负责，自建备用只在管理员主动选择时使用。**默认没有启动任何 Telegram 或 MSN 连接，也没有使用真实账号做联调。**

## 安全范围

- 管理员明确配置一对一绑定：一个 Telegram 私聊用户对应一个 MSN 服务、账号及联系人。同一服务的同一联系人不允许同时绑定多个 Telegram 用户；避免不同用户之间分享私人消息。
- 仅接受来自 Telegram API 的正常私聊文字消息，核对 chat.id 与 from.id、is_bot=false；拒绝群组、匿名发送者、机器人、非文本内容和超长消息。斜线命令由 Bot 本地处理，不进入 MSN。
- 来源 actor 为 telegram:<bot_id>.<user_id>；账号/服务/联系人授权独立于 Email。配置绑定本身不授予 MSN 权限；私聊中的一次性身份绑定语句先由独立身份库处理，不作为普通消息转发，失败不创建权限。管理员还必须调用 runtime.grant_actor；发送时仍需 MSN 允许名单和联系人状态许可。
- MSN → Telegram 另需绑定 receive=True、当前来源授权及有效 MSN 联系人。撤销后不再发起新转发；检查通过后已经开始的外部 HTTP 发送无法撤回。消息进入运行时事件时记录有效授权版本，实际转发前再次核对。未授权时收到的消息，以及撤权后重新授权前一代的消息，不会向 Telegram 补发。已断开的连接引用被丢弃，正常切换不停止桥接工作线程。超过 Telegram 单条文本长度的入站消息不转发（不截断、不令桥接退出），仍可在本地保留的 MSN 事件中查看。
- Telegram Bot API 固定 api.telegram.org:443，验证 TLS 证书及主机名，不跟随重定向。getMe 必须匹配管理员配置的 Bot ID。Token 不写入数据库、配置文件或错误事件。
- 仅启用长轮询（不修改/删除现有 webhook）。同一个 Bot 不应同时运行其他轮询程序或数据库路径；本地 SQLite 独占仅约束同一路径。getUpdates 仅对网络错误、部分 5xx 和合理的 429 延迟至多尝试三次；不会修改 webhook。冲突、认证错误、事件缺口、未知发送结果等停止并交管理员处理；明确收到目标私聊 403 时记录拒绝并继续其他路由。不无限重试、不自动重发不确定消息。
- 每个 Telegram 更新完成持久化入队或明确拒绝后，才持久化 offset。入队完成但游标未写入时重收更新，由 MSN outbox 中的请求编号幂等化，不会再建任务。Telegram 长期离线可能导致服务端更新过期或重新生成更新编号，不承诺无限期保留。
- MSN 入站事件尚只在内存保留；新适配器从当前事件末尾开始，不自动转发历史消息。事件过期抛出 EventGap 而不是悄悄跳过；后续需要入站持久化。MSN → Telegram 转发前持久化一次性尝试标记，即使崩溃或 HTTP 响应丢失也不会自动重发。SQLite 中存储游标和转发状态、不存 Telegram Token 或转发正文。此阶段未做全量消息历史或加密存储。

实际统一宿主启动与配置可见 [统一宿主](UNIFIED-HOST.md)。该入口支持本机 Telegram 授权管理。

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

运行线程须独立于 MSN 后台所有者。Telegram 请求的超时会使停止等待延迟；不要把 stop 已设置当作线程已退出。命令失败、权限撤销、切换备用服务时，未完成的任务保留原路由及实际状态；只有 pending 且聊天可用的授权任务自动走一次持久化派发。当前没有自动发回 Telegram 的“已读”或“送达”通知，不能把 MSN ACK 当作已读。

Bot API 参考：https://core.telegram.org/bots/api （getMe、getUpdates、sendMessage）。本阶段只使用上述公开接口，CI 通过注入的本地模拟返回验证协议、TLS 配置、权限、去重、错误处理、游标断点与双向桥接，不连接 Telegram 或 CrossTalk 公共服务。

## 自动验证路由

除静态配置外，启用 MSN 自动添加时，选择已验证 TG 来源、完成准确双端证明且收到服务器 FL/AL 确认后，独立动态路由可双向收发。与静态路由冲突时不自动授权；自动路由即使在 CrossTalk 离线时也可查看、撤权和持久入队；实际派发必须等待同一服务及账户确认好友 FL/AL 且未屏蔽。重连快照缺失时撤权、取消待发，不盲目重加。撤权后需新的双端证明，不允许直接复活旧路由。真实 Telegram/CrossTalk 联调尚未完成。见 [身份绑定](IDENTITY-BINDING.md)。

## 私聊命令及状态

- /start、/help、/id：仅向当前私聊用户回复自己的数字 ID 及说明。
- /status：显示本人当前路由授权、MSN 连接状态和最多五项近期投递状态（不包含私聊正文或 MSN 地址）。服务器 ACK 不是已读。
- /stop：撤销本人的路由授权并取消尚未派发的任务，不删除 MSN 好友、不恢复过去的授权。动态路由需重新双端验证；静态路由需管理员确认。
- 已配置路由被本地内容规则、授权、旧版 MSN 字节上限或待发队列容量阻止时回复固定提示；为防刷屏，控制回复按用户与 Bot 全局限额，过密时不保证回复，权限撤销仍有效。
- 为避免重发控制回复，确认 Telegram 更新游标后才发提示，结果未知不重复发送。/stop 先执行撤权，再确认更新；失败提示不等于撤权成功。

实际使用与真实账户验收见 [Telegram/CrossTalk 首阶段验收](TG-CROSSTALK-ACCEPTANCE.md)。
