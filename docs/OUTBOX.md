# 持久化投递与独立 MSN 授权

本阶段增加 SQLite 出站任务与来源用户的独立发送授权，并接入实际 MSN 客户端后台线程。出站层本身不是 Web 身份认证或完整消息历史；现有 [Telegram](TELEGRAM.md) 和 [Email](EMAIL.md) 适配器依赖此层的授权和持久化状态。

## 使用与边界

- 可选启用：`ClientRuntime(primary, backup, outbox_path="private-data/outbox.sqlite")`。先建立仅管理员有权限访问的本地目录。默认不启用数据库，不登录、不启动任何服务。
- 配置使用不同的 CrossTalk 和自建备用服务账户；一个账号的待处理消息不能切换到另一个服务，哪怕地址相同。
- 所有此数据库的访问、授权修改及 MSN 网络发送由同一个后台线程串行执行；Telegram HTTPS 由独立工作线程执行，先由所有者事务认领一次性收件任务。第二个进程/实例不能同时拥有同一个数据库：独立 SQLite 文件的写事务持有唯一所有权，异常退出由操作系统释放锁。不得直接修改数据库、删除正在使用的锁文件或放在不可靠的共享文件系统。
- POSIX 新文件采用 0600，拒绝已有组/其他用户可访问的数据库或锁文件；Windows 需要管理员设置私人目录 ACL。数据库**并未加密**：待发送正文、联系人、来源标识、投递状态和用于幂等的正文 SHA-256 摘要会落盘。正文在认领/取消时清除，历史元数据保留用于去重；SQLite、安全删除设置和文件权限不等同于对备份、磁盘或旧页的物理擦除。不要把真实数据上传仓库。
- 待处理记录有限（每来源用户 1000 条、全库 10000 条）；在本项目独占数据库中按插入顺序选取每个路由的待发任务，同一秒入队及系统时钟回拨不导致任务乱序（禁止外部修改/重建表或行号）；目前终态元数据不自动过期，保留幂等性，后续需按实际运营需求设计归档/保留策略。

新增 [MSN 出站内容规则](OUTBOUND-POLICY.md)：创建任务和实际发送前均检查正文，旧待发内容不符合新规则时取消并记录固定拒绝原因。内容规则引入于 schema 3；当前 schema 6，升级前备份。

## 独立授权

只有可信的管理层或认证适配器可以调用这些接口。来源用户标识必须来自已验证的本地用户/Telegram 身份，不接受未经身份验证的客户端自报 actor。管理操作（授权、撤销、实际派发）必须由管理员/可信服务控制。连接引用不是授权令牌，不能将这些运行层方法直接暴露为公网 API。

授权范围是 (来源用户, MSN 服务, MSN 账户, MSN 联系人)。来源命名空间独立，例如 email:42 与 telegram:42 不相同；Email 登录或邮箱使用权限本身不授予 MSN 权限。同时还要求原有 MSN 账户的联系人本地允许名单和服务器联系人状态允许发送。

```python
# 仅示意接口；此段本身不登录，也不发送任何消息。
# runtime = ClientRuntime(primary, backup, outbox_path="private-data/outbox.sqlite").start()
# 以下例子在可信管理端/适配层调用：
actor = "email:42"
provider = "crosstalk"
account = "owner@example.invalid"
peer = "friend@example.invalid"

# 管理员明确授权这一对象，不是开放整个账户。
runtime.grant_actor(actor, provider, account, peer).result()
job = runtime.enqueue_job(actor, provider, account, peer, "source-event-123", "Hello").result()
print(job.status)  # pending
```

enqueue 只写入待处理任务。实际登录并完成联系人同步、开聊天、收到 ready 后，可信调度者显式调用 `runtime.dispatch_job(ref, actor, job.id)`，返回最新 JobView。若聊天尚未就绪、忙碌或不在 MSN 允许名单，拒绝派发并保持 pending，不错误标记为已发送。一次 dispatch 开始前会重新校验授权代次。返回的 pending/awaiting_ack/unknown 不能解释为 ACK。

- `job_status(actor, job_id)` 与 `list_jobs(actor, limit=100)`：查询该来源本人任务的状态及路由信息，不返回正文、票据或密码。
- `cancel_job(actor, job_id)`：取消尚未派发的 pending 任务；对于已开始的任务只返回现有状态，不承诺撤回。
- `revoke_actor(actor, provider, account, peer)`：原子撤销并取消该范围内所有 pending；重新授权不会复活被撤销的旧任务。已进入网络发送的任务不能召回，等待实际 ACK 或 unknown。
- 同一来源 request_id 的相同内容/路由只返回原任务，即使终态也不再发送；相同编号换正文、联系人、账户或服务会拒绝。

## 状态与故障处理

```text
pending --grant revoked/cancel--> cancelled
   |
   | current grant + authorized ready chat;
   | durable reservation committed before writing socket
   v
dispatching --> awaiting_ack --> sent (server ACK, not read receipt)
       |               |
       +---------------+------> unknown (failure, disconnected, crash)
```

认领提交后才进行网络写入；数据库状态与外部服务不可能构成一个分布式原子事务。崩溃时任何 dispatching/awaiting_ack 一律变为 unknown，即使可能尚未实际发出；这是避免重复发送的保守选择。未过期的待发送 pending 任务保持原状态，由可信调度者在同一服务/账户、授权和会话都可用时派发。关闭连接、切换服务或重启都不重投 unknown。明确确认并由用户建立新的独立请求才可重新发送，不能复用原请求编号当重试按钮。

服务器 ACK 状态在后台线程上直接持久化，经服务、账户、联系人、连接代次和投递标识校验，不依赖内存事件游标。没有 ACK 的任务不得被显示为 sent。若数据库写入出错，运行层停止并尝试断开、将未确定投递标为 unknown；下一次成功打开数据库会再次进行恢复。不承诺磁盘故障时保留全部数据。

## 验收范围

- 测试真实 SQLite 文件、单实例锁、完整子进程非正常退出及恢复、来源命名空间和跨账户/服务拒绝、重复请求冲突、撤销再授权、错误 ACK 代次、已发送后不得重投。
- 测试实际后台客户端的本地 socketpair 原始协议帧、DB 任务通过聊天连接发送并由 ACK 更新状态，重新打开数据库核验。
- 测试内存事件过期后持久化状态仍可查询、正常退出中的不确定状态和未启用数据库的默认行为。
- 没有连接 CrossTalk 公共服务，没有真正登录用户账号；没有启动自建服务。Telegram 和 Email 已有独立适配器及出站调度，尚未通过实际外部服务和现有完整应用的联调；完整 Email 入站历史仍待开发。TG 专用收件持久化见下节。

## 自动联系人目录（schema 4）

自动添加证明完成后，服务端完整 FL/AL 确认以及当前身份版本校验是写入目录的前提。目录与 TG 授权在一个 SQLite 事务内启用，授予新 epoch，取消旧 pending；独立身份数据库与服务端不是分布式事务，部分完成时保守地不授权。重启恢复还需当前服务确认好友资格。撤权、身份版本变化和联系人删除/屏蔽不会复活旧授权。

## Telegram 收件队列（schema 5）

从 schema 0–4 事务升级，不改变旧出站请求编号。每条收件记录绑定 actor、服务、账户、好友和授权版本；仅已授权收件路线可持久化正文，非本地 Web 全量聊天历史。待认领正文在程序重启后保留，24 小时过期，时钟回拨使未来时间戳待发过期。每 actor 1000 条，全库 10000 条；满时记录固定错误，不因容量异常停止 MSN 客户端。认领前重新核验路由、授权版本和在线好友资格；SQLite 事务将正文清除并标记 dispatching，再由 Telegram 工作线程调用 HTTPS。成功为 sent（API 接受，非已读）、403 为 rejected、不确定为 unknown；进程退出后 dispatching 恢复为 unknown，不重发。退出/撤权/修改收件配置不能撤回已认领的外部发送。取消、到期、发送后不保留正文，终态元数据保留至多 7 日与 10000 条。数据库未加密，部署者须设置私人目录权限并保护备份。


## Telegram 出站积压清理（schema 6）

从 schema 0–5 事务升级，保留授权、请求编号、既有状态和投递标识，增加可空的 expired_at 和 pending 时间索引。仅 Telegram 来源、仍处于 pending 的任务从本地入队时间起满 24 小时，或其创建时间超前于本机时钟时，取消并清除正文，保留终态和正文摘要以防旧更新重放。对外状态仍为 cancelled，拒绝原因 expired；TG /status 显示“待发送已过期（未发送）”。启动、运行时每分钟（包括断开 MSN 时）、查询待发、查询状态、入队容量检查及实际认领前都会检查过期；事务中的最后认领边界不会认领过期任务。再次提交原请求只返回原终态。如确需发送，用户必须重新发起独立请求。

不会将旧任务的期限因软件升级或重新启动而重新起算，因此升级前应备份并核对尚未派发的 TG 任务。该期限从本地持久入队起算，不是 Telegram 用户最初发送时间。Email 任务原保留策略不变；已认领或待 ACK 的 TG 任务不因该清理改写，继续按真实确认或 unknown 处理。终态元数据不能自动重放，仍不自动清除出站幂等记录。
