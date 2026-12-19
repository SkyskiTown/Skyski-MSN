# 客户端后台运行与本地联调入口

本阶段仅实现客户端控制接口及本地诊断程序。**启动运行层或检查配置不会连接任何 MSN 服务，也不启动服务器、Web 监听或备用服务。** 真实公共服务尚未联调。Windows GUI 与 Linux Web 仍待开发；Telegram 和 Email 适配器已使用这些接口，分别见 [TELEGRAM](TELEGRAM.md) 与 [EMAIL](EMAIL.md)。

## 后台运行接口

`ClientRuntime(primary, backup=None)` 持有密码无关配置。调用 `start()` 创建单一后台线程，由其创建 ConnectionManager 并独占全部协议套接字。完成后可进行以下操作：

| 接口 | 行为 |
| --- | --- |
| snapshot() | 读取不可变状态：new/starting/offline/connecting/synchronizing/online/stopping/stopped，包含当前连接引用和固定错误码 |
| connect(provider, password=..., allow_legacy_tcp=True) | 显式选择服务、一次认证；返回 Future，不自动回退、重试或迁移凭据 |
| contacts(ref) | 返回已同步、不可变联系人视图（帐号、昵称、在线状态、允许与资格） |
| open_chat(ref, peer) | 发起获授权的私聊，等待 ready 事件 |
| send_text(ref, peer, text) | 提交纯文本，返回 Future[DeliveryRef]；服务器确认或不确定状态通过事件返回 |
| set_allowed_peers(ref, peers) | 更新当前服务的允许名单，撤销立即关闭有关会话 |
| events(after=0, limit=100) | 按单调游标读取内存事件，包括消息、确认、断线与诊断错误 |
| disconnect(ref) | 显式断开当前连接；未确认的投递保持 unknown |
| shutdown(timeout=10) | 拒绝新命令、取消尚未开始的命令、处理运行中操作、断开连接并等待线程退出 |

命令队列有限（默认 64 项），满载会拒绝新请求而不是无限积压。所有网络操作仍由单一线程执行；Future 可用于 GUI 调度，不能在所有者线程回调中阻塞等待另一个 Future。调用者等待 Future 超时不代表操作取消；只有尚未开始的 Future 才可取消。若关闭时 socket/DNS/HTTPS 操作尚未返回，shutdown 会报告仍在 stopping，不能将它当成已关闭。收发失败不会自动切换至备用服务，也不会自动重发不确定消息。

事件缓冲区默认 2048 条、仅内存保留；游标落后时抛出 EventGap，告知最早与最新序列号，调用者须明确恢复到保留区或刷新当前视图。掉电、异常退出或缓冲区过期不会保留完整历史。它本身不是持久化投递队列；可显式启用 [SQLite 出站任务与独立授权](OUTBOX.md)，出站投递状态独立于此内存事件缓冲。入站及直接控制台发送仍不提供持久化历史。消息内容与联系人数据需由未来 UI 进行安全显示，网页必须进行转义；此运行层为受信任本地接口，**不提供 Web/Email 用户身份认证；独立的 MSN 发送授权由可选出站层提供，仍须可信适配器验证身份**。

密码仅在明确提交的登录命令与认证执行期间存在内存，不写配置、事件或日志。已完成/取消命令释放参数引用；Python 字符串无法保证物理内存清零。错误事件和 Future 使用固定错误码，不输出原始异常、认证头、密码或票据。隐私数据不得写入公共仓库。

## 本地离线配置检查

```bash
python msn_console.py --config config.example.json --check-config
```

此命令只读取 JSON 并验证格式，不创建运行层或发起任何连接。配置文件不接受 password、token 等未知字段，拒绝重复键及超大文件。实例中使用保留域名的虚拟账户，并不代表存在实际 MSN 账号。实际配置建议复制为 config.json（已加入 Git 忽略规则）。

配置项：

- crosstalk（必填）：account、confirmed_auth_endpoint；可选 allowed_peers、approved_redirect_ips。
- selfhost（可省略）：account、dispatch_host（你的备用服务器地址）、confirmed_auth_endpoint；可选三个独立端口、允许联系人、批准重定向 IP、allow_private_network。必须单独验证并部署自建服务，不能使用 CrossTalk 的同一认证地址。
- 不写入真实密码或票据。

## CrossTalk 无凭据预检

```bash
python msn_console.py --preflight-crosstalk
```

显式执行才进行一次 HTTPS Nexus 检查和一次 MSNP9 VER 协商，无需读取配置、账号、密码、票据或启动其他适配器。返回两个固定状态，均通过才退出 0；不跟随重定向，不自动修改认证地址。此步骤不代表真实登录成功。详见 [验收流程](TG-CROSSTALK-ACCEPTANCE.md)。

实际登录错误诊断区分 HTTPS TLS、网络、重定向、异常响应与账号认证失败；对通知服务器与当前请求相符的数字拒绝回复映射到固定原因（账户需要验证、账户停用、服务限流、服务不可用、会话冲突等）。未知或错配协议回复不伪造具体原因。Web 显示相应诊断，不输出原始响应、密码或票据，不自动重试或切换备用。

## 真实服务联调准备（现在不要运行真实登录）

只有在 CrossTalk 官方现行认证端点、第三方客户端使用规则、专用测试账号和网络风险得到确认后，才使用本地配置启动：

```bash
python msn_console.py --config config.json
```

启动后默认保持离线。status 查看状态；connect crosstalk 选择公共服务，或先断开主服务后明确选择 connect selfhost。程序显示配置的认证地址，要求输入 CONNECT 确认，并仅在支持隐藏密码输入的交互终端中读取密码。绝不将密码作为命令行参数或回显。contacts 查看同步后的联系人，open <peer> 发起聊天，events 查看 ready 后使用 send <peer> <text>，再通过 events 查看服务器 ACK 或 unknown。disconnect 退出当前服务，quit 退出程序。控制台会转义远端控制字符，但显式执行 events 会在本地终端显示消息内容，勿分享包含私密内容的屏幕或日志。

MSNP TCP 仍是历史明文协议，不适合传输敏感内容。HTTPS 认证端点必须用可信证书且经核实，不能绕过 TLS。公共服务验证仅做正常登录、收发、退出等功能测试，不做压力测试。

## 本阶段回归

新增后台所有者线程、命令取消/队列满/关闭超时、固定错误码、连接代次隔离、授权撤销、事件游标过期、未知投递收尾的测试；独立原始 MSNP 帧通过本地 socketpair 验证真实后台运行中的字节流、登录、联系人和双向收发。新增配置大小/重复键/未知字段、无密码输入、无默认登录以及控制台命令测试。本地模拟 HTTPS 认证，未访问公共 CrossTalk，也未部署备用服务。本阶段没有完成全部 GUI/Web/Telegram/Email 集成安全或真实服务验收。
