# 跨平台联系人身份与绑定设计（待实现）

## 已确认的需求

- 联系人可独立绑定 MSN、Telegram（TG）、Email 和 Minecraft（MC）身份。拥有 Minecraft 账户不是绑定其他平台的前提。
- 对同一联系人的统一显示名称按 **MC 游戏 ID > TG 显示名称 > MSN 显示名称** 的顺序选择已绑定、已验证且可用的名称。Email 地址和 Email 显示名称均不参与此优先级。名称缺失时按次序回退；无上述可用名称时使用不泄露身份标识的通用占位名称，不以邮箱地址代替。
- MC 改名、TG 或 MSN 改名、绑定及解除绑定后重新计算名称。显示名不是路由标识，不能借助同名自动合并账户；名称必须以纯文本显示。Telegram 的名称为经平台验证的当前用户档案显示名，而非可随意填写的绑定语句内容。
- 用户发送绑定语句，经双端控制权及接收方授权验证后自动添加对应 MSN 联系人，并开启已授权的平台间双向聊天互通；不要求先在 MC 中绑定。具体语句、验证码签发与确认界面尚待实现。反向好友通知和普通陌生人消息不得自动授权。
- 独立平台授权、屏蔽、解绑、撤权及 CrossTalk 出站内容规则继续适用；好友添加协议确认失败或状态不明时不得自动开启聊天。CrossTalk 为首选，自建 MSN 服务仅为显式选择的备用，身份绑定不应自动迁移服务账户或聊天授权。

## Minecraft 接入目标

现有后端：Spigot 26.3。保留该游戏端，通过 Velocity 代理集中认证，不强制更换 Spigot 或重建世界。

候选组合：Velocity + HyperZoneLogin（Mojang/Yggdrasil 和 Floodgate 模块）+ Geyser/Floodgate + 自建 Yggdrasil 认证站（候选 Blessing Skin）。Java 正版、基岩版微软账户、自建外置认证启动器三种认证均需真实会话身份验证，不依赖单纯的玩家昵称或未经验证的离线 UUID。

持久身份应区分 Java 正版 UUID、基岩版 XUID 和带认证来源标识的外置认证 UUID；不同来源须完成控制权验证才能关联。对于已有玩家数据或 Floodgate 跨端链接，须先确认实际进服 UUID、现有数据与迁移策略，不允许仅按名称合并。代理与后端须使用经验证的玩家信息转发配置及网络隔离，禁止直接绕过代理访问后端；Spigot 不应直接套用 Paper 专属 modern forwarding 配置。具体认证版本组合与转发模式必须完成安全联调后再部署，避免冒名进入及旧玩家数据丢失。

## 当前边界

以上为已确认的目标和设计约束，不代表绑定、统一名称或 Minecraft 认证已在产品中完成。现有 Telegram bridge 仍使用静态一对一配置和管理员独立授权，MSN 联系人变更仍为独立的协议确认流程。后续应加入可信身份存储、绑定挑战、动态授权与撤权、显示名解析、MC 适配及端到端回归，不以显示名替代任何现有访问控制。

- Velocity 兼容性：https://docs.papermc.io/velocity/server-compatibility/
- Spigot 玩家信息转发：https://docs.papermc.io/velocity/player-information-forwarding/
- HyperZoneLogin 模块说明：https://docs.h2l.icu/manual/zh/
- Geyser 版本：https://geysermc.org/wiki/geyser/supported-versions/
- Blessing Skin：https://github.com/bs-community/blessing-skin-server

Geyser/Velocity 公开文档已列出 26.3 协议支持；HyperZoneLogin 与具体 Velocity/Spigot 26.3、Floodgate 版本之间的组合兼容性仍未实测。不可据此宣称三路认证已经通过。
