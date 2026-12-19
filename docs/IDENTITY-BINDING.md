# 跨平台联系人身份与绑定（开发版）

## 已确认的需求

- 联系人可独立绑定 MSN、Telegram（TG）、Email 和 Minecraft（MC）身份。拥有 Minecraft 账户不是绑定其他平台的前提。
- 对同一联系人的统一显示名称按 **MC 游戏 ID > TG 显示名称 > MSN 显示名称** 的顺序选择已绑定、已验证且可用的名称。Email 地址和 Email 显示名称均不参与此优先级。名称缺失时按次序回退；无上述可用名称时使用不泄露身份标识的通用占位名称，不以邮箱地址代替。
- MC 改名、TG 或 MSN 改名、绑定及解除绑定后重新计算名称。显示名不是路由标识，不能借助同名自动合并账户；名称必须以纯文本显示。Telegram 的名称为经平台验证的当前用户档案显示名，而非可随意填写的绑定语句内容。
- 用户发送绑定语句，经双端控制权及接收方授权验证后自动添加对应 MSN 联系人，并开启已授权的平台间双向聊天互通；不要求先在 MC 中绑定。本阶段已实现其中的身份验证语句、签发和确认流程；自动添加好友与动态授权仍待接入。反向好友通知和普通陌生人消息不得自动授权。
- 独立平台授权、屏蔽、解绑、撤权及 CrossTalk 出站内容规则继续适用；好友添加协议确认失败或状态不明时不得自动开启聊天。CrossTalk 为首选，自建 MSN 服务仅为显式选择的备用，身份绑定不应自动迁移服务账户或聊天授权。

## Minecraft 接入目标

现有后端：Spigot 26.3。保留该游戏端，通过 Velocity 代理集中认证，不强制更换 Spigot 或重建世界。

候选组合：Velocity + HyperZoneLogin（Mojang/Yggdrasil 和 Floodgate 模块）+ Geyser/Floodgate + 自建 Yggdrasil 认证站（候选 Blessing Skin）。Java 正版、基岩版微软账户、自建外置认证启动器三种认证均需真实会话身份验证，不依赖单纯的玩家昵称或未经验证的离线 UUID。

持久身份应区分 Java 正版 UUID、基岩版 XUID 和带认证来源标识的外置认证 UUID；不同来源须完成控制权验证才能关联。对于已有玩家数据或 Floodgate 跨端链接，须先确认实际进服 UUID、现有数据与迁移策略，不允许仅按名称合并。代理与后端须使用经验证的玩家信息转发配置及网络隔离，禁止直接绕过代理访问后端；Spigot 不应直接套用 Paper 专属 modern forwarding 配置。具体认证版本组合与转发模式必须完成安全联调后再部署，避免冒名进入及旧玩家数据丢失。

## 已实现：身份元数据与一次性证明

- 私有 `identities.sqlite`，单实例持有，支持重启恢复已验证身份。一个联系人独立存储四个平台身份槽，不按名称合并，拒绝重复身份和现有独立联系人之间的隐式合并。MC Java UUID、Bedrock XUID、外置 Yggdrasil UUID 与签发方分开；TG 按 Bot ID 和用户 ID 区分；MSN 按服务、所有者账户及联系人区分；Email 按认证站及邮箱区分。若更换为完全不同的自建 MSN 站点，应使用独立状态目录，不复用旧站身份。
- 所有者本机 Web 管理页面可为 TG 或现有允许名单内的 MSN 联系人签发一次性语句 `绑定 <code>`。验证新联系人不需要 MC 或已有其他平台身份。选择已验证的源身份时，先用该源账户发送绑定语句以证明控制权，再由指定目标账户发送同一语句。只有真实适配器收到的私聊身份与预先指定的来源/目标匹配时才接受；签发不等于认证，用户自行输入的名称和账号不作为凭据。
- 使用 256 位随机码，单次使用、数据库只存 SHA-256 摘要、10 分钟有效（单进程单调时钟）、重启作废、同联系人其他证明随关联变化作废；号码错误、先提交目标、跨服务/账号/机器人、重放、过期或版本冲突均拒绝。发送绑定语句的 TG/已授权 MSN 私聊消息不进入普通消息、事件正文或桥接队列。TG 验证成功后发一条固定结果通知，不回显令牌；MSN 验证状态在本机事件中显示。网络结果未知不重试。无验证码/已失效语句不获得聊天许可。
- Web 跨平台联系人列表使用分页，显示名称依 MC > TG > MSN；无可用名称时使用通用占位符。当前 MSN 好友列表独立显示 MSN 路由地址作为操作依据、使用统一名称作为显示名称；接收消息事件保存当时解析的显示名，避免重新绑定后改写旧消息的身份标记。TG 私聊可信用户元数据更新名称；MSN 列表使用现行服务端昵称。内部可信身份接口支持解除关联、改名和版本冲突检查；尚无面向用户的解绑按钮。保持原独立桥接授权，删除、屏蔽仍由之前的协议流程撤销 Email/TG 授权，身份关联绝不恢复授权。
- 所有者 Web 仍仅限 127.0.0.1 管理界面及独立密钥，没有公开身份 HTTP API 或第三方凭据输入。验证码通过信任的会话私下交付；旧 MSNP TCP 未加密，存在会话被窃听或篡改风险，不能视为强认证通道。DB 仅文件权限保护、未加密。不要使用真实凭据或公开验证码做 CI 测试。

## 尚未实现或验收

- **自动添加陌生 MSN 好友及自动开启跨平台聊天不是本阶段已完成的功能。** 现行允许名单外的 MSN 会话仍拒绝；后续需实现只接受待验证目标的受限绑定会话（不能让一般陌生人消息通过），接收完整 ADD FL/AL 确认，再事务化启用对应授权。不得因绑定成功立即绕过原授权体系。
- Email / MC 实际身份验证适配器、跨平台动态消息路由、解绑时的统一权限撤销流程、独立联系人之间经过双重确认的合并、三路登录验收待开发。当前每个平台每联系人一个验证身份；多个 MC 档案关联与统一进服 UUID 的转换需后续设计。
- MC 皮肤方案：候选 HyperZoneLogin 的 `profile-skin` 提取、缓存并修复非官方签名，Geyser/Floodgate 处理基岩版；Blessing Skin 提供自建认证站皮肤。优先保留正版皮肤，不同时启用多个覆盖工具。MineSkin API 版本、特殊基岩版 3D 模型、Java 正版/外置/基岩版相互看到皮肤的实际兼容性均需实机验收。
- 现有 Telegram bridge 仍使用静态一对一配置和管理员独立授权，当前身份验证不创建动态桥接授权。CrossTalk、真实 TG、Email、MC 及 Linux Docker / Windows 原生实际组合验收不能用合成测试代替。

- Velocity 兼容性：https://docs.papermc.io/velocity/server-compatibility/
- Spigot 玩家信息转发：https://docs.papermc.io/velocity/player-information-forwarding/
- HyperZoneLogin 模块说明：https://docs.h2l.icu/manual/zh/
- Geyser 版本：https://geysermc.org/wiki/geyser/supported-versions/
- Blessing Skin：https://github.com/bs-community/blessing-skin-server

Geyser/Velocity 公开文档已列出 26.3 协议支持；HyperZoneLogin 与具体 Velocity/Spigot 26.3、Floodgate 版本之间的组合兼容性仍未实测。不可据此宣称三路认证已经通过。

- HyperZoneLogin 皮肤配置：https://docs.h2l.icu/manual/zh/config/profile-skin/
- MineSkin V2 迁移：https://docs.mineskin.org/docs/guides/migrating-to-v2/
