# OpsLink 3.8 组织与授权

## 先确认谁有权限

**平台管理员**管理本地登录身份和平台保险库。只需要访问团队空间的人应使用受限子账户。组织管理员不会因此获得平台管理员登录、个人主机或保险库权限。GitHub 登录、GitHub 资源授权和 MCP OAuth 是独立的授权流程。

**组织所有者**可以创建空间、管理成员和邀请独立管理员。个人工作空间沿用历史平台管理域。升级时每个旧团队各获一个独立兼容组织。所有者选择接管后，系统以当前成员角色作为组织上限，保留直接授权、资源组和旧版自定义角色。接管前先检查下列事项。

1. 备份并演练恢复，核对组织、工作空间 ID 和成员。相同显示名称不表示属于同一组织。通过旧 API 只传组织名称创建的团队仍处于兼容模式。
2. 核对 GitHub 和云账户归属。原有凭据保留在原管理域，系统不会根据显示名或最后一次连接推断所有者。新建个人云和 GitHub 凭据按创建者隔离。只在目标空间绑定需要使用的账户和资源组，另行授权客户端可访问的仓库、主机及具体操作。
3. 清空在途任务。接管会清除未兑换的空间邀请、取消未执行的审批任务并使相关 OAuth 同意失效。无法确认历史发行者的工作空间密钥在接管后须轮换。上游已接收的操作需要人工核对结果。
4. 在权限矩阵检查有效权限和拒绝来源。对每个受限身份实际执行一次获准的只读操作和一次应当被拒绝的跨空间访问，然后再恢复写入。

![团队授权和显式拒绝](../screenshots/iam/iam-team-local.png)

[移动界面](../screenshots/iam/iam-team-mobile-local.png) · [权限矩阵](../screenshots/iam/iam-permissions-local.png) · [移动权限矩阵](../screenshots/iam/iam-permissions-mobile-local.png)

## 判定规则

受管空间要求有效的登录主体、有效的组织成员关系、至少一个直接或团队授权。直接停用和移除优先于团队继承。取空间直接角色与各绑定团队角色的并集，再取与组织角色的交集，扣除成员、团队和工作空间显式拒绝。直接资源组范围继续限制继承权限。暂停空间保留只读权限。还需通过目标账户、资源绑定、密钥、工具、上游和审批检查。权限预览描述本地成员在该空间的权限，上游可以进一步拒绝。

Owner、Admin、Operator、Developer、Viewer 和 Auditor 的权限列表以组织详情的 roles 为准。自定义组织角色为上限，自身不会授予工作空间访问权。团队不能绑定 owner、admin 或含管理权限的角色。只有组织所有者可以转移所有权，接任者必须是有效、无到期或拒绝限制的管理员并本人确认。

首位管理员通过用户名绑定的一次性邀请加入，邀请有效 24 小时。仅有所有者的初始组织可以直接配置权限。首次有管理员后，普通组织授权变更和受管工作空间成员授权进入独立复核。移除或停用、仅收紧的紧急暂停立即生效。移除最后一名复核人后需重新邀请管理员。审批绑定组织、版本、申请人、目标身份、完整变更和 10 分钟截止时间。数据库事务保证同时提交只能成功一次。组织版本变化会取消旧申请。其他操作仍按各自的现有审批策略执行。

工作空间服务密钥按实际使用的当前或交接密钥核对发行人，复核服务账户、资源组、权限与有效期。无人值守执行仍需既有的独立密钥和按资源封装的委托。共享账户不会复制原凭据或隐式继承源空间的后台委托。手工 OAuth 应用按稳定身份归属，无法追溯创建人的旧应用需重新注册。已授权工具名称有快照上限。修改资源范围后需要重新同意，单纯轮换或改名不会采纳新增的通配工具。

## HTTP 协议

以下路径相对于 `/api/v1`，IAM 管理接口只接受登录会话。使用同源 JSON 请求。平台管理员执行管理变更需要当前会话已解锁。密钥、邀请码及 Cookie 不应写入日志或工单。

| HTTP | 路径 | 用途 |
| --- | --- | --- |
| GET | /iam | 当前主体、可用权限名、组织与可见空间 |
| POST | /iam/organizations | 使用 name 创建组织，返回 id 与 revision |
| GET | /iam/organizations/{org} | 管理员查看成员、角色、团队、绑定、审批和当前版本 |
| POST | /iam/organizations/{org} | 提交 revision、action 及对应变更字段 |
| POST | /iam/join | 提交一次性 token，只可由被邀请的现有用户接受 |
| POST | /workspaces | 使用 name 和 organization_id 创建受管空间 |
| GET | /iam/organizations/{org}/effective | 用 workspace_id 和 username 查询自己或管理员可查看的成员 |
| GET | /iam/organizations/{org}/audit | 用 operation、actor_id、before、limit 过滤，next_before 为下一页游标 |
| GET / POST | /workspaces/{ws}/integrations | 查询及绑定、解绑 GitHub 或云账户，提交 action、kind、account_id、group_id、version 及写入上限 |
| GET / POST | /iam/sessions | 查看本人设备与过期时间，提交 id 或 others 为 true 撤销其他会话 |

组织变更支持 `adopt`、`member.invite`、`member.set`、`member.remove`、`owner.transfer`、`team.set`、`team.remove`、`team.bind`、`team.unbind`、`role.create`、`space.policy` 和 `review`。时间为 Unix 秒。下例表示在当前版本暂停写入并保留指定拒绝项，实际请求应合并已经存在的拒绝项。

```json
{"revision":7,"action":"space.policy","workspace_id":"<workspace-id>","paused":true,"denies":["github.write"]}
```

需要复核时返回 `{"pending":true,"id":"<approval-id>"}`。兼容的工作空间成员接口也可能返回该结果，此时变更尚未生效。复核人重新读取对应组织详情后提交以下请求。

```json
{"revision":7,"action":"review","id":"<approval-id>","approve":true}
```

409 表示版本、审批或资源已改变，先重新读取并确认目标。403 表示当前授权不足。423 表示需解锁当前会话。会话设备是浏览器与系统的粗粒度提示，不能用作强身份认证。

## 验证和限制

```sh
cargo test --locked --quiet
cargo build --locked
python3 -B scripts/iam_smoke.py
python3 -B scripts/control_upgrade_smoke.py /path/to/schema31/aegis-ssh
```

先按仓库构建说明生成 web/dist。HTTP 演练只用临时目录和回环端口，覆盖同名组织隔离、成员降级、组继承、重放、会话、审批竞争与锁库。数据库和外部密钥恢复详见[升级与回滚](upgrade.md)。

本版保留现有 Google、GitHub 登录及 MFA。未提供通用企业 OIDC 目录同步、所有凭据类型的统一共享适配、多阶段 IAM 审批编排或独立的组织审计归档策略。IAM 审计表阻止应用内修改和删除，数据库管理员仍须实施外部备份与访问控制。真实多家云读写和两个独立 GitHub 用户的端到端授权需专用测试账户。
