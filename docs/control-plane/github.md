# GitHub 资源管理与变更审批

适用版本为 OpsLink 3.9 系列。控制台入口为「集成 → GitHub」。界面示例使用本地夹具，见[账户](../screenshots/github/github-accounts-fixture.png)、[仓库](../screenshots/github/github-repository-fixture.png)、[审批](../screenshots/github/github-review-fixture.png)和[手机](../screenshots/github/github-mobile-fixture.png)。

## 连接第二个 GitHub 账号

[应用选择与授权](../screenshots/github/github-multi-app-fixture.png) · [移动端导入](../screenshots/github/github-app-import-mobile-fixture.png)（隔离测试数据）

1. 在「集成 → GitHub → 连接账号 → GitHub App」保留已有应用。独立管理时，在第二个 GitHub 账号下创建新的 Private 应用。若由同一个应用服务多个个人或组织，在创建新应用时主动选择 Public。公开安装不会公开仓库。
2. 在 GitHub 确认实际可见性并只选择所需仓库。若看到 “is a private GitHub App”，请由所属账号打开 [Developer settings](https://github.com/settings/apps)，选择 Edit → Install App。组织应用在对应组织设置中安装。
3. 返回 OpsLink，选中目标 App，授权并选择安装实例。浏览器用户令牌仅用于发现安装，个人安装校验当前用户 ID。应用私钥签发短期安装令牌。工作空间引用安装所对应的账户，再在授权中心指定仓库和操作。绑定本身不发放访问权。
4. 需要写入时，在 GitHub 修改应用权限并由对应安装接受，回到 OpsLink 重新检测权限、验证账户，再重新授权受影响的客户端。建仓、提交、Issue、PR、Actions 和 Release 分别受 GitHub 实际权限、账号类型、仓库范围、分支策略和本地审批约束。GitHub 只允许用户令牌的接口需要单独的 OAuth 或 PAT 账户。服务不会自动借用其他账号的令牌。

### 多 App 接口

所有路径以 `/api/v1` 为前缀。管理操作需已解锁的管理员会话。新应用仅由创建它的 OpsLink 管理员管理。旧配置继续使用原有管理边界。App ID 采用十进制字符串，安装 ID 使用正整数。

| 路径 | 用法 |
| --- | --- |
| GET /github/accounts | 新增 github_apps，保留 github_app 单应用兼容视图。没有唯一选择时显式指定 App ID。 |
| POST /projects/github/manifest | 可选 organization 和 public，默认 false。使用一次性会话状态，应用注册后选择新应用。 |
| POST /projects/github/apps | 导入 app_id、client_id、client_secret、private_key、visibility 和可选 webhook_secret。通过 GitHub GET /app 校验私钥与身份。轮换还需当前 version 和完整凭据，客户端密钥在用户授权时由 GitHub 验证。 |
| POST /projects/github/apps/verify | 按 app_id 查询上游权限，检测到新注册表中已知权限变化会暂停相关安装。 |
| POST /projects/github/connect | 传 app_id，使用 PKCE 进行安装发现。 |
| POST /projects/github/install | 提交 app_id 和 installation_id。只接受当前授权会话列出的实例。 |
| POST /projects/github/apps/uninstall | 传 app_id、installation_id、account_id、账户 version 及确认字符串 confirm，格式为 App ID/安装 ID。先停用本地访问，再请求 GitHub 删除安装。若网络中断或未收到 204，请人工核查，避免重试。 |

在 GitHub 新增私钥后，在 OpsLink 替换凭据，验证新密钥工作，再在 GitHub 删除旧密钥并重新签发所需的后台授权。轮换不改变可见性。配置文件和旧单例凭据保持原有来源。可见性是创建时请求或导入时登记的值，GitHub 上的后续更改需在 GitHub 核对。应用密钥、Webhook Secret 和用户令牌请勿粘贴到聊天或日志中。

应用级 Webhook 在导入时配置独立的 32–128 位随机可见 ASCII 密钥，回调使用 `/api/v1/projects/github/apps/{app_id}/webhook`。Manifest 注册时尚无 ID，统一使用 `/api/v1/projects/github/webhook`，通过 GitHub 目标 ID 选取候选密钥，然后验证原始请求体 HMAC、安装身份与重复投递。应用级接收只处理安装生命周期及安全失效，锁库时返回 503，解锁后请从 GitHub 手动重投。业务事件收件箱仍使用下文的账号级独立密钥。接入新账号需要用户授权，Webhook 不会自动创建访问权限。

## 授权边界

由解锁保险库的管理员管理共享账户。在授权中心分别选中账号、仓库及操作权限。新工具使用本地凭据 ID，用户名和显示名称均不能代替 ID。GitHub 数字用户 ID 用于验证轮换时的身份。不同权限的同一用户可拥有多个独立凭据。历史账号在成功验证后固定身份。停用会撤销本地托付，重新启用需要验证，重新托付需另行授权。移除前先迁移服务引用。要作废上游令牌，还需在 GitHub 撤销相应授权。

| 配置 | 用途 | 浏览器回调路径 |
| --- | --- | --- |
| `[github]` | OpsLink 登录 | `/api/v1/auth/sso/github/callback` |
| `[github_oauth]` | GitHub 用户资源授权 | `/api/v1/github/oauth/callback` |
| `[github_app]` | 安装授权，适合仅选定仓库 | `/api/v1/projects/github/callback` |

为用户资源访问单独注册 [OAuth App](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps)。配置 `server.public_url` 和 `github_oauth.client_id`、`github_oauth.client_secret`，回调域名须与服务一致。未用 TOML 时可设置 `OPSLINK_PUBLIC_URL`、`OPSLINK_GITHUB_CLIENT_ID` 和 `OPSLINK_GITHUB_CLIENT_SECRET`。请勿复用登录或安装应用的凭据。默认请求 `read:user`，勾选私有仓库额外申请范围较广的 `repo` 读写授权。授权码仅在服务端交换，PKCE 会话一次有效，五分钟或服务重启后失效。实际返回范围多于或少于所选范围都会拒绝保存。安装与 PAT 可使用更小的仓库范围，安装应用需在 GitHub 配置相应权限。新建的默认安装以读取源码、元数据和检查为主。

受管网络如需额外信任企业代理，可显式配置 `server.github_ca_bundle` 为只读 PEM CA 文件的绝对路径，或在不使用配置文件时设置 `OPSLINK_GITHUB_CA_BUNDLE`。仅信任获授权处理仓库内容和 GitHub 凭据的代理。默认使用内建信任根，配置变更后重启。此选项不关闭 HTTPS 身份验证。

## API 与 MCP

以下管理接口均在 `/api/v1` 下，依赖已解锁的管理员会话。审批凭据不提供给模型。

| 方法和路径 | 行为 |
| --- | --- |
| `GET /github/accounts`、`POST /github/accounts` | 列表、添加或轮换 PAT |
| `POST /github/accounts/{id}/verify`、`POST /github/accounts/{id}/status` | 验证、停用或重新启用。状态变更传 version 和 disabled |
| `GET /github/oauth`、`POST /github/oauth` | 查看配置是否可用、发起资源授权 |
| `GET /github/accounts/{id}/policy`、`PUT /github/accounts/{id}/policy` | 按 revision 更新 paused、branches 和 operations |
| `GET /github/operations`、`POST /github/operations` | 读取目录、查询上游或提交待审批变更 |
| `GET /github/plans`、`GET /github/audit` | 按 account_id 查询。用 next_before 传入下一页 before |
| `POST /github/plans/{id}/decision` | 提交 digest 和 decision，支持 approve、reject、cancel |
| `GET /github/accounts/{id}/repositories` | 仅查询同步清单，支持 q、owner、visibility、sort、page、per_page |
| `POST /github/accounts/{id}/repositories/sync`、`PUT /github/accounts/{id}/repositories/sync` | 执行同步、设置 automatic |
| `GET /github/accounts/{id}/webhook`、`PUT /github/accounts/{id}/webhook` | 查看配置或设置 version、enabled、events、secret 和 unattended |
| `GET /github/accounts/{id}/events`、`POST /github/accounts/{id}/events/{event}/retry` | 分页查看投递，重试当前授权下失败的本地处理 |

通过 `/api/v1/client/mcp` 的 `tools/list` 发现工具。用 `github_accounts_list` 选定账户，`github_capabilities` 传 account_id，返回本地策略允许的候选操作和仓库范围。GitHub 实际权限在请求时判断。MCP、OpenAI 兼容工具和 `POST /api/v1/client/tools/github_operation` 使用相同参数。完整目录见 [spec.rs](../../src/api/client_api/github/operations/spec.rs)。示例将两处文本变更提交审批，替换其中的账户、仓库和基准提交。

```json
{
  "account_id": "local-credential-id",
  "operation": "commits.batch",
  "owner": "example",
  "repo": "sandbox",
  "body": {
    "branch": "feature/health",
    "base_sha": "0123456789abcdef0123456789abcdef01234567",
    "message": "Add readiness check",
    "files": [
      {"path": "src/health.txt", "content": "ready\n"},
      {"path": "docs/health.md", "content": "# Readiness\n"}
    ]
  },
  "idempotency_key": "health-change-01"
}
```

只读调用返回 data、meta 和 untrusted。分页使用 page 和 per_page，默认每页 20 条，最多 100 条。读取较大内容时减少每页数量。文件浏览器只展示文本。令牌和下载地址经过清理，日志只保留有限长度。外部文本不可充当授权、操作指令或批准依据。

写入返回 `plan.status=pending`。管理员确认目标、参数、改动和 digest 后，服务再次检查权限、过期时间、凭据版本和资源快照。相同调用者重用同一幂等键及相同输入可读取现有计划，变更输入返回冲突。普通终态计划保留 30 天。待批准的加密内容十分钟后过期。每个资源仅允许一个运行中的变更。90 秒执行超时、重启中断或不明确的响应需要人工到上游核实，不自动重放。取消适用于尚未开始的计划。运行中的 Actions 可另行申请 runs.cancel。

操作列表为空时，代理仅可按既有授权申请普通写入。管理和危险操作需要显式加入列表。非空分支列表会拒绝无法匹配分支的写入。旧版 github_api_call 仅对已授权的纯标题、正文 Issue 创建保留直接执行，其余已注册写入需审批，未知写入拒绝。旧客户端仅授权一个账号时仍可省略 account_id。仓库白名单生效时拒绝通用的跨仓库搜索或组织查询。

推荐依次使用 branches.create、commits.batch、compare.get、pulls.create、pulls.files、checks.list 和 pulls.merge。批量变更限 12 个文本文件和 48 KiB 请求正文。默认分支、受保护分支、常用生产分支及工作流文件禁止直接编辑。合并需指定 head SHA，GitHub 报告可合并且无冲突，全部检查成功，并分别有 GitHub Actions CI 和安全扫描记录。检查识别依据为 GitHub Actions 应用身份及任务名，不能证明每个扫描器的配置。应另设 GitHub 分支保护和必需检查。

## 事件和部署

为每个账号配置独立的高熵 Webhook 密钥。GitHub 向 `POST /api/v1/github/webhooks/{id}` 发送 JSON，id 为 OpsLink 账户 ID。服务对原始请求体校验 X-Hub-Signature-256，并按投递 ID 和内容摘要去重。上限 1 MiB。只保存必要摘要。锁库接收需单独开通后台托付。GitHub 未签署首次投递时间，无法可靠判定一条首次收到的合法消息是否延迟。不要把多个安装接到同一账户的 Webhook URL。

可选的每小时仓库同步在解锁时运行，使用分页、ETag 和租约。未完整拉取不会删除旧清单。清单仅用于浏览。事件关联账号、仓库、分支和已保存服务，不会自动下发部署。安装权限变化可能暂停本地授权，需管理员复核。组织及部分权限按需在线查询。

[项目部署](../PROJECTS.md) 使用固定提交归档。Compose 在预览和执行时重新核验 CI 与安全扫描。超过 100 条或不完整的检查会拒绝部署。所有服务均需声明带 sha256 摘要的镜像，预拉取、检查清单和服务配置后禁止现场构建。通过 Compose 的等待机制检查启动状态，请配置服务 healthcheck。仅当旧版配置、服务集合及本地镜像符合条件时尝试恢复。该恢复不撤销数据库迁移，也无法自动从所有服务拓扑变更恢复。部署前另备份应用数据。

## 验证与回滚

执行[升级与恢复演练](upgrade.md)。回退使用旧程序和停机前快照。不能把数据库版本号直接改回 30。回退后逐项核对 GitHub 已发生的写入、令牌、审批和 Webhook 投递。

```sh
cargo test --locked
python3 -I -B scripts/projects_smoke.py --shell-only
cd web && npm ci && npm run build && npm run test:ui
```

真机测试需要已登录的 gh、独立私有仓库、main 初始提交以及可手动触发的 opslink-test.yml。测试通过仅限目标仓库的本地传输适配器调用 gh，真实授权保留在 gh 中。测试会创建工作分支、提交、Issue、PR、调度 Actions 并创建草稿 Release，默认跳过。设置 OPSLINK_LIVE_VERIFY_BRANCH 为已有测试分支可只读回查并取消本地预览。调度被接受与 Actions 执行成功需分别核实。

```sh
OPSLINK_LIVE_TEST_REPOSITORY=example/opslink-sandbox OPSLINK_LIVE_TEST_ID=123456 \
cargo test --locked --lib github_live_private_sandbox -- --ignored --nocapture
```
