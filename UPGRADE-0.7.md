# OpsLink 0.7 使用与部署

新功能按需开启。原有主机、主密码和加密凭据沿用。配置模板见 旧版 `.env.example`（2.3.0 起见 [迁移说明](UPGRADE.md) 和 [新模板](opslink.toml.example)）。Compose 使用服务的 `env_file` 注入变量。修改后执行 `docker compose up -d --no-deps <服务名>`，只重建 OpsLink。避免把真实密钥放进版本库、截图或诊断日志。

## 建立账号边界

1. 先用原主密码登录，在「账号与安全」建立首个管理员。账号名使用 3 至 48 个英文字母、数字、点、短横线或下划线。设置独立登录密码，长度 12 至 256 字节。
2. 选择「生成动态码密钥」，在 Authenticator 中手动添加基于时间的密钥，输入 6 位动态码确认。使用 TOTP、SHA-1、30 秒步长，支持前后一个时间窗。保持手机与服务器时钟同步。登录时已用的时间步不能重复使用。
3. 建立首个管理员会清除旧会话并关闭主密码直接登录。先使用账号密码和已绑定的动态码登录，再用原主密码为当前会话解锁。管理员锁库会关闭共享交互连接，正在执行的远程操作可能中断。后台连接独立。
4. 建议配置并验证第二个管理员作为恢复途径。管理员可以重置其他账号的密码、重新绑定 TOTP、注销其所有会话、停用和删除账号。先给所有需要登录的用户绑定动态码，再设 `OPSLINK_REQUIRE_TOTP=true`。开启后未绑定的已有账号无法登录。无独立账号时仍保留首次迁移入口。
5. 所有管理员共享同一套主机、历史与凭据库。只读成员只见主机名称、采样摘要、聚合趋势及调度状态。审批员还可以查看 AI 提案摘要与按规则脱敏的命令、差异及回滚计划。审阅内容可能含有业务细节，按需授权。双人审批在「运维中心 → 巡检与告警」开启，适用于 AI 提案。审批员同意后仍由管理员确认执行。审批员不能打开终端或管理 Compose。

`/data/service.key` 在创建独立采集密钥或 TOTP 时生成。它用于保护数据库里的采集私钥与 TOTP 密钥，和主密码相互独立。限制数据目录访问，单独妥善备份此文件。机器同时失陷时本机密钥不能提供隔离。不要在丢失服务密钥后用新文件替代。

## 在 Cloudflare 后部署

开启 HTTPS 和 `AEGIS_SECURE_COOKIE=true`，让反向代理支持 WebSocket 与 SSE，禁止缓存 `/api/*`。避免公开暴露源站端口。下列两项可以单独使用或组合，在切换前保留可用的服务器管理通道。

| 功能 | 变量与行为 |
| --- | --- |
| [Turnstile](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/) | 同时配置 `OPSLINK_TURNSTILE_SITE_KEY` 和 `OPSLINK_TURNSTILE_SECRET`，建议指定 `OPSLINK_TURNSTILE_HOST` 为页面域名，不含协议或端口。初始化、登录及解锁表单都在后端调用 Siteverify。 |
| [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) | 建立自托管应用与访问策略，`OPSLINK_ACCESS_TEAM` 只填团队前缀，`OPSLINK_ACCESS_AUD` 填该应用的 Audience。代理须转发 `Cf-Access-Jwt-Assertion`。源站检查 RS256 签名、签发者、受众、时效。公钥缓存 5 分钟。除 `/api/v1/health` 外，缺少断言或仅设置一项都会拦截访问。 |

Access 作为站点前置校验。通过后仍需 OpsLink 登录。登录被拦截时从服务器纠正环境变量并重建容器。不要只传递邮箱或开启 DNS 代理就当成身份认证。

## 锁库持续监控

- 初次解锁后，等后台采集建立连接。默认每 20 秒一次。既有采集连接仅用于内置脚本，在手动锁库、空闲锁库和退出后可继续采样。交互凭据仍从内存清除。未配置独立密钥的主机，服务重启或连接断开后需要重新解锁。
- **需要重启自动恢复的直连主机**先测试 SSH 并核实主机指纹。进入「运维中心 → 运行状态」，选择主机，点击「生成受限公钥」。这会切换到新密钥，请立即将完整的一行追加到对应远端用户的 `~/.ssh/authorized_keys`，保持原有其他条目并点击「验证」。该行必须保留 `restrict,command=` 的全部内容，仅复制末尾公钥会丢失远端命令限制。要求远端 OpenSSH 支持 restrict，具备 `base64 -d` 和 `sh`。工具不会自动改写目标机器的授权文件。
- 生成后如未成功安装，可点击「撤销」恢复会话采集，并同步删除远端对应的 `opslink-monitor-主机ID` 条目。更换目标、用户名或主机指纹时需重新配置。通过 ProxyJump 的目标当前支持会话延续。
- 锁库页点「保持锁定，查看实时监控」。状态约每 8 秒刷新，样本超过 3 个后台采集周期标记为过期。趋势中的 CPU 与内存显示均值，磁盘显示峰值。7 天、30 天、90 天的聚合粒度分别为 1 小时、4 小时、1 天。升级会从现存原始历史回填。没有历史的时段不补造数据。

## 巡检、告警与知识库

- 在「运维中心 → 巡检与告警」设定分钟间隔并保存。0 表示关闭。巡检最短 5 分钟，备份最短 60 分钟。后台约每 30 秒检查，首次无记录会在下次检查触发。同类任务不重叠，手动运行会重新计算下次时间。
- 默认解锁后使用已配置的默认模型，未指定时取首个服务商。锁定时生成本地摘要。要在锁定时使用 AI，请提供独立的 `OPSLINK_INSPECT_KEY`、`OPSLINK_INSPECT_URL`（HTTPS API 基址）、`OPSLINK_INSPECT_MODEL`、`OPSLINK_INSPECT_TYPE=openai` 或 `gemini`。独立客户端直接连接，不使用凭据库中的代理。该配置优先于交互模型。模型按服务商计费，仅发送编号、采样时间和运行指标，不提供操作工具。
- 可设置 CPU、RAM、磁盘告警线，持续时间控制外部通知。设置 `OPSLINK_WEBHOOK`、`OPSLINK_FEISHU`、`OPSLINK_WECOM` 中需要的 HTTPS 端点，或配对 `OPSLINK_TELEGRAM` 机器人令牌与 `OPSLINK_TELEGRAM_CHAT`。消息包含主机名和告警内容。通用 Webhook 接收 JSON 字段 `id`、`text`、`resolved`。记录每条事件在各通道的成功发送状态，已通知事件恢复后推送恢复消息。可在页面设置静默一小时并保存。
- 「任务历史」汇总最近 150 条任务及审计。新任务记录保留 90 天，重启时未完成的任务标为 interrupted。报告和任务摘要在 SQLite 内以明文保存。交互终端不会逐键记录密码、命令或输出。右键选区会尝试复制到剪贴板并填入本地命令栏，手动确认后才发送。
- 「知识库」存储手册与复盘，正文随凭据库加密，标题明文。AI 输入栏的书本图标可按问题或检索词在最近 100 篇文档里按关键词排序。选中文档或巡检报告才会附加。发送前检查敏感内容。
- GitHub 保留仅浏览器令牌方式。可选配置 `OPSLINK_GITHUB_ID`、`OPSLINK_GITHUB_SECRET` 与 `OPSLINK_GITHUB_REDIRECT=https://你的域名/github/callback`，在 GitHub 注册完全相同的回调。使用 [授权码与 PKCE](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps)，不额外请求 repo 写权限。回调通过 OpsLink 服务端换取令牌，令牌留在当前弹窗内。可按文件路径索引仓库，最多保留 10000 项，筛选后显示前 300 项。输入 `#123` 或提交 SHA 选择 diff 作为附件。私库需要目标仓库相应读取权限，不会自动发布评论。

## Compose 变更

目标主机需安装 Docker Compose v2 并授予 SSH 用户相应权限。先发现项目，查看服务状态与日志，再校验。服务操作必须输入项目名确认。单文件 YAML 支持通过 SFTP 编辑，最大 256 KiB。保存前比对原版本，校验新文件，保留同目录 `.opslink.bak`，使用 GNU `chmod --reference` 保留原权限。保存和恢复配置后需单独部署。多文件项目可查看与执行服务操作。

部署前尝试保存正在使用的各服务镜像摘要。回退镜像使用当前配置和本机已存在的旧镜像，需要各服务都有有效的注册表摘要且服务集合一致。配置回退与镜像回退都不会恢复数据库迁移或数据卷。请先在测试项目验证。不要通过正在运行的 OpsLink 管理它自己的更新。

## 加密备份和离线恢复

在可信环境生成一次 `openssl rand -hex 32`，把结果作为 `OPSLINK_BACKUP_KEY` 注入并另存到安全位置。设置备份间隔或立即备份。快照通过 SQLite `VACUUM INTO` 生成并运行 `integrity_check`，分块 AES-256-GCM 加密后读回校验，保留最近 7 个 `/data/backups/*.ops`。备份过程中需要额外磁盘空间。文件只包含 SQLite 数据，不含环境配置和 `service.key`，请分开保管并离机备份。断电后检查并保护残留的临时文件。

恢复到新文件的示例命令如下。沿用生成该备份时的密钥，目标文件必须不存在。

```sh
docker compose run --rm --no-deps <服务名> --restore /data/backups/<文件名>.ops /data/recovered.db
```

先在隔离目录验证恢复。切换线上数据时停止服务、完整备份旧目录，使用恢复后的数据库和对应的 `service.key`，不要混入原有 WAL、SHM 或旧会话文件。确认文件对容器 UID 65532 可读写。恢复数据可能带回旧身份状态，请及时撤销旧登录并复核账号、密钥和调度策略。
