# 升级与回滚

## 2.8.1 → 2.9.0

请使用[新版升级和回滚手册](docs/2.9.0/UPGRADE.md)。v21 数据不交由旧代码原地打开。下方为旧版记录。

## 从 2.7.0 或 2.8.0 升级至 2.8.1

1. 确认无在途任务、审批和交互式终端。停止服务，冷备完整数据目录、Compose 和 `opslink.toml`，校验备份并保留旧镜像。使用 PostgreSQL 时同时备份主数据库。
2. 用 `utoptop/opslink:2.8.1` 启动，沿用现有配置、站点地址和数据卷。数据库自动从 v19 迁移至 v20，已有 v20 继续沿用，保留历史与旧 Agent 绑定。升级本身不向服务器写入软件。
3. 依照[独立监控部署步骤](docs/MONITOR_AGENT.md)部署 Agent。如果 2.8.0 上报探测失败，请等旧安装任务结束后在 2.8.1 重新部署。已有正常工作的 2.8.1 Agent 无需重复安装。确认每台主机持续产生新采样，再安排一次 OpsLink 容器重启验证。没有独立凭据且没有部署 Agent 的主机仍需要管理员解锁才能重新建立 SSH。
4. 回退前停止新服务，保存升级后新增数据。使用旧镜像和配套冷备恢复。备份之后新安装的主机服务不随主数据库回退，需另外停用或重新签发对应令牌。

## 从 2.6.0 升级至 2.7.0

1. 等待任务、终端和审批处理完毕。停止服务并冷备完整数据目录、`opslink.toml`、Compose 和旧镜像，核对校验和。使用 PostgreSQL 主存储的实例另做一致性备份。
2. 用 `utoptop/opslink:2.7.0` 启动，沿用现有配置和数据卷。v18 自动迁移至 v19。回填量取决于现存监控数据，默认可回填约一天。无需将 `monitor.retention_hours` 调到 720。
3. 核对健康状态、登录和历史覆盖。使用普通 SSH 凭据采集的主机需要管理员登录解锁一次，再核对最新采样时间。切换 7d、14d 和 30d 查看实际日期，检查 Docker 内存与 CPU 筛选、悬停总计和采样时间。新采集的归档逐步覆盖最近 30 天。
4. 回退前停机，单独保存新数据。用升级前的完整冷备与旧镜像一起恢复，避免旧版写入已迁移的数据库。

## 从 2.5.0 升级至 2.6.0

1. 核对后台任务、终端和审批状态。停止服务后备份整个数据目录、Compose、`opslink.toml` 和旧镜像，验证备份并限制读取。PostgreSQL 主存储另外做一致性备份。
2. 使用 `utoptop/opslink:2.6.0` 启动。沿用原配置和数据目录，v17 自动迁移到 v18，已有密钥的授权主机与直控策略不变。全部密钥的 Turbo 默认关闭。
3. 确认健康接口版本、首屏历史采样和后续更新。在「账号与安全 → API 与客户端」选择目标密钥测试。新工具需要客户端重新发现，已导入的 GPT Actions 需要更新 OpenAPI 定义。
4. 回退时停机，另存新数据，恢复原冷备和旧镜像。旧版不得直接写入 v18 数据。

## 从 2.4.0 升级至 2.5.0

1. 确认没有正在执行的 AI、SSH、项目及数据库任务。停服冷备数据目录、配置、Compose 文件和旧版镜像摘要，核验备份。SQLite 与可选 PostgreSQL 主存储均支持从 v16 迁移到 v17。
2. 切换到 `utoptop/opslink:2.5.0`，保持原配置只读挂载。未配置 `auth.sso_key` 时，首次封装自动创建私有文件 `/data/sso.key`。将它和 `service.key` 作为敏感文件备份，离线副本需加密。若要在数据库以外保管 SSO 密钥，在首次封装前就配置专用随机密钥，勿随意轮换或丢弃现有密钥。
3. 已绑定 Google 或 GitHub 的管理员首次需用本地账号正常登录一次，自动为旧绑定补齐解锁材料。之后重启或锁定仍可登录，已启用验证器时只需追加动态码。新绑定直接完成封装。请检查[身份与凭据恢复说明](docs/AUTHENTICATION.md)。
4. 外部客户端密钥初始为空。按[客户端接入说明](docs/CLIENTS.md)为不同客户端独立签发。终端与 SSH 操作只在凭据库已解锁时运行。监控历史可在锁定时读取。
5. 回退时停止服务，另存 v17 数据和新增密钥，恢复原版冷备与旧镜像，切勿让旧版写入新版数据。对于 PostgreSQL 需要一并恢复原主存储。

## 从 2.3.0 升级至 2.4.0

1. 确认当前没有进行中的发布、巡检、生成任务和待处理审批。记下旧镜像摘要。停服后完整冷备 `data`，连同 `opslink.toml`、Compose 配置一并保留在访问受限的目录，核对完整性。
2. 本次继续使用 SQLite 时保留原来的配置和只读挂载。更换为 `utoptop/opslink:2.4.0`，使用 `--check-config` 验证后启动，首次启动自动迁移 v15 到 v16。确认健康、用户与主机数量、登录绑定、项目凭据及历史。旧的直接发布记录保留在发布历史，不自动归档到新项目。
3. `[github]` 现在仅用于身份认证。管理员解锁后进入「项目与密钥 → Git 来源」[创建并安装 GitHub App](docs/PROJECTS.md)。新应用回调与登录回调不同。原项目密钥未自动移除，请测试新授权后再处理旧授权。
4. 项目中的 [PostgreSQL 19 服务](docs/POSTGRES_SERVICE.md) 与 [OpsLink 自身的可选 PostgreSQL 存储](docs/POSTGRES_PRIMARY.md) 分别配置，切换存储需单独演练。
5. 需要回退时停止新版，保存升级后的数据副本，恢复冷备的数据、配置和旧镜像摘要再启动。核对管理员登录、任务和凭据。切忌让旧版直接写 v16 数据库。

## 从 2.2.0 升级至 2.3.0

2.3.0 继续使用数据库 v15。Docker 默认要求提供专用文件 `/etc/opslink/opslink.toml`，缺文件时拒绝启动。不要仅在旧 Compose 上切换镜像。旧版的 `.env` 不再用于新部署。

1. 保留旧镜像摘要、原 Compose 与原配置的私有备份。确认没有活动项目发布、AI 任务、巡检、图片生成或待审批变更。
2. 在旧容器运行时用 Python 3.11 或更高版本执行 `python3 -I -B scripts/migrate_config.py opslink ./opslink.toml`。将 `opslink` 换成实际容器名。脚本读取正在运行的容器生效值，保留模板中未设置的默认项，拒绝覆盖已有文件。若有未映射的旧选项，先人工核对。已移除的 Copilot GitHub 文件选择器不能复用原回调，请使用[新回调](docs/PROJECTS.md)。
3. 对照 [配置模板](opslink.toml.example) 核实监听地址、数据路径、HTTPS、访问策略及其他设置。Linux 标准 Docker 环境使用 `chown 65532:65532 opslink.toml` 和 `chmod 600 opslink.toml`。在原服务的 `volumes` 下追加 `./opslink.toml:/etc/opslink/opslink.toml:ro`，保留原数据卷。移除应用的 `env_file` 和旧设置注入，使用新版镜像默认命令，或参考 [Compose 示例](docker-compose.yml) 显式传入配置路径。
4. 先校验新文件，再停旧容器、冷备整个数据目录并逐文件校验。使用新 Compose 配置启动，确认版本、健康、挂载只读、登录状态、数据库完整性和原有数据。旧环境文件仅作为受保护的备份保留，避免 Compose 用其插值。
5. 回退时先停止服务并另存新版数据，同时恢复旧镜像、Compose、环境文件与配套冷备。冷备之后的更改需要单独处理。数据库回退无法撤销已经执行的远端操作。

```sh
docker run --rm --network none --read-only \
  -v "$PWD/opslink.toml:/etc/opslink/opslink.toml:ro" \
  utoptop/opslink:2.3.0 --config /etc/opslink/opslink.toml --check-config
```

本机验收脚本 `python3 -I -B scripts/upgrade_smoke.py` 使用临时卷、2.2.0 原镜像、2.3.0 目标镜像和 `opslink-test/haproxy:local`，支持通过 `OPSLINK_TEST_IMAGE` 选择候选摘要。

## 历史记录 · 2.1.0 升级至 2.2.0

1. 确认没有活动任务、生成请求、待审批的操作与巡检。保留现有部署配置、环境文件及原镜像摘要。停止服务，冷备整个数据目录，逐文件校验备份，保持原有 UID 和权限。
2. 使用 `utoptop/opslink:2.2.0` 和原数据目录启动。数据库 v14 自动迁移至 v15，新增会话缓存、身份绑定、临时授权、密钥及项目发布记录。核对健康接口、前端资源、登录状态、数据库完整性和原数据量。原管理员 ID 与密码继续可用，重启后管理员需用密码解锁加密库。
3. [登录配置](docs/AUTHENTICATION.md) 均可选。已有 Compose 使用 `env_file` 时，可在部署目录的 `.env` 增加变量，按需重建服务。未配置的第三方服务默认隐藏。GitHub SSO 与[用于项目拉取的令牌](docs/PROJECTS.md) 独立。
4. 回退时先停服务并另存新数据，恢复配套的 v14 冷备、部署配置和原版 2.1.0 镜像。不要用旧程序直接打开 v15 数据库。先核实远端发布状态，恢复旧库无法撤销已执行的 SSH 操作，也无法保留冷备之后的新记录。
5. 隔离演练使用 `python3 -I -B scripts/upgrade_smoke.py`。Docker Desktop 需预先缓存脚本中的 2.1.0 摘要、2.2.0 镜像及 `opslink-test/haproxy:local`。可通过 `OPSLINK_TEST_IMAGE` 指定候选镜像摘要。

## 2.0.1 升级至 2.1.0

1. 先确认没有执行中或待审批任务、生成中的图片和活动巡检。保留旧镜像摘要、Compose 配置和环境变量。停止服务后离线备份整个 `/data` 并校验文件，确保 UID 65532 可访问。
2. 使用 `utoptop/opslink:2.1.0` 启动同一服务。v13 自动迁移至 v14，新增 `maintenance_claims` 和索引。核对健康接口、管理账号、会话、外键和任务记录。管理员重新登录后可在「运维中心 → 主动维护」选择策略，默认关闭。升级不会自行授权终端或付费巡检。
3. 回退时先停新版，另存升级后数据，再同时恢复原始冷备与旧版镜像。回退会丢失冷备之后的数据库变更，也不会撤销远端操作。
4. 该版本的回退演练须使用 2.1.0 对应的历史测试脚本。

## 早期 0.10.0 升级记录

0.10.0 发布镜像为 `utoptop/opslink:0.10.0`。生产切换前可先在隔离副本上升级，禁止与旧实例同时指向同一份生产数据。原有数据路径、登录方式、监控和代理变量沿用。

1. 完成或取消已有后台任务，核对审批与审计。停止旧服务，记下实际镜像摘要。离线复制完整 /data 目录，含数据库、WAL/SHM、密钥和备份，保存部署文件及环境变量，并校验文件散列。保管好恢复码与数据卷。
2. 在新的空目录解压副本，核对 UID 65532 权限。隔离原主机和上游网络，避免测试副本触发真实采集、任务、告警和付费调用。在副本上用本地构建镜像启动单实例。数据库按版本顺序分别执行 v9 和 v10 事务。v10 为用量记录添加 metadata 和查询索引。迁移失败时应用退出。核对 schema_migrations、PRAGMA integrity_check、foreign_key_check、健康接口、旧会话、附件和角色。
3. 老会话按首条任务的账号分配，无任务时归首个管理员。升级前请先核对旧账号改名和多管理员情况。旧审批缺失协议及授权范围，待审批项改为过期，已批准或执行中的旧记录改为未知。核实后需要重新申请。旧版中断且已有工具调用的任务仍禁止重放。
4. 仅在授权后切换正式实例。执行中容器被终止时，不确定结果不会重试。恢复后登录原账号、检查任务面板和审计。不能以命令退出码为零推断业务恢复。
5. 回滚时先停止新实例，另存新数据，恢复升级前完整目录与旧镜像摘要，核对凭据及已执行操作，再恢复流量。数据库回滚不会撤销主机上的动作，恢复快照可能带回旧身份或待审批记录，先隔离网络检查。不要在 v9 或 v10 数据库上运行旧版二进制。

本地试验可使用 `python3 -I -B scripts/upgrade_smoke.py` 验证旧镜像与待发布镜像，依赖 TEST_REPORT.md 所列的 Docker Desktop 镜像与本地旧版摘要缓存。脚本只在两个新建的匿名卷中写入测试数据，正常结束时清理，不读取仓库内的 data 目录。

## 配置

见 `opslink.toml.example` 的 `[agent]`。关闭 `enabled` 禁止新建变更审批及计划工具。`auto_resume` 关闭后，批准操作完成或被拒绝时需在任务面板手动继续。时间单位为秒，批准有效期还受任务总时长限制。轮数上限 64、工具数 128、单批并发 6、总时长和等待各至多 86400、活动时长至多 7200。数字项无效时回退默认值，整数按边界限制。TOKEN_BUDGET 是任务累计输入与输出，供应商不报告时本地长度估计仅供控制。费用基于同一币种的每百万输入、输出价格。未取得计价信息时显示未知。启用费用限制时必须配置或由网关提供输入和输出价格。预算在请求边界检查，单次请求可能超额，不提供账单硬限额。

## 受控诊断与配置操作

增强工具默认关闭。按需在受限权限的 `opslink.toml` 中设置以下值。`HOST_UUID` 必须替换为已授权的主机 ID。示例保留所有写入关闭，数字目标必须来自该环境实际约定的性能目标，不能复制测试阈值。

```toml
[diagnostics]
enabled = true

[diagnostics.targets."HOST_UUID"."@host"]
socket = "/run/haproxy/admin.sock"
config = "/etc/haproxy/haproxy.cfg"
allow_patch = false
allow_reload = false

[diagnostics.targets."HOST_UUID"."HAProxy"]
socket = "/run/proxy/container.sock"
config = "/srv/proxy/haproxy.cfg"
allow_patch = false
```

1. SSH 目标须具备 Linux、Python 3、对应的 /proc、cgroup 和 Docker CLI 只读访问条件。纯监控 Agent 不能代替 SSH 执行器。未启用 `in_container` 时路径均为 SSH 主机视角，必须由管理员确认指向指定服务，不允许模型自选。不要为运行测试开放生产管理套接字、Docker 守护进程或扩大账号权限。
2. 配置 `memory_goal_kib` 时使用正整数。`@host` 的目标对应原生 HAProxy 工作进程 RSS，容器的目标对应 cgroup current，单位 KiB。没有目标仍可读取数据，系统不据此推断超标。采样要求负载活跃、健康且错误计数稳定，阈值只对该窗口有效。前后平均连接数和新连接速率各允许 10% 偏差。若要自动确认变更后达标，必须另行配置 `health_port`、`health_path` 和 `error_log`。健康检查只访问 SSH 目标的 127.0.0.1，使用无需认证、无副作用的 HTTP GET 路径，默认 /health，要求 200，不跟随重定向。日志仅支持绝对路径普通文件且不能为符号链接。通过文件设备号、inode 和起始偏移量核对新增内容，上限 64 KiB。截断、轮转或超过上限均视为无法核对。仅聚合 ERROR、FATAL、PANIC、ALERT、OOM、EMERG、CRIT 等英文关键词命中行数，无法证明业务没有故障。
3. 仅当 SSH 主机安装了与目标一致的 HAProxy 校验程序，单配置文件与父目录可信，已验证同目录替换适用，才考虑在对应目标启用 `allow_patch`。支持单行 maxconn、nbthread、部分 tune 参数和 timeout。候选文件、同目录备份与替换范围合并展示。备份包含完整配置，应按原文件级别保护和管理。备份清理不会自动执行。
4. `allow_reload` 只用于原生 `@host`、Linux pidfd 可用、命令形式为 `haproxy -W -db -f /绝对路径` 的独立主进程。它与补丁分别审批。未经重新核对前禁止混用服务管理器。配置回滚需根据实际执行记录中的 `rollback_patch` 重新读取、重新出示 Diff、单独批准。需要使回滚生效时另批重载。结果未知时禁止重放。
5. 本版收紧 Agent 审批语法。支持单服务 systemctl 操作、单容器 start/stop/restart、单数值 sysctl、上述补丁及重载。未实现任意脚本和其他配置格式的自动变更。原人工终端、SFTP 和 Compose 界面独立保留。不开启诊断时仍可使用基础只读工具。
6. `agent.compact_snapshot` 默认为 true，首轮最多投影 6 台主机标量，其余使用工具按需读取。设置为 false 可恢复原格式。数据库仍为单实例 SQLite。已实际验证 v8 到 v10 迁移、重启及冷备恢复。

## 0.10.0 容器内 HAProxy

以下片段仅说明配置方式。主机 UUID、容器名、路径、健康端口和数值必须与目标环境匹配。初次使用保持只读，确认配置目录可持久化、进程权限与健康检查后才考虑开放补丁。

```toml
[diagnostics]
enabled = true

[diagnostics.targets."HOST_UUID"."HAProxy"]
in_container = true
config = "/etc/haproxy/haproxy.cfg"
socket = "/run/haproxy/runtime.sock"
health_port = 8080
health_path = "/health"
error_log = "/var/log/haproxy.log"
memory_metric = "haproxy_rss_kib"
allow_patch = false
```

- `in_container` 只适用于能由已授权 SSH 账号通过 Docker CLI 访问的 Linux 容器。目标内须具备 Python 3、HAProxy、可读 /proc 与 cgroup，以及已配置的只读 Runtime Socket。探针不会安装依赖、开启管理接口或挂载 Docker Socket。精简镜像无法执行探针时返回证据不足。
- 探针内路径和本机 HTTP 均在目标容器中解析。默认内存口径是 cgroup current，显式指定 `haproxy_rss_kib` 后改用 HAProxy 工作进程 RSS。前者包含采集进程本身。设置管理员认可的正整数 `memory_goal_kib` 后才判断是否超标。仅指定目标名不会开放文件写入。
- `allow_patch=true` 只允许经过配置校验的单行补丁。目录需要支持同目录备份和原子替换。不要对只读卷、单文件 bind mount、临时生成且启动时覆盖的配置开启。重启会中断连接，必须核对业务影响和回滚计划并另行批准。重启后服务端检查容器 ID、启动时间、配置哈希，随后对比采样、HTTP、日志游标和负载。外部依赖、长期泄漏和根因仍需独立观察。
- 回滚依赖原补丁的 backup 与 rollback_patch，重新审批反向补丁，再按需审批重启。若容器 ID、启动时间或文件版本变化，应重新采集，旧审批不可复用。

## 上下文、费用与取证

`agent.context_tokens` 未设置时使用任务策略或引擎默认值，控制单次请求的输入估算上限。模型注册表的上下文限制更小时取更小者。`agent.token_budget` 为整个任务预算。原始输入及协议状态无法安全压缩至预算内时，任务停在预算限制状态。默认紧凑快照最多 6 台且各条合计不超过 450 字节。普通无主机会话不注入主机快照。

`agent.model_prices` 接受以模型公开 ID 为键的 TOML 表。每项可填 input、output、cache_read、cache_write，单位为 USD / 百万 Token。示例见 `opslink.toml.example`。优先展示 Nexus 提供的费用和来源，缺少回执金额时采用本地按模型覆盖、注册表、全局默认价格的顺序估算。网关估算和本地估算不叠加。SQLite 中消息和有限脱敏证据仍属敏感数据，应限制对数据卷、日志和备份的访问。

升级时先停机并完成所有 SQLite 检查，再复制和比较文件。从复制开始至校验结束不得重新打开原数据库，避免 SQLite 产生新的 WAL 或 SHM 文件。
