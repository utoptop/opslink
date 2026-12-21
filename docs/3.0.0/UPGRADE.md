# 从 OpsLink 2.8.1 或 2.9.0 升级到 3.0.0 与回退

**[双架构镜像已发布](RELEASE.md)**。工作区没有可引用的 Git 提交或远端仓库。本机 Docker Desktop 的 `opslink-test:3.0.0` 是单独的 ARM64 离线测试标签。以下是维护窗口操作说明，不能将示例标签或本机镜像 ID 当成已发布的仓库摘要。升级不会自动开启无人值守、签发客户端密钥或在受管主机上安装软件。

## 离线试用

交付目录包含源码包、`opslink-3.0.0-linux-arm64.tar.gz` 和 `SHA256SUMS`。在可信的 Linux ARM64 测试机上进入该目录，执行 `sha256sum -c SHA256SUMS`。核对制品来源后用 `docker image load -i opslink-3.0.0-linux-arm64.tar.gz` 导入本地测试标签。若本机已有同名标签，先核对或保留旧标签。使用[本地覆盖](../../deploy/compose.local.yml)与全新数据目录按[试用说明](../../README.md)启动。镜像归档不包含用户数据、运行配置和服务密钥。摘要只用于核对制品完整性，不能证明签名身份。

## 构建与核实来源

在工作区根目录执行。`scripts/build_identity.py` 在有干净 Git 构建输入时使用 HEAD，否则为构建输入计算带 tree- 前缀的 SHA-256。正规发布从已审核的干净提交构建，传入不带令牌的代码仓库地址作为 SOURCE_URL。没有提交时使用输入摘要 URN。不要把宿主机密钥、配置或备份放到构建上下文。

```sh
set -eu
rev=$(python3 scripts/build_identity.py)
case "$rev" in
  tree-*) source_url="urn:sha256:${rev#tree-}" ;;
  *) source_url=${SOURCE_URL:?Set the reviewed repository URL without credentials} ;;
esac
docker buildx build --load --platform linux/arm64 \
  --build-arg VCS_REF="$rev" --build-arg SOURCE_URL="$source_url" \
  -t opslink-test:3.0.0 .
docker image inspect opslink-test:3.0.0 --format '{{.Id}} {{.Architecture}} {{.Config.User}} {{json .Config.Labels}}'
```

生产发布需要独立授权。多架构发布后应核对清单实际包含的架构，验证各自健康检查、来源和签名或可信发布记录。将**经核验的仓库索引摘要**保存到受保护的部署记录，例如 `manifest.digest`。以下模板会生成显式版本加摘要的覆盖文件。使用变量传递路径仅供维护命令使用，OpsLink 仍从 `opslink.toml` 读配置。

```sh
set -eu
python3 scripts/pin_image.py "$(cat manifest.digest)" > deploy/compose.digest.yml.tmp
mv deploy/compose.digest.yml.tmp deploy/compose.digest.yml
docker compose -f docker-compose.yml -f deploy/compose.digest.yml config --quiet
docker compose -f docker-compose.yml -f deploy/compose.digest.yml pull aegis-ssh
```

[基础 Compose](../../docker-compose.yml) 绑定回环地址，建议将 HTTPS 放在可信反向代理上。Docker Compose 默认项目网络不与其他项目共享。容器使用 `65532:65532`、丢弃全部 capabilities、禁止提权、只读根文件系统、16 MiB 临时目录、256 MiB 内存限制和 35 秒停止宽限期。检查数据目录可写、配置文件只读、临时目录与内存满足实际归档和附件负载。不要递归修改共享数据目录权限。如需调整容器只读密钥文件的挂载源，使用绝对路径且禁止自动创建缺失目录。保留实际服务名、端口、网络、代理头和现有卷映射。

## 窗口前检查和冷备

**注意 SQLite 临时磁盘空间。** 由 v20 迁移时需要对历史监控排序，r 的约 217 MiB 数据在只读容器且仅有 64 MiB 临时空间时迁移失败。示例 Compose 的 16 MiB tmpfs 也不可假定为足够。升级前先用真实数据副本断网演练，必要时为迁移提供独立、仅容器用户可写且容量充足的磁盘临时目录。r 保留原有可写容器层通过验证。

1. 先在**隔离副本**确认数据库版本、可用空间、管理员登录、SSO 绑定、主机指纹、审批、API 客户端和 Agent 新鲜度。隔离实例关闭真实外发与受管网络访问，防止双实例采集、任务或通知。记录升级前镜像的完整 digest、Compose 生效参数及配置版本。
2. 等待所有审批与执行任务结束。暂停调度和外部客户端入口。关闭互动终端。停止旧实例并确认所有写入进程退出，特别是共享数据卷的其他服务。保留旧镜像和已核验的原 Compose 文件。冷备需覆盖整个数据目录，包括 SQLite 及其可能存在的 WAL、SHM、SSO 包装、服务密钥、主机凭据、附件和配置文件。外部无人值守密钥由单独的密钥保管系统备份。
3. 下面的命令仅用于 Linux 默认目录。使用有权限的账号，将备份放入数据卷之外的加密存储。列出所有使用中的覆盖配置、证书与额外挂载并单独备份，禁止在日志里打印配置内容。

```sh
set -eu
umask 077
: "${BACKUP_ROOT:?Use an encrypted backup mount outside the project}"
snapshot=$(mktemp -d "$BACKUP_ROOT/opslink-cold.XXXXXXXX")
docker compose stop -t 35 aegis-ssh
test -z "$(docker compose ps --status running -q aegis-ssh)"
tar -cpf "$snapshot/control.tar" data opslink.toml docker-compose.yml
(cd "$snapshot" && sha256sum control.tar > SHA256SUMS && sha256sum -c SHA256SUMS)
mkdir "$snapshot/verify"
tar -xpf "$snapshot/control.tar" -C "$snapshot/verify"
```

SQLite 默认文件为 `aegis.db`。仅在独立恢复目录验证，避免更改原件。以下命令在复原数据上输出三个值，依次应为 `ok`、无外键错误行、来源库的 `20` 或 `21`（升级后为 `22`）。

```sh
test -s "$snapshot/verify/data/aegis.db"
sqlite3 "$snapshot/verify/data/aegis.db" 'PRAGMA integrity_check; PRAGMA foreign_key_check; SELECT max(version) FROM schema_migrations;'
```

使用 PostgreSQL 19 主存储时，[数据库说明](../POSTGRES_PRIMARY.md)中的主库才是业务数据来源。用 libpq 的受保护服务配置和密码文件指定连接，避免在命令行提供密码。停写后执行 `pg_dump -Fc -f "$snapshot/main.dump"`，校验摘要及 `pg_restore --list`，还应将归档恢复至新的空白隔离数据库，验证应用连接与实际内容。示例使用 `pg_restore -e --single-transaction -d opslink_verify "$snapshot/main.dump"`。准备同名数据库角色和所有权映射。不要对现有生产库使用覆盖或清空参数。

## v22 迁移与验收

- 3.0.0 的目标版本是 v22。2.8.1 先执行既有 v21，2.9.0 直接执行 v22。每一步独立事务，v22 失败时从 v20 出发的数据库可能已经是 v21，回退要用完整冷备。
- v22 执行 [客户端权限附表](../../src/db/client_v22.sql)、[工作空间与资源投影](../../src/db/workspace_v22.sql)、[云账户](../../src/api/workspaces/cloud/schema.sql) 和 [DNS 研判](../../src/api/workspaces/failover.sql)，外键检查通过后写入 schema_migrations。旧密钥摘要、主机凭据、请求号、服务授权及原始样本保留。原有用户映射到 personal，原管理员为 owner，原 approver 为 auditor，其他用户为 viewer。历史权限仍由原控制端入口判断。原主机自动投影，原项目服务和数据库在个人空间形成运行依赖。新的团队默认无资源。
- 对照升级前清单核验 users、hosts、client_keys、client_ssh_grants、client_requests、agents、project_services 和 postgres_services 的数量、引用、主机身份及重要历史区间。不要导出原始凭据或会话值做对比。用既有低权限密钥验证登录前缓存读取。已授权服务模式使用只读诊断核验。新建临时团队检验角色、撤销和日志，再确认正式授权。
- 个人客户端队列与团队计划的重启语义不同。旧队列仍取消尚未开始的任务。团队队列仅重查已批、未开始、未过期的计划，执行中断记为 unknown。云同步和团队工作流在启用后可随服务恢复运行，隔离恢复时务必限制外联。

### 由 v20 迁入时的兼容步骤

- SQLite v20 在单个事务中执行 [任务及代次](../../src/db/v21.sql)、[逐主机服务授权](../../src/db/service_v21.sql)和[监控策略与聚合](../../src/db/monitor_v21.sql)。最后才登记 v21。v20 密钥与请求代次初值为 0，既有请求 ID、授权、摘要和保险库密文继续有效。遇到更高版本会拒绝打开。旧版 2.8.1 不能直接打开已升级的数据。
- PostgreSQL 仍使用单写入者和本地工作库。导入源、重建和迁移由 [postgres.rs](../../src/db/postgres.rs) 检查。普通升级不执行 `--import-sqlite`，不要将源 SQLite 或临时工作库当成当前主库。首次升级需预留工作副本、日志和聚合空间，数据量大时应先测算迁移窗口。
- v21 对现有原始样本及有效归档生成汇总，保留原表。原始数据依 `monitor.retention_hours` 清理，历史归档和统计最长约 30 天。此前仅留存的代表点不能还原所有真实极值。迁移前后的安全检查分别验证原始记录数、加密引用和历史区间，勿把自动保留策略触发的清理误认为迁移丢失。
- 旧 Turbo 不会在重启后复活。未开始的排队工作取消，已启动但未确认的工作标 unknown。未过期待审工作按原 ID 查询。核对旧结果后才能发起新的变更。

停机备份验证完毕后，以已拉取的版本启动。若启用[无人值守](../2.9.0/UNATTENDED.md)，再追加 `-f deploy/compose.unattended.yml`，并事先准备好对应路径和所有权。默认无需该文件。

```sh
docker compose -f docker-compose.yml -f deploy/compose.digest.yml up -d --no-build --no-deps --wait aegis-ssh
curl --fail --silent --show-error http://127.0.0.1:8080/api/v1/health
```

核对健康响应中的 version 和 revision，检查容器健康、只读文件系统、数据卷和服务账号。使用最小权限旧密钥在管理员登录前读取 `whoami` 和缓存，确认登录、解锁、SSO、现有项目、审批及历史。让各主机上报至少两轮，确认采样时间前移，检查断线恢复。服务授权按主机逐项启用。未经单独授权不执行真实写操作。

## 回退

1. 停止客户端和新服务。保存升级后的数据库、配置和审计记录，单独列出冷备之后新增的任务、密钥、主机变化及远端副作用。回到冷备时间点会失去备份之后的本地写入，并可能恢复当时尚未撤销的旧授权。
2. 从已验证的备份恢复到**新的目录或数据库**。恢复原配置、数据权限、SSO 和相关密钥，使用已记录的旧镜像版本与摘要。不要对 v22 表做删列操作，不要用旧镜像原地打开新库。
3. 保持外部入口关闭，复测旧登录、凭据解密、API 密钥、Agent 和历史范围。复查需要再次撤销的凭据和实际远端服务状态，再恢复流量。若 Agent 或被管理应用在窗口内另行升级，控制端回滚不会撤销这些变化。

已验证的隔离演练见 [测试报告](TESTS.md)。备份演练使用临时卷和生成的凭据，生产备份仍需在实际环境独立验证。

## 应用加密备份与跨节点恢复

受保护的 opslink.toml 可在 [backup] 配置随机生成的 64 位十六进制 key。仅备份管理员可读取，独立保管密钥，避免把含密钥配置和加密档打包发送。以解锁管理员调用 POST /api/v1/ops/run/backup 后查询任务是否完成，记录生成的 .ops 文件及校验摘要。该档只覆盖数据库，需单独保管 SSO 文件、配置、原始外部服务根密钥及部署记录。将归档、对应配置与独立保管的密钥安全转移到隔离目标。示例要求目标文件不存在。

```sh
aegis-ssh --config /protected/opslink.toml --restore /protected/snapshot.ops /restore/new/aegis.db
sqlite3 -readonly /restore/new/aegis.db 'PRAGMA integrity_check; PRAGMA foreign_key_check; SELECT max(version) FROM schema_migrations;'
```

不允许覆盖已有文件。校验包含认证帧、结束帧、SQLite 完整性和外键。文件损坏、密钥不匹配或校验失败时恢复失败。用新的隔离服务目录和原授权材料核对管理员登录、主机指纹、原始工作空间密钥、只读 SSH、最近审计检查点。更换服务密钥后旧授权无法工作，逐项重新授权。PG 主库仍需专门的逻辑备份与恢复演练。

## 可用性与目标

采用一个活动进程和一个关闭的候选节点。SQLite 在数据目录中持有独占进程锁，禁止在不保证文件锁语义的共享文件系统上同时运行多个控制器。PG 模式由单一会话持有数据库锁，关系数据写回 PostgreSQL 后才向调用方确认。工作缓存不可提升为主库。PG 连接失效时终止写进程，先隔离旧节点，再恢复新节点。目录锁和数据库锁都不能解决跨独立数据副本的双主问题。

建议小规模部署以每小时有一次已验证的离机备份和 30 分钟内恢复为演练目标。当前未在生产规模测定 RPO 或 RTO。恢复前关闭旧实例入口和外联，确认旧进程终止及锁已释放，再恢复数据和密钥。先检查未知任务和实际远端状态，重新落实备份时点后发生的吊销，再逐项恢复采集、定时任务和客户端流量。待机节点不运行调度器，未实现活动多副本、自动选主或无损切换。

## 从旧版源码核对增量

`opslink-2.9.0-to-3.0.0.patch` 的基准是本次工作区保留的 `opslink-2.9.0-src.tar.gz`。仅在临时目录解压出的干净 2.9.0 源码根目录内操作。先验证交付文件摘要，用 `git apply --check -p1 /path/to/opslink-2.9.0-to-3.0.0.patch` 检查，再在该副本中用 `git apply -p1 /path/to/opslink-2.9.0-to-3.0.0.patch` 还原源码。与已有本地定制代码合并时应独立审阅差异。应用补丁不会迁移运行中的数据库。

[打包脚本](../../scripts/source_archive.py) 从允许清单收集文件、验证解包内容、复算构建输入摘要并比对镜像元数据。[补丁脚本](../../scripts/release_patch.py) 在独立目录执行检查与应用，按路径比对完整文件的 SHA-256 和可执行位。两脚本按顺序使用，需要将上述旧源码包置于 dist-release，镜像归档置于 dist-release/3.0.0。工作目录没有可引用的提交，本地制品的构建输入摘要是 `tree-943f0a518afc3ff519bb6f4414742bbf289751874ca952c172b699f2b5782993`，仅涵盖参与构建的输入。文档、测试脚本等文件的完整性通过源码包摘要校验。
