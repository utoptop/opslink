# 从 OpsLink 2.8.1 升级到 2.9.0 与回退

**本次为本地候选制品。** 工作区没有可引用的 Git 提交或远端仓库。本机 Docker Desktop 构建了 `opslink-test:2.9.0`，目标 Linux ARM64。未在镜像仓库发布 2.9.0。以下是维护窗口操作说明，不能将示例标签或本机镜像 ID 当成已发布的仓库摘要。升级不会自动开启无人值守、签发客户端密钥或在受管主机上安装软件。

## 离线试用

交付目录包含源码包、`opslink-2.9.0-linux-arm64.tar.gz` 和 `SHA256SUMS`。在可信的 Linux ARM64 测试机上进入该目录，执行 `sha256sum -c SHA256SUMS`。核对制品来源后用 `docker image load -i opslink-2.9.0-linux-arm64.tar.gz` 导入本地测试标签。若本机已有同名标签，先核对或保留旧标签。使用[本地覆盖](../../deploy/compose.local.yml)与全新数据目录按[试用说明](../../README.md)启动。镜像归档不包含用户数据、运行配置和服务密钥。摘要只用于核对制品完整性，不能证明签名身份。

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
  -t opslink-test:2.9.0 .
docker image inspect opslink-test:2.9.0 --format '{{.Id}} {{.Architecture}} {{.Config.User}} {{json .Config.Labels}}'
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

1. 先在**隔离副本**确认数据库版本、可用空间、管理员登录、SSO 绑定、主机指纹、审批、API 客户端和 Agent 新鲜度。隔离实例关闭真实外发与受管网络访问，防止双实例采集、任务或通知。记录升级前镜像的完整 digest、Compose 生效参数及配置版本。
2. 等待所有审批与执行任务结束。暂停调度和外部客户端入口。关闭互动终端。停止旧实例并确认所有写入进程退出，特别是共享数据卷的其他服务。保留旧镜像和已核验的原 Compose 文件。冷备需覆盖整个数据目录，包括 SQLite 及其可能存在的 WAL、SHM、SSO 包装、服务密钥、主机凭据、附件和配置文件。外部无人值守密钥由单独的密钥保管系统备份。
3. 下面的命令仅用于 Linux 默认目录。使用有权限的账号，将备份放入数据卷之外的加密存储。列出所有使用中的覆盖配置、证书与额外挂载并单独备份，禁止在日志里打印配置内容。

```sh
set -eu
umask 077
: "${BACKUP_ROOT:?Use an encrypted backup mount outside the project}"
snapshot=$(mktemp -d "$BACKUP_ROOT/opslink-2.8.1.XXXXXXXX")
docker compose stop -t 35 aegis-ssh
test -z "$(docker compose ps --status running -q aegis-ssh)"
tar -cpf "$snapshot/control.tar" data opslink.toml docker-compose.yml
(cd "$snapshot" && sha256sum control.tar > SHA256SUMS && sha256sum -c SHA256SUMS)
mkdir "$snapshot/verify"
tar -xpf "$snapshot/control.tar" -C "$snapshot/verify"
```

SQLite 默认文件为 `aegis.db`。仅在独立恢复目录验证，避免更改原件。以下命令在复原数据上输出三个值，依次应为 `ok`、无外键错误行、`20`（升级后为 `21`）。

```sh
test -s "$snapshot/verify/data/aegis.db"
sqlite3 "$snapshot/verify/data/aegis.db" 'PRAGMA integrity_check; PRAGMA foreign_key_check; SELECT max(version) FROM schema_migrations;'
```

使用 PostgreSQL 19 主存储时，[数据库说明](../POSTGRES_PRIMARY.md)中的主库才是业务数据来源。用 libpq 的受保护服务配置和密码文件指定连接，避免在命令行提供密码。停写后执行 `pg_dump -Fc -f "$snapshot/main.dump"`，校验摘要及 `pg_restore --list`，还应将归档恢复至新的空白隔离数据库，验证应用连接与实际内容。示例使用 `pg_restore -e --single-transaction -d opslink_verify "$snapshot/main.dump"`。准备同名数据库角色和所有权映射。不要对现有生产库使用覆盖或清空参数。

## v21 迁移与验收

- SQLite v20 在单个事务中执行 [任务及代次](../../src/db/v21.sql)、[逐主机服务授权](../../src/db/service_v21.sql)和[监控策略与聚合](../../src/db/monitor_v21.sql)。最后才登记 v21。v20 密钥与请求代次初值为 0，既有请求 ID、授权、摘要和保险库密文继续有效。遇到更高版本会拒绝打开。旧版 2.8.1 不能直接打开已升级的数据。
- PostgreSQL 仍使用单写入者和本地工作库。导入源、重建和迁移由 [postgres.rs](../../src/db/postgres.rs) 检查。普通升级不执行 `--import-sqlite`，不要将源 SQLite 或临时工作库当成当前主库。首次升级需预留工作副本、日志和聚合空间，数据量大时应先测算迁移窗口。
- v21 对现有原始样本及有效归档生成汇总，保留原表。原始数据依 `monitor.retention_hours` 清理，历史归档和统计最长约 30 天。此前仅留存的代表点不能还原所有真实极值。迁移前后的安全检查分别验证原始记录数、加密引用和历史区间，勿把自动保留策略触发的清理误认为迁移丢失。
- 旧 Turbo 不会在重启后复活。未开始的排队工作取消，已启动但未确认的工作标 unknown。未过期待审工作按原 ID 查询。核对旧结果后才能发起新的变更。

停机备份验证完毕后，以已拉取的版本启动。若启用[无人值守](UNATTENDED.md)，再追加 `-f deploy/compose.unattended.yml`，并事先准备好对应路径和所有权。默认无需该文件。

```sh
docker compose -f docker-compose.yml -f deploy/compose.digest.yml up -d --no-build --no-deps --wait aegis-ssh
curl --fail --silent --show-error http://127.0.0.1:8080/api/v1/health
```

核对健康响应中的 version 和 revision，检查容器健康、只读文件系统、数据卷和服务账号。使用最小权限旧密钥在管理员登录前读取 `whoami` 和缓存，确认登录、解锁、SSO、现有项目、审批及历史。让各主机上报至少两轮，确认采样时间前移，检查断线恢复。服务授权按主机逐项启用。未经单独授权不执行真实写操作。

## 回退

1. 停止客户端和新服务。保存升级后的数据库、配置和审计记录，单独列出冷备之后新增的任务、密钥、主机变化及远端副作用。回到冷备时间点会失去备份之后的本地写入，并可能恢复当时尚未撤销的旧授权。
2. 从已验证的备份恢复到**新的目录或数据库**。恢复原配置、数据权限、SSO 和相关密钥，使用已记录的旧镜像版本与摘要。不要对 v21 表做删列操作，不要用旧镜像原地打开新库。
3. 保持外部入口关闭，复测旧登录、凭据解密、API 密钥、Agent 和历史范围。复查需要再次撤销的凭据和实际远端服务状态，再恢复流量。若 Agent 或被管理应用在窗口内另行升级，控制端回滚不会撤销这些变化。

已验证的隔离演练见 [测试报告](TESTS.md)。备份演练使用临时卷和生成的凭据，生产备份仍需在实际环境独立验证。
