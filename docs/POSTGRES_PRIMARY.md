# OpsLink 主存储使用 PostgreSQL 19

2.9.0 默认仍使用 SQLite。本文说明如何在**独立实例**上启用 PostgreSQL 主存储。若要给项目创建 PostgreSQL 服务，请看[项目数据库](POSTGRES_SERVICE.md)。两项功能互不依赖。

## 适用条件

- 使用专用 PostgreSQL 19 数据库和数据库用户。用户需要在库中创建 `opslink` schema 及其对象的权限，无需超级用户。连接必须直达主库或使用会话级连接池。事务级池、多副本写入和外部直接修改记录不受支持。
- 使用持久的 `/data` 存放备份和临时工作文件，保留足够空间容纳一份工作数据、WAL 和备份。设置容器用户可写且其他用户不可读。应用不负责启动或升级主库。
- 远程连接使用 `sslmode=verify-full` 和可信证书。仅在受控的本地隔离链路可明确指定 `sslmode=disable`。密码中的特殊字符须进行 URL 百分号编码。配置文件只允许部署者和容器运行用户读取，不要提交到版本库。

```toml
[database]
engine = "postgres"
url = "postgresql://opslink:REPLACE_ME@db.example.org:5432/opslink?sslmode=verify-full"
```

`--check-config` 检查配置格式。连接、主库版本、权限和写入锁在启动时校验。首次启动时，若目标中没有 `opslink` schema 且 `/data/aegis.db` 不存在，则创建空的主存储。按常规流程设置管理员。

## 停机导入现有 SQLite

1. 先做演练。暂停写入和任务并停止旧实例，确认没有其余进程正在使用该目录。冷备整个数据目录、原配置和镜像摘要，验证备份能恢复。使用副本测试，并准备没有 `opslink` schema 的新 PostgreSQL 库。
2. 修改专用配置。下面示例使用仓库 Compose 的服务名 `aegis-ssh`，部署服务名不同时替换为实际名称。容器需保留原数据目录及配置挂载。
3. 执行一次性导入。不要同时启动 Web 容器。导入读取 `aegis.db`，在私有副本完成迁移和完整性检查，然后一次事务提交。已有目标 schema 时拒绝覆盖。

```sh
docker compose run --rm --no-deps aegis-ssh --config /etc/opslink/opslink.toml --import-sqlite
docker compose up -d --no-deps aegis-ssh
```

4. 验证健康、管理员登录、主机、会话、任务、项目和凭据解锁，重启后再次核对。已存在主库时只从 PostgreSQL 恢复。离线 SQLite 源文件不再更新，请安全归档。切换后产生写入时，直接切回旧副本会丢失新记录。

## 持久化、故障与备份

- `opslink.meta` 保存版本。`opslink.records` 以表名和行 ID 为主键，每条业务记录按字段保存为 JSONB。整数、字节、含空字符的文本和浮点位模式均可还原。使用 PostgreSQL 的事务与会话排他锁，单实例写入。
- 为兼容既有触发器和 SQL，每次启动在权限为 `0700` 的临时目录重建 SQLite 工作库。启动时间和本地空间随记录量增长。应用的查询仍在工作库执行，无法直接利用 PostgreSQL 原生业务表、查询规划器或读副本。工作库不是恢复来源。
- 临时触发器在同一事务记录增删改和级联，提交前分批写入 PostgreSQL。每个数据库调用在上一个调用提交后才可继续。心跳或提交失败会停用写入并退出，由容器重启策略恢复。若网络在提交期间中断，先核对结果，再决定是否重试有副作用的操作。
- 对主库使用 `pg_dump -Fc` 和经过演练的 `pg_restore`，保留原配置、密钥和应用版本。恢复须停写，恢复到隔离的新库再验证。内置加密备份仍导出 SQLite 兼容快照，可解密到新路径后重新走离线导入流程。

## 可复现的隔离验证

本机准备 `postgres:19-alpine` 和调试二进制。`python3 -I -B scripts/postgres_smoke.py` 使用随机临时目录、容器和本地回环端口，覆盖导入保护、登录、密钥引用、项目读写、双写拒绝、强制终止、缓存清理、删除、断连停机与恢复。可用 `OPSLINK_DOCKER_CONTEXT` 指定测试用 Docker 上下文。
