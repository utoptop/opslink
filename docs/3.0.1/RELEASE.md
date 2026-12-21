# OpsLink 3.0.1

镜像 `utoptop/opslink:3.0.1@sha256:29901b5f92d9e5fbfe18623b5712343d5193954dd8a9566e5c7bd05b37f0e054` 支持 linux/amd64 和 linux/arm64。构建时本地仓库没有初始提交，OCI revision 使用构建输入摘要 `tree-a82e1b467c63e205a4d3d1d5feed6dc728990de2985af54394f4a9a2336a10ed`。

## 升级

确认没有执行中和等待审批的任务。保留 3.0.0 镜像，准备仅管理员可读的冷备目录。以下命令适用于仓库默认 Compose 的 SQLite 部署，执行前需将新版 Compose 与旧配置合并，保留服务名、端口、挂载和安全选项。已有 PostgreSQL 部署还需在停写后备份数据库并在隔离库验证恢复。

```sh
set -eu
umask 077
docker pull utoptop/opslink:3.0.1@sha256:29901b5f92d9e5fbfe18623b5712343d5193954dd8a9566e5c7bd05b37f0e054
backup="backups/pre-301-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$backup"
docker compose stop -t 35 aegis-ssh
tar -cpf "$backup/control.tar" data opslink.toml docker-compose.yml
(cd "$backup" && sha256sum control.tar > SHA256SUMS && sha256sum -c SHA256SUMS)
```

将 Compose 的 image 设为上述固定摘要，执行 `docker compose config --quiet`、`docker compose up -d --no-build aegis-ssh`、`docker compose ps`。检查 `/api/v1/health`、两个 OpenAPI、登录、密钥范围及监控最新采样。v23 自动增加三张授权及关联表和撤销触发器。旧数据无须重签。

回退时先停止写入并另存升级后的数据，校验冷备和解包副本的文件、数据库完整性及外键，再恢复同一时点的 data、配置、旧版 Compose 和对应外部密钥，使用 3.0.0 原镜像启动。回退前需处理升级后的新增数据，避免遗漏。不要用旧程序直接打开 v23。

## 独立 SSH 采集与执行

1. 在数据目录外创建唯一的 32 字节随机文件，容器用户 65532 只读，模式 0400。参考 [Compose 叠加文件](../../deploy/compose.unattended.yml) 只读挂载到 `/run/secrets/opslink-unattended`，在 opslink.toml 的 `[unattended]` 设置 `enabled = true` 和 `key_file = "/run/secrets/opslink-unattended"`。使用相同的叠加文件重建服务。单独安全托管密钥，不能随数据归档分发。
2. 打开「账号与安全 → API 与客户端 → 独立采集授权」。勾选直连主机并对照可信渠道核实指纹，输入管理员密码及已启用的动态码。一次最多 50 台，整批生效或整批拒绝。已配置 Agent 或受限采集密钥的主机沿用原通道。独立采集只执行固定采样脚本。
3. 每把客户端密钥在「无人值守」中分别管理「SSH 执行」与「独立读取结果」。继续应用主机、工具、审批与有效期限制。独立读取只覆盖授权后新提交的任务。撤销后重新授权无法恢复原独立结果。没有独立结果授权时沿用原来的结果保护方式。
4. 管理端 GET/POST `/api/v1/clients/collection`、`/api/v1/clients/{id}/unattended` 需要已解锁的管理员会话。POST 接受 action、targets 数组（host_id 和 fingerprint）、password、otp。单主机可沿用 host_id、fingerprint。客户端 purpose 默认 execution，可指定 result。支持 grant、lock、unlock、revoke，执行和采集另有 rotate。锁定和撤销不能收回已发出的远端操作。
5. 验证时退出网页，再用有效 API Key 读取 fleet_status 的 sampled_at、collection_status 及 freshness。无授权时允许查询历史，但不能解密 SSH 凭证。401 表示无效认证，403 表示权限不足，423 表示缺少可用凭证。历史当前页的新鲜度另见 page_freshness。

## 验收范围

Rust 145 项与 Playwright 18 项通过。隔离验证覆盖批量授权、会话过期、锁库、重启、撤销、任务重放、32 KiB UTF-8 截断、25 个客户端工具契约、SQLite v22 升级回退和 PostgreSQL 19 迁移恢复。双栈临时网络验证 Ping、MTR、DNS、TCP、TLS 和 HTTP(S)。macOS 做原生采样与临时用户目录测试，未安装系统常驻进程。[多云](CLOUD.md)只做协议及隔离验证，真实账户行为和计费仍需专门验收。

