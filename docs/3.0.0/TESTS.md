# OpsLink 3.0.0 本地验收报告

**本报告记录本地测试阶段。** 后续的 AMD64 构建、镜像推送与 r 升级详见 [发布验收](RELEASE.md)。真实云账户与跨入口策略仍待验收。完整边界见 [LIMITS.md](LIMITS.md)，各场景与源码对应关系见 [AUDIT.md](AUDIT.md)。

## 自动化与验收矩阵

| 任务书编号 | 测试入口 | 结果及条件 |
| --- | --- | --- |
| 1–4 身份与保险库 | [unattended_smoke.py](../../scripts/unattended_smoke.py)、[service_image_smoke.py](../../scripts/service_image_smoke.py) | 本机调试版和 Linux ARM64 非 root 镜像验证独立 Bearer、手动锁库 423、显式服务授权、无登录重启恢复、密钥轮换、锁定、撤销。密钥和指纹来自临时 SSH 服务 |
| 5–8 租户和密钥 | [workspace30_smoke.py](../../scripts/workspace30_smoke.py)、[client30_smoke.py](../../scripts/client30_smoke.py)、[workspaces.spec.ts](../../web/tests/workspaces.spec.ts) | 通过邀请主体校验、重复使用拒绝、两个团队间拒绝、受限账号的旧 URL 拒绝、角色与权限子集、授权撤回、交接窗口、服务禁用、持有人离组、历史密钥不可恢复。撤销 A 后可继续使用 B |
| 9 动态同步 | 同上和 [team_batch_smoke.py](../../scripts/team_batch_smoke.py) | 新标签授权、组内增量、新增资源、逻辑删除、游标范围变化、依赖清理、已打开页面撤权通过。订阅每次刷新复核权限，不能保证清除已由外部客户端下载的数据 |
| 10–13 系统与监控 | [monitor30_native.py](../../scripts/monitor30_native.py)、[monitor30_smoke.py](../../scripts/monitor30_smoke.py)、[monitor_recovery29.py](../../tests/monitor_recovery29.py) | Darwin ARM64 原生命令及断网 Linux 容器通过。回环 SSH 识别缺样、APFS、devfs、Docker 空清单和不可用状态。固定应答器恢复约 3.5 秒，原生 SSH 模拟中断后恢复和告警解除约 13.81 秒。两种调度条件不同 |
| 10–13 独立 Agent | [monitor_agent_smoke.py](../../scripts/monitor_agent_smoke.py) 与 --ssh 模式 | 隔离 Linux 上运行三套真实采集进程，非三台生产主机。解锁后各自累计 2/2/1 个采样，锁库后 3/3/2，退出后 4/4/4，控制器重启且无人登录后 6/6/6。撤销一路后其他两路均达到 8。已验证分阶段注册、旧授权保护、直连和单跳参数校验、重复安装拒绝与撤销竞态 |
| 14 字符流 | [client29_smoke.py](../../scripts/client29_smoke.py)、[unattended_smoke.py](../../scripts/unattended_smoke.py)、[reliability.spec.ts](../../web/tests/reliability.spec.ts) | 48 KiB 中文、32 KiB 截断、emoji、stdout 与 stderr、分页、分段和 ANSI 处理通过 |
| 15–16 API | [客户端规范](openapi.json)、[工作空间规范](workspaces.openapi.json)、[覆盖审计](COVERAGE.md) | 25 个既有客户端工具完成参数、响应与权限回归，远程写操作在夹具中模拟。工作空间 OpenAPI 3.1 含 25 个路径模板、32 个操作、17 个请求示例。校验 37 种实际 HTTP 操作和响应状态组合。未覆盖所有历史 Web 路由 |
| 17 幂等与异常 | [client_limits_smoke.py](../../scripts/client_limits_smoke.py)、[client_protocol_smoke.py](../../scripts/client_protocol_smoke.py)、[team_batch_smoke.py](../../scripts/team_batch_smoke.py) | SSH 超时后复查原 ID，未重复执行。六个并发重复提交仅生成一个计划，同一编号在另一团队独立生效。中断后 running 记为 unknown，待审批的事件工作流重启后只保留一份 |
| 18–19 云 | [云测试](../../src/api/workspaces/cloud/tests.rs)、[cloud30_smoke.py](../../scripts/cloud30_smoke.py) | 四家服务商使用离线协议夹具。分组鉴权、密文绑定、分页、租约、重复快照、异常事务回滚、到期与撤销、服务托管和计划同步通过。没有验证真实供应商权限、签名被接受或真实资源状态 |
| 20–21 审批与配置 | [workspace30_smoke.py](../../scripts/workspace30_smoke.py) | 自批、版本冲突、重复审批被拒绝。两名独立用户审批、期望值更新、配置版本回退、真实 SSH 协议的固定诊断通过。期望值验证限控制端记录 |
| 22 故障切换 | [failover.rs](../../src/api/workspaces/failover.rs) | 双栈观测、证据时效、阈值、防抖、冷却、依赖冲突、恢复和撤销通过模拟。没有执行云端 DNS 变更 |
| 23 批量暂停 | [team_batch_smoke.py](../../scripts/team_batch_smoke.py) | 首台主机返回退出码 1，剩余主机没有执行，另一个工作空间成功。适用范围是固定 SSH 诊断 |
| 24–25 恢复和兼容 | [upgrade_smoke.py](../../scripts/upgrade_smoke.py)、[postgres_smoke.py](../../scripts/postgres_smoke.py)、[workspace30_smoke.py](../../scripts/workspace30_smoke.py) | SQLite 2.8.1 和 2.9.0 分别升级至 v22、重启、原始数据到期后读归档，再用冷备启动原版本。管理员、原客户端、项目密钥、会话及监控历史验证通过。PG 19 模拟 v16 至 v21 分别升级，故意断开写库后进程停止，重启及 pg_dump 恢复成功。加密 .ops 还原至新目录后，原委派和客户端仍可只读执行。未跨物理主机 |
| 其他部署与诊断 | [projects_smoke.py](../../scripts/projects_smoke.py)、[network29_smoke.py](../../scripts/network29_smoke.py) | 隔离 Docker Compose 启动、替换、健康检查及清理完成。封闭网络真实 IPv4 和 IPv6 DNS、TCP、TLS、HTTP、HTTPS 通过，拒绝错误主机名与自签证书。Ping、Traceroute、MTR 用固定格式输出验证解析，未向公网发包 |

## 状态、回归与异常记录

- Rust 使用锁定依赖，包含默认忽略的测试。首轮迁移用例中 v8 测试表缺少 name、tags，与历史真实结构不符。补全夹具并把预期版本改为 22，保留故意制造冲突和事务回滚的断言。最终运行合计 141 项通过。
- Web 生产构建、TypeScript 和 Chrome 测试见 [界面报告](UI.md)。工作空间 JS 与样式按需加载，未增加运行依赖。用暂存测试数据模拟的截图标注 fixture。
- 研发中早期二进制查询版本触发默认启动，工作区被忽略的 data/aegis.db 自动迁入 v22 并产生 data/aegis.writer.lock。只读检查用户、主机、密钥、保险库记录均为零。该本地文件保持原位，未打包，未操作生产。已增加 CLI 安全退出与 [无副作用测试](../../tests/cli_no_side_effects.rs)，避免版本、帮助和未知参数启动数据库。
- 通过原始审计导出后用独立检查点校验，修改单条记录后校验失败。未配置远端审计归档或真实通知渠道。
- 性能基线、复测数据及测量限制见 [PERFORMANCE.md](PERFORMANCE.md)。

## 复现

需要本地 Rust、锁定的 Node 依赖、Chrome 和带 asyncssh、psutil、jsonschema 的 Python 3 环境。Docker 测试明确使用本机 Docker Desktop 和预置镜像。勿对配置了生产挂载或真实出站目标的环境执行测试。下列命令以源码目录为起点，先构建目标测试镜像后再执行对应镜像测试。历史升级用例依赖本机已有旧镜像。

```sh
(cd web && npm ci && npm run build)
cargo build --bin aegis-ssh --locked
DOCKER_CONTEXT=desktop-linux cargo test --locked --offline --no-fail-fast -- --include-ignored
(cd web && npm run typecheck && npm run test:ui)
python3 -B scripts/workspace_schema.py --check --smoke
python3 -B scripts/team_batch_smoke.py
python3 -B scripts/task_benchmark.py
python3 -B scripts/client30_smoke.py
python3 -B scripts/client29_smoke.py
python3 -B scripts/unattended_smoke.py
python3 -B scripts/client_limits_smoke.py
python3 -B scripts/client_protocol_smoke.py --ssh
python3 -B scripts/cloud30_smoke.py
python3 -B scripts/monitor30_native.py
python3 -B scripts/monitor30_native.py --linux
python3 -B scripts/monitor30_smoke.py
python3 -B tests/monitor_recovery29.py
python3 -B tests/monitor_ranges29.py
python3 -B scripts/history_smoke.py
python3 -B scripts/projects_smoke.py --compose
python3 -B scripts/network29_smoke.py
python3 -B scripts/postgres_smoke.py
python3 -B scripts/upgrade_smoke.py
python3 -B scripts/upgrade_smoke.py --from-29
python3 -B scripts/service_image_smoke.py
python3 -B scripts/monitor_agent_smoke.py
python3 -B scripts/monitor_agent_smoke.py --ssh
```


## 最终镜像复核

- 核对最终镜像的 CLI 版本、健康接口与源码构建标识一致。通过本机回环读取两份 OpenAPI，与提交的 JSON 文档逐字段比对，两份各 25 个路径，均一致。Compose 本地及服务授权覆盖配置均通过解析。
- 查询优化后重跑 Chrome 工作空间、密钥、登录和双重验证专项，5/5 通过，耗时 58.9 秒。它们是完整套件的子集。重新验证了 PostgreSQL 故障恢复、原有 API、监控恢复和多租户批量暂停。
- 最终镜像三路 Agent 的累计采样依次为 2/2/1、3/3/2、4/4/3 和 6/6/5。撤销第一路之后，第二、三路分别到达 8 和 7，第一路凭据的上报被拒绝。两轮测试都按各路是否继续增长验收，无需同步到达同一条数。
- [验收输出摘录](VERIFICATION.md) 记录测试程序实际输出及故障注入结果。没有运行跨主机生产切换。
