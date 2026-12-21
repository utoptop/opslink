# OpsLink 2.9.0 隔离验收与性能报告

2026-12-21 本机 Mac ARM64、Rust 调试构建、Chrome、Docker Desktop Linux ARM64。所有测试库、SSH 用户及客户端密钥均为临时生成。未连接 r、utop 或用户的生产数据库，未调用付费模型。公开仓库场景只使用固定版本的公开示例，未使用私有仓库密钥。

## 验收结果

| 范围 | 测试方法 | 结果 |
| --- | --- | --- |
| Rust | `cargo test --locked --offline --no-fail-fast -- --include-ignored` | **118 通过，0 失败，0 跳过**。含 95 项库测试及 23 项集成测试。覆盖主机身份、跳板、SSH 复用、SFTP、WebSocket、AI 交接、任务恢复及 PostgreSQL 19 |
| Web | `npm run build` 和 `npm run test:ui` | **15/15 通过**，最后一轮 2.1 分钟。Chrome 桌面及移动视口。覆盖 MFA、SSO、授权、监控、终端、项目和 Copilot。部分告警、队列、分页、模型和集群响应使用固定测试数据。入口 gzip 116.15 kB，SFTP 和富文本异步模块仍有体积提示 |
| 1–4 会话及重启 | [无人值守验收](../../scripts/unattended_smoke.py) | 真实回环 SSH。退出、锁库、冷启动后授权密钥可诊断和执行，未授权手动模式 423。服务文件过宽、替换、手动锁定拒绝。无 Web 登录的 database 单项授权可检查模拟实例，Shell 返回 403 |
| 5 权限与撤销 | [多协议](../../scripts/client_protocol_smoke.py)、[限流](../../scripts/client_limits_smoke.py) | 过期密钥 401、越权 403、其他密钥任务不可见。默认仅 monitor。第 121 次调用 429，其他密钥未受影响。撤销、代次变更和 Turbo 过期均复测 |
| 6、14 并发与恢复 | [任务验收](../../scripts/client29_smoke.py) | 同 ID 并发提交 6 次只执行一次，参数变化 409，另一主机可独立完成。取消排队未执行。中途重启后执行中 unknown、排队 cancelled。30 秒 SSH 超时实测同 ID 保持 timeout / unknown，用户命令 1 次，独立后台采样 1 次。审批过期另有覆盖 |
| 7、8 平台 | [系统命令](../../src/monitor/platform.rs)、[采样器](../../src/monitor/collector.rs) | macOS 本机 5 项检查退出 0，Linux Alpine 4 项成功。缺服务管理器或 Docker 时返回不可用。devfs 100% 不再触发容量事件，APFS、虚拟挂载和缺失读数有回归 |
| 9 断线恢复 | [恢复测试](../../tests/monitor_recovery29.py) | Darwin 实际采样 1.596 秒，回环 SSH 模拟认证中断和恢复，10 秒策略下首次成功至下一成功间隔 13.70 秒，故障告警解除。锁库读缓存成功，强制 SSH 刷新 423 |
| 9 独立 Agent | [三 Agent](../../scripts/monitor_agent_smoke.py)、[安装器](../../scripts/monitor_installer_smoke.py) | 同一源码的 ARM64 镜像与三个 Linux Agent 进程共享隔离回环网络。样本累计数从 [2,2,1] 到锁定 [3,3,2]、退出 [4,4,3]、重启后零登录 [6,6,5]。撤销第一台后仅其余两台增至 [8,7]。安装器使用 systemctl 替身验证真实 FIFO、探测、轮换和失败回滚。SSH 单测另验重复安装和在途撤销 |
| 10、11 文本 | [SSH 文本](../../src/ssh/text.rs)、[无人值守](../../scripts/unattended_smoke.py)、[浏览器](../../web/tests/reliability.spec.ts) | stdout 原长 49,152 字节，保留 10,922 个中文字符。stderr 原长 32,772 字节，保留 8,192 个 emoji。两个流的截断标志独立，未出现边界替换字符。另测非法编码、跨包转义序列、按字符翻页及非零退出 |
| 12 工具 | [Schema 验收](../../scripts/client29_smoke.py)、[协议回归](../../scripts/client_protocol_smoke.py)、[项目回归](../../scripts/projects_smoke.py) | 原 24 项及新增 network_probe 均验证输入、输出 Schema 的合法性、操作标记与缺参拒绝，三套脚本合并覆盖调用。并非逐一执行所有动作与协议的笛卡尔组合 |
| 13 容器、部署与终端 | [项目测试](../../scripts/projects_smoke.py)、[Phase 2](../../tests/phase2_integration.rs)及协议回归 | 本地真实 Compose 项目启动、更换、健康核验和清理。公开 GitHub 固定 SHA、SSH 隔离传送、预览、审批、去重和作业完成。回环 PTY 共享、接管、取消控制。API 容器、Compose 和故障命令以模拟 SSH 回显验证，停止后仍 running 返回失败 |
| 13 数据库 | `api::postgres_service::tests::local_postgres_19_lifecycle` 和 API 回环 | 真 PostgreSQL 19 临时实例生命周期、备份非空与目录校验。客户端后台备份和权限使用模拟 SSH。主数据库归档恢复另行验证 |
| 14 网络 | [网络测试](../../scripts/network29_smoke.py) | Docker 内部 IPv4/IPv6 DNS、TCP、HTTP、TLS、HTTPS 通过，拒绝错误证书、错误名称及回环目标。Ping、Traceroute 和 MTR 仅用工具输出样本验证解析及中间跳丢包判读 |
| 15、16 SQLite | [冷备演练](../../scripts/upgrade_smoke.py) | 真实 2.8.1 旧镜像签发 API 密钥，v20 停机复制临时卷，2.9.0 未登录先核实旧密钥，迁移 v21、模拟原始样本过期、重启新库，再用旧镜像启动冷备。完整性、外键、SSO 关联、历史、项目、加密引用、会话和旧密钥检查通过 |
| 15、16 PostgreSQL | [主库演练](../../scripts/postgres_smoke.py) | 临时 PG 19.0 模拟 v16–20 逐版本升级到 v21、阻止第二写入者、断连停机、重启恢复。pg_dump 自定义归档用 pg_restore 恢复到新库，逐表计数相同，登录、主机策略和历史统计一致 |
| 历史 | [旧接口](../../scripts/history_smoke.py)、[新汇总](../../tests/monitor_ranges29.py) | 31 天数据正确排除，保留小容器。4,320 个样本、48 桶，1 小时 180 条分页 9 次，拒绝跨主机游标。原始样本过期后全窗统计仍可用。详见[精度和性能](MONITORING.md) |
| 构建与配置 | Docker 本地镜像、Compose config、固定摘要模板 | 基础、本地离线、服务密钥及摘要覆盖配置语法通过。只读挂载示例 TOML，执行 `--check-config` 通过。最终 ARM64 容器在只读根、全部 capabilities 移除、no-new-privileges、256 MiB 限制下完成升级测试。未执行真实生产 Compose 切换 |

### 工具调用覆盖分组

- `client29_smoke.py` 实际发起 hosts_list、fleet_status、host_metrics、containers_list、incidents_list、jobs_list、projects_list、releases_list、terminal_list、compose_list、server_diagnose、network_probe、metrics_history、request_wait、request_status、server_exec、file_read、file_list、container_action、compose_action、postgres_action。
- `client_protocol_smoke.py --ssh` 补充 terminal_tail、terminal_send。`projects_smoke.py --public --client --compose` 补充 service_preview、service_deploy。MCP、stdio、OpenAI 和 Gemini 使用本地协议测试，不向外部 AI 发送工具输出。

## 性能比较

[原始读数](benchmarks.json) 来自同一台 Mac 上的 [client_benchmark.py](../../scripts/client_benchmark.py)。分别使用改动前保留的 2.8.1 与 2.9.0 原生调试构建，交替运行 3 轮，每轮 80 个 fleet_status 和 25 个 server_diagnose。每个请求新建 HTTP 回环连接。SSH 服务器是真实 AsyncSSH，认证后返回固定数据，不在宿主机执行任意命令。表中为每轮最近秩百分位的中位数，包含首次冷连接。最后补充的敏感路径过滤不在这两项基准的调用路径中。

| 接口与版本 | P50 ms | P95 ms | P99 ms | 错误 |
| --- | ---: | ---: | ---: | ---: |
| fleet_status 2.8.1 | 0.674 | 0.813 | 2.164 | 0/240 |
| fleet_status 2.9.0 | 0.763 | 0.902 | 3.432 | 0/240 |
| server_diagnose 2.8.1 | 1.362 | 2.390 | 17.862 | 0/75 |
| server_diagnose 2.9.0 | 1.486 | 2.363 | 19.280 | 0/75 |

| 每轮指标中位数 | 2.8.1 | 2.9.0 |
| --- | ---: | ---: |
| SSH 服务端连接至首次完成认证 | 4.495 ms | 4.698 ms |
| 首次 SSH 诊断全链路 | 17.862 ms | 19.280 ms |
| 诊断后首次手动采样，固定数据 | 1.421 ms | 7.052 ms |
| 样本送达后观测年龄 | 0 ms | 1 ms |
| 调试进程 RSS | 57.375 MiB | 59.312 MiB |
| 调试进程短时密集请求 CPU | 90.1% | 92.1% |
| SQLite、WAL 和 SHM 合计 | 3,031,144 B | 3,067,984 B |

**这里存在实际开销。** 总览中位数增加 0.089 ms，诊断增加 0.124 ms。25 次诊断复用一条连接。2.9 中监控不借用客户端身份，因此首次独立采样另有一次握手。小样本 P99 接近单次最大值，无法外推生产尾延迟。观察到的采样年龄衡量本机接收延迟。SSH 命令计时可在管理员 `GET /clients/metrics` 的 `ssh.command_ms` 与 `ssh.commands` 取差值，实际命令耗时包含网络和对端时间。旧版没有等价内部命令计数器，未将网络耗时归为纯后端开销。

另用更新来源标签前的 ARM64 镜像在临时数据卷执行 5 轮预热和 50 轮四个连续 GET，`auth/status`、`hosts`、`snippets`、`projects` 合计中位数 / P95 为 2.8.1 的 3.45 / 3.82 ms 与 2.9.0 的 2.86 / 3.24 ms。另一个构建轮次结果接近，两次短测不足以证明吞吐改善。冷备演练登录后、查询完成时单次 Docker stats 读数为 2.8.1 恢复卷 4.891 MiB、2.9.0 重启 5.367 MiB，两者该时刻 CPU 均显示 0.00%。不同场景新建账号后内存曾明显更高。均非长期平均或峰值，不应直接与生产 12.39 MiB 混比。

历史汇总接口在 2.9 开发中优化查询前后 P50 从 120.82 ms 降至 7.40 ms。最后一轮并行测试下为 9.86 / 15.32 / 17.23 ms，错误 0/30。2.8.1 缺少等价汇总接口。新版本未增加消息队列、外部缓存或常驻测试依赖。

## 最终打包复核

初次来源计算包含 Python 生成的缓存，已将缓存排除并重建镜像。未改变应用逻辑。重跑了 SQLite 旧版冷备、迁移、重启和恢复，还以[真实镜像](../../scripts/service_image_smoke.py)挂载独立生成的 0400 只读密钥卷，使用非 root 账号、只读根及禁用提权设置。健康检查、退出后重启、无 Web 会话执行一次 SSH、手动模式 423、中文和 emoji、重复提交去重通过。测试使用 Docker Desktop 连接本机回环 SSH 响应器，未向业务主机执行命令。

`python3 -B scripts/source_archive.py` 仅打包指定的源码、测试、文档、模板和构建输入。解包逐文件比对内容，并核实构建标识与离线镜像标签。归档不含运行数据、真实部署配置、依赖目录、Python 缓存或 Git 元数据。SHA256SUMS 在归档外单独提供。

## 复验方法与边界

在可信测试机先构建 Web，再构建 Rust。Python 测试用临时虚拟环境安装 asyncssh、jsonschema、psutil。容器场景要求本机 Docker Desktop 和缓存的 PostgreSQL 19 Alpine、Python 3.13 Alpine、Debian 及 [升级脚本](../../scripts/upgrade_smoke.py)中固定摘要的旧镜像。`--public` 需要访问公开示例仓库，其余测试按脚本使用本机或隔离网络。请勿在生产 Docker 上执行。

```sh
(cd web && npm ci && npm run build)
cargo build --locked
DOCKER_CONTEXT=desktop-linux cargo test --locked --no-fail-fast -- --include-ignored
(cd web && npm run test:ui)
python3 scripts/client29_smoke.py
python3 scripts/client_protocol_smoke.py --ssh
python3 scripts/client_limits_smoke.py
python3 scripts/unattended_smoke.py
python3 scripts/monitor_agent_smoke.py --ssh
python3 tests/monitor_recovery29.py
python3 tests/monitor_ranges29.py
python3 scripts/history_smoke.py
python3 scripts/network29_smoke.py
python3 scripts/postgres_smoke.py
python3 scripts/projects_smoke.py --public --client --compose
python3 scripts/export_client_schema.py
python3 scripts/client_benchmark.py
```

按[构建手册](UPGRADE.md)准备 `opslink-test:2.9.0` 后运行 `python3 scripts/service_image_smoke.py`、`python3 scripts/upgrade_smoke.py`、`python3 scripts/upgrade_smoke.py --benchmark` 和 `python3 scripts/monitor_agent_smoke.py`。安装器测试必须在无外网的临时容器内，参数见该脚本顶部。

本地制品为 Linux ARM64，Docker 报告 77,560,221 字节，UID/GID 65532。输入标识 `tree-0872c255bda37937f14f7c467683d65c13e8a1f38424188c8e4d1f8dc2689de9`，本机镜像索引 `sha256:c397139a3f19f03f313f2f3a78adacc382604b1652a7bee1c1a956ad37cbb7d0`。镜像标签、归档文件校验和和仓库摘要含义不同。本次没有生产仓库摘要。

**尚未验证** 包括 AMD64、生产 r 数据、外部 KMS、第三方真实 AI 客户端及模型账号、生产网络中 ICMP 与路由、真实告警投递、完整 30 天连续运行和大规模并发。核心变更模块的 rustfmt 定向检查通过，`cargo fmt --all -- --check` 仍在 28 个文件中报告格式差异，集中于既有 AI 网关、系统模块和若干旧测试，未批量改写整库。详细风险及授权限制见[审计记录](AUDIT.md)。
