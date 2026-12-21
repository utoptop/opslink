# OpsLink 2.9.0 监控、告警与历史数据

**判断监控是否恢复，先看每台主机的 `collection_status` 和 `freshness`，再确认 `sampled_at` 持续前移。** 页面能显示旧曲线、SSH 终端仍连接、容器健康检查成功，这三项都不能单独证明采集已恢复。

## 选择采集方式

| 方式 | 锁库或控制端重启后 | 启用条件 |
| --- | --- | --- |
| Linux 独立 Agent | 本地服务继续运行。控制端恢复后重新上报，无须 Web 登录 | Linux、systemd ≥ 247、Python ≥ 3.8，主机能验证并访问控制端 HTTPS |
| 专用 SSH 采集密钥 | 按主机授权重连，仅执行固定采集脚本 | 直连主机、已核对 SSH 指纹、目标账号安装受限公钥、控制端保留匹配的 `service.key` |
| 普通 SSH 采集 | 缺少独立授权时，锁库后无法解密凭据建立新连接。仍可读取已有缓存 | 已核对 SSH 指纹，保险库可为本次连接提供凭据 |

Agent 上报令牌、SSH 采集密钥、AI 客户端 API Key 各有用途。部署 Agent 不会给 AI 客户端授予 Shell 权限。专用 SSH 采集密钥也不能代替无人值守操作授权。

### Linux 独立 Agent

1. 在 [opslink.toml](../../opslink.toml.example) 设置 `server.public_url`，使用目标机可访问的 HTTPS 源地址，例如 `https://ops.example.org`。不要附加路径、查询参数或用户名。确认反向代理允许经认证的 `POST /api/v1/agent/push`，且不要求交互式浏览器跳转。需要 Cloudflare Access 服务凭据时，按[独立 Agent 手册](../MONITOR_AGENT.md)手动配置。
2. 管理员解锁，核对目标机及指纹，在多机总览选择部署 Agent。安装账号需要 root 或可用的非交互式 `sudo -n`。采样进程只运行固定脚本。若授权读取 Docker 套接字，请按高权限账号管理该进程。
3. 检查首报。待注册凭据有效期 180 秒。连接探测不会激活注册，首份有效快照和令牌绑定在同一事务提交。逐机确认 `agent=true`、`agent_version` 和连续两次采样时间。旧版 Agent 可继续上报，使用 2.9 的动态周期和耗时字段需升级远端 Agent。
4. 手动锁库、退出登录、重启控制端分别测试。每个动作后至少等待两个采样周期，重新以有权限的账号或只读 API Key 读取时间序列。确认出现动作后的新记录。仅在获准的维护窗口执行生产重启。

已接管的 Agent 心跳超时后，控制端不会自动切换到 SSH。Agent 失败后按指数退避，最长约 60 秒并附加不足 1 秒的随机延迟。**离线期间没有本地补传队列**，历史曲线可以有空档。撤销令牌仅撤销上报资格，主机上的服务及文件需另行停用和移除。更换主机地址、端口或恢复旧备份后，应重新核对凭据和心跳。

### SSH 采集

专用采集使用 `POST /api/v1/hosts/{id}/collector`。管理员解锁后以 `{"action":"generate"}` 取得受限公钥行，核对用户名、地址、端口及指纹后，将完整行加入目标账号的 `authorized_keys`。保留 `restrict` 和强制命令限制。再以 `{"action":"verify"}` 断开旧采集连接并验证新样本。已由 Agent 接管的主机走上报通道，请勿用其心跳证明 SSH 密钥有效。

这行公钥内嵌了生成时的采样脚本。升级控制端不会替换远端脚本，重复 `generate` 也会返回已有行。旧脚本需更新时，在维护窗口使用 `{"action":"revoke"}`，移除目标机对应旧行，再生成、安装和验证。此过程可能产生采样空档。不要删除其他 SSH 授权行。macOS 支持 SSH 采集，当前一键安装器只适用于 Linux。

## 周期和告警策略

合并以下字段到专用配置文件的现有段，修改后按部署流程重启控制端。

```toml
[monitor]
background_secs = 20
websocket_secs = 2
retention_hours = 24
```

| 配置 | 取值 | 作用 |
| --- | --- | --- |
| `background_secs` | 15–300 秒 | SSH 后台采集目标周期。调度每 5 秒检查一次，最多同时调度 3 台主机，单机串行 |
| `websocket_secs` | 1–30 秒 | 已解锁的实时 SSH 订阅间隔。同一主机多个订阅者共用采集任务，按后台周期近似抽取持久化点 |
| `retention_hours` | 1–720 小时 | 原始样本及已恢复事件的保留期。长期代表点和聚合采用独立的 30 天窗口 |

Agent 默认成功上报后等待 15 秒。2.9 Agent 读取响应头 `X-OpsLink-Interval` 应用单机覆盖值。未设置覆盖时回到本地默认值。实际两次上报的间隔还包括采集和请求耗时。打开实时页面不会让 Agent 加速。

### 按主机覆盖

以下管理接口均以 `/api/v1` 为前缀。管理员会话可读取 `GET /hosts/{id}/metrics/policy`，解锁后可通过 `PUT` 写入。请求和成功响应示例依据默认全局策略给出。

```http
PUT /api/v1/hosts/{id}/metrics/policy
Content-Type: application/json

{"interval_secs":30,"cpu":85,"ram":null,"disk":88,"duration":120,"mute_until":0}
```

```json
{
  "overrides": {"interval_secs":30,"cpu":85,"ram":null,"disk":88,"duration":120,"mute_until":0},
  "effective": {"interval_secs":30,"cpu":85,"ram":82,"disk":88,"duration":120,"mute_until":0},
  "agent": true,
  "agent_version": "2.9.0"
}
```

**PUT 整体替换单机覆盖项。** 只改一个字段时，先取回 `overrides`，合并后提交。省略或传 `null` 表示继承，提交 `{}` 可清空单机覆盖。请勿原样提交含 `effective` 的读取结果。更新写入 `monitor.policy` 作业记录。

| 字段 | 校验与继承 |
| --- | --- |
| `interval_secs` | 整数 10–300 秒，SSH 继承后台周期，Agent 默认 15 秒 |
| `cpu`、`ram`、`disk` | 整数 1–100，单位为百分比。全局缺省分别为 80、82、85 |
| `duration` | 整数 0–86400 秒，全局缺省 60 秒 |
| `mute_until` | Unix 时间戳，单位为秒，最远为当前时间加 30 天。0 清除单机静默。全局和单机取较晚时间 |

全局策略通过 `/ops/settings` 管理，包含其他运维选项。修改前保留已有字段。通知渠道在配置文件 `[notifications]` 中设置，支持 Webhook、飞书、企业微信和 Telegram。不要在日志或工单中记录渠道密钥。

### 事件、通知与恢复

- 每次持久化采样按主机及指标更新未恢复事件。CPU、RAM 和各容量挂载达到配置阈值后产生事件，达到 90% 时标为严重。若配置阈值高于 90%，仍以配置阈值为触发下限。温度阈值固定为 80°C 和 90°C。Docker 的 `unhealthy` 为严重，`restarting`、`dead` 为警告。
- `GET /monitor/incidents` 返回最多 200 条事件，未恢复优先。事件可立即出现。外发通知按 `last_seen - started_at` 判断是否达到持续时间，约每 30 秒检查一次。新告警须在最近 15 分钟内被观察到，每个渠道每轮最多处理 5 条。渠道成功后按事件去重，已通知的事件恢复后再发送恢复消息。渠道失败可延迟后续消息。
- 静默期间继续采样和记录事件，抑制总览告警和外发通知。单机静默和持续时间也参与主动维护任务筛选。静默结束或策略变更后，请复核仍然打开的事件。
- 采集失败保留最后一次有效读数，不会用失败样本解除 CPU、内存等原有事件。CPU、温度缺失、Docker 不可用或整组磁盘无数据时，对应事件保留。正常样本恢复后，更新指标并关闭对应采集故障事件。锁库缺少授权不会产生主机宕机告警。

## 判断数据新鲜度与定位故障

管理员可在锁库后使用 `GET /monitor/fleet?cached=true` 查询缓存，可选逗号分隔的 `host_ids`。冷启动从持久化记录加载最近快照。单机 `GET /hosts/{id}/metrics/latest` 无缓存又不能采样时可返回 404。管理员解锁后，普通总览和单机读取可触发过期 SSH 快照刷新。显式 `refresh=true` 在锁库时返回 423，`cached=true` 优先。外部客户端以具备 `monitor` 权限的 API Key 调用授权范围内的 `fleet_status`、`host_metrics`、`containers_list`、`incidents_list` 或 `metrics_history`，读取缓存不发起 SSH。

读取总览时检查 `hosts[]` 各项。顶层时间是本次响应生成时间，顶层阈值是兼容默认值。单机 `connected` 只表示交互式 SSH 连接状态。

| 字段 | 解释 |
| --- | --- |
| `sampled_at`、`age_secs` | 控制端接收有效样本时的 RFC 3339 时间及距今秒数。未采到时可为 `null` |
| `stale_after_secs` | SSH 为单机后台周期的 3 倍。Agent 为 `3 × max(20, 单机周期)` 秒 |
| `freshness` | 年龄在 0 至过期阈值内为 `fresh`，越界为 `stale`，没有可用时间为 `missing` |
| `collection_status`、`error_reason` | 当前采集状态与原因。最近一次连接失败时，上次快照仍可能是 `fresh` |
| `collection_ms` | SSH 路径包括取得连接和执行采集命令。Agent 提供本地采样耗时，受管安装包含 FIFO 等待，不含 HTTPS 上报。旧样本可为 `null` |

| 状态 | 建议检查 |
| --- | --- |
| `online` | 最新读数有效，连续查看两个不同时间点确认仍在推进 |
| `unknown`、`stale` | 首报、服务时钟、最近持久化记录、单机周期。不要将旧值用于自动变更 |
| `offline` | Agent 心跳超时。检查采样与上报两个 systemd 服务、DNS、TLS 和反向代理 |
| `ssh_unreachable` | 检查链路、授权和主机指纹。身份变化应先通过可信渠道核验，再重新登记 |
| `collection_failed` | 检查采样命令、内存读数、输出大小或等待超时。SSH 命令预算 10 秒、输出上限 512 KiB，后台连接加执行最多 25 秒。总览主动刷新另有 7 秒等待上限 |
| `vault_locked` | 检查是否已部署独立 Agent 或正确登记专用采集密钥 |

SSH 连接错误会清除失效采集通道和差分基线，后台重连按连续失败次数退避，附加退避上限 120 秒，仍遵守单机基础周期。恢复后速率类指标可能还需第二次有效采样。失败计数保存在内存中，重启后依据持久化时间、心跳和下一次采样重新判断。

## 跨平台指标口径

| 指标 | Linux | macOS |
| --- | --- | --- |
| CPU、负载、运行时间 | `/proc/stat` 差分、`loadavg`、`uptime` | `top` 两次读数、`sysctl` 核心数、负载及启动时间 |
| 内存、交换空间 | `/proc/meminfo` | `hw.memsize`、`vm_stat` 实际页大小与空闲、非活跃、推测页估算可用内存，`vm.swapusage` 读取交换空间 |
| 网络 | `/proc/net/dev` 差分 | `netstat -ibn` 链路层计数器差分 |
| 容量 | `df -P -k`，排除虚拟与重复挂载 | 同一 APFS 设备组与总容量只计一次，使用总量减共享可用量 |
| 温度、磁盘吞吐量 | 可读传感器最大温度，整盘扇区差分 | 当前非特权采集未提供这两项，返回 `null` |

容量告警排除 `devfs`、`procfs`、`sysfs`、临时文件系统、常见容器叠加挂载和 macOS 系统辅助卷等。根目录只有 overlay 时保留该容量来源。APFS 合并依赖 `mount` 输出及设备号，存在配额、特殊挂载或虚拟化时应与宿主机核对。

缺少基线、计数器回退或系统未提供读数时，查看快照 `unavailable` 中的原因。Docker 未安装和守护进程不可访问均会令 `docker_available=false`，此时空数组不能解释为容器数为零。旧图表字段存在数值默认值，自动判定请优先使用可用性标记和新版统计。macOS 诊断不用 `free` 或 GNU `df -x`，Linux 缺少 `free` 时回退到 `/proc/meminfo`。无服务管理器或缺 Docker CLI 时，相应诊断可返回退出码 69。

## 历史查询与聚合

| 接口 | 适用场景 |
| --- | --- |
| `GET /hosts/{id}/metrics/history` | 兼容快照数组，默认最近 120 条，限制 1–500。指定 `range` 时按时间选择代表点，保留可用端点 |
| `GET /monitor/fleet/history` | 多机趋势，可选 `host_ids`。默认 1 小时、每机 120 点，限制 10–360 点 |
| `GET /hosts/{id}/metrics/summary` | 单机时间段聚合和明细分页，默认近 30 天，单页默认 120 条、允许 1–500 |
| `POST /client/tools/metrics_history` | 外部客户端，JSON 增加 `host_id`，其余参数及统计含义与 `summary` 一致 |

Web 图表预设 `range` 支持 `5m`、`15m`、`1h`、`6h`、`24h`、`7d`、`14d`、`30d`。外部客户端 `metrics_history` 使用 `1h`、`24h`、`7d`、`30d` 四种预设。自定义时间仅用于后两项，将 `range` 替换为一对 RFC 3339 的 `from` 和 `to`。两端均包含，必须从早到晚，结束时间不能在未来，跨度最多 30 天。请从最近 30 天内选择，旧窗口翻页只留 15 分钟边界宽限。URL 查询中编码时区的加号，或直接使用 UTC 的 `Z`。

```json
{"host_id":"<授权主机 ID>","range":"24h","limit":20}
```

明细 `items` 按时间倒序，`source` 为 `raw` 或 `archive`。下一页原样回传同一主机的 `next_cursor` 至 `cursor` 字段，可附 `limit`，直至游标为 `null`。游标固定时间窗，不能换主机或更改起止时间。过期或参数不匹配返回 400。分页期间原始样本仍按保留策略清理。

`aggregates` 覆盖整个查询范围，每页都会返回，不要逐页相加。包含 CPU 使用率 `cpu`、内存使用率 `ram`、最高挂载使用率 `disk`、接收与发送字节每秒 `rx` 和 `tx`、运行中容器数 `containers`。各自有 `min`、`max`、`avg` 和有效样本 `count`。平均值按样本数计算，未按时间加权。缺失项跳过，没有有效值时计数为 0，其他统计为 `null`。

### 升级、清理和数据精度

- v21 [监控迁移](../../src/db/monitor_v21.sql)新增 `monitor_host_policy`、`metric_rollups`、`metric_values` 视图和写入触发器。原有 `host_metrics` 及 v19 `metric_archive` 保留。首次迁移从仍存在的近期有效原始记录回填每主机每半小时的统计。新写入同步维护各项最小值、最大值、和与计数。
- 完整覆盖的时间桶使用计数器。跨边界的部分桶、升级前缺少计数器的时间段使用现存原始记录和可用归档点。归档每半小时最多保留一个真实快照，移除端口、接口、容器镜像等明细。相同时间优先原始记录。`representative_samples` 表示参与本次聚合的归档代表点数量。原始记录已删且仅剩代表点时无法还原真实峰值，边界内没有代表点也可能缺测。不能从代表点反推升级前全部样本。
- 调度启动后首次清理，之后约每 10 分钟清理。每台主机原始记录另有 `retention_hours × 720 + 128` 行上限。已恢复事件按原始保留期清理，未恢复事件保留。归档点约 30 天，聚合桶额外保留半小时处理边界。缩短保留期会使超龄记录在下次清理时删除，调大不会恢复已清理数据。
- 升级前离线保存控制端数据库、配置和匹配的密钥文件，特别是已有 MFA 或专用 SSH 采集密钥时的 `service.key`。PostgreSQL 主存储也需备份控制端所需文件。先在隔离副本上启动同版本应用，核对迁移版本 21、采样时间、策略、旧 Agent 上报和跨重启查询。回滚应恢复匹配旧版本的整套备份与镜像，不要手工修改版本号让旧程序接入新库。备份之后轮换的 Agent 凭据需要重新核验。

## 隔离验收记录

| 项目 | 观测结果 |
| --- | --- |
| Rust 监控专项 | 7 项通过。覆盖 Linux 差分、Darwin APFS 与虚拟挂载、原生诊断、归档和小容器、日志分段及敏感字段过滤 |
| 本机 macOS | Darwin 27.4.0 arm64。实机可复现 `devfs` 为 100%，新快照未包含该挂载。概览、CPU、内存、存储和服务诊断退出码均为 0。单次本地采样约 1.4–1.8 秒 |
| Linux 容器 | 本地隔离 Alpine 容器中采样及概览、CPU、内存、存储诊断成功，缺服务管理器和 Docker CLI 时对应诊断均退出 69 |
| SSH 恢复 | 回环 AsyncSSH 服务校验请求脚本并返回本机预采样。10 秒周期下中断连接并临时拒绝认证，旧时间戳保留。恢复授权后，首次成功采样与自动恢复采样相隔 13.51 秒，唯一 SSH 事件已关闭。锁库可查询缓存与摘要，强制刷新返回 423 |
| Agent 安装器 | 隔离容器验证探测、FIFO、认证上报、冲突、失败回滚和轮换。未以此代替真实生产主机 systemd 重启验收 |
| 历史 | 4,320 条、每 20 秒一条，48 个半小时桶。1 小时 180 条分 9 页读取，无重复或漏点，CPU 最小 0、最大 59、平均 29.5。模拟原始样本过期后，仍可读 48 个代表点及 4,320 样本的完整范围统计 |
| PostgreSQL 19.0 | 本地临时实例模拟 v16–v20 升至 v21。验证归档保留、旧 Agent 上报与撤销、单机策略、锁库读、游标和重启后聚合一致 |

### 查询性能

同一个 2.9 开发期 `summary?range=30d&limit=120` 接口，使用约 25 MiB 快照、24 小时密集样本。本机回环 HTTP、SQLite、调试构建、一次预热、30 次串行读取，按最近秩计算分位数。优化先用时间索引选择行号，再解析必要的 JSON。

| 方案 | P50 | P95 | P99 | HTTP 错误 |
| --- | ---: | ---: | ---: | ---: |
| 查询优化前 | 120.82 ms | 170.77 ms | 170.83 ms | 0/30 |
| 查询优化后 | 7.40 ms | 7.83 ms | 8.01 ms | 0/30 |

2.8.1 未提供这一摘要接口。上述结果仅反映同一新接口的两次本地测试，未覆盖 30 天全密度数据、生产并发、真实公网 SSH 或通知渠道投递。30 次测试的 P99 等于该组最大值。

### 复验

在本地工作副本根目录执行。Python 测试使用临时目录和回环接口，恢复测试需安装 AsyncSSH。PostgreSQL 测试需本地 Docker Desktop 的 `desktop-linux` 上下文和已缓存的 `postgres:19-alpine`，只绑定回环随机端口。不要将测试指向现有数据库或远端 Docker。

```sh
cargo build --offline --locked
cargo test --offline --locked --lib monitor -- --include-ignored
python3 tests/monitor_ranges29.py
python3 tests/monitor_recovery29.py
OPSLINK_DOCKER_CONTEXT=desktop-linux python3 scripts/postgres_smoke.py
```
