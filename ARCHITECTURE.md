# OpsLink Copilot 2.0 源码审计

## 2.9.0 独立授权、任务与监控

[根因、实施次序和安全审计](docs/2.9.0/AUDIT.md) · [服务授权边界](docs/2.9.0/UNATTENDED.md) · [监控分层和恢复](docs/2.9.0/MONITORING.md) · [数据库兼容](docs/2.9.0/UPGRADE.md)

## 2.8.1 独立采样与注册

`GET /api/v1/agent/installations` 和 `POST /api/v1/hosts/{id}/agent` 的 `deploy` 操作要求当前已解锁的管理员会话。安装前后复核主机标识、目标变更时间和已存 SSH 指纹。安装包通过非交互 SSH 标准输入传输，HTTP 返回任务号，任务记录不保存令牌。每台主机至多一份有效待注册凭据，180 秒后失效。SQLite 本地管理命令只允许目标完全匹配且尚未注册的直连或已明确指定跳板名称的单跳主机首次加入。

`POST /api/v1/agent/push` 使用主机专用 Bearer 令牌。探测只验证可达性和授权。真实采样在每主机互斥区内解析，写库时再次核对摘要，并将心跳、采样、部署结果和凭据切换放入同一事务。已撤销或正在过期的凭据不能写入。主机地址或端口变更会自动清除旧绑定。v20 新增 `agent_installs`，已注册凭据保存在原 `agents` 表。

采样器使用固定脚本采集宿主机和 Docker 数据。上报器由 systemd 提供令牌并通过本机管道读取结果。服务端临时不可用时上报器退避重试，恢复后发送新采样。详细权限与故障边界见[部署文档](docs/MONITOR_AGENT.md)。

## 2.7.0 监控历史与容器用量

`host_metrics` 保持原有采样和清理策略。v19 迁移按主机和 UTC 半小时选取近 30 天仍存的记录，`archive_metric` 触发器后续为同一主机的每个时间段写入首条有效快照。`metric_archive` 以主机和时间段为主键，保留真实采样时间，去掉端口列表、网络接口列表、Docker 错误、镜像及容器状态等无关字段。清理任务独立删除过期归档。

`/api/v1/monitor/fleet/history` 和 `/api/v1/hosts/{id}/metrics/history` 共用 `src/db/metric_history.rs`。查询合并归档与明细，同一时间优先明细。超出点数上限时按实际起止时间等距查找最近的后续样本，保留两端。多机视图只投影绘图字段，长周期请求限制每台主机的点数。AI 工具超过一天使用小时汇总。

前端按主机与容器 ID 区分同名实例，对齐相近的采样时间，单个时间列每台主机最多贡献一个快照。堆叠色带以下层累计值为基线，浮层显示单项原值和当列合计。缺测显示横线，采集中断分段绘制。筛选后的统计只计入可见序列。

## 2.6.0 监控快照、限时授权与调用回查

`/monitor/fleet?cached=true` 查内存和持久化最新记录，不建立 SSH 连接。正常轮询按样本年龄决定是否重新采集，手动刷新主动采集。指标过期或采集失败后保留原时间，汇总排除该主机。浏览器内的预览只在当前已解锁的工作区存活。

v18 的 `client_calls` 按密钥和行号分页，记录工具、协议、主机、处理耗时和状态。写操作用同一密钥及请求号关联 `client_requests`，结果在管理员按需展开时才解密。`request_wait` 使用完成通知和有界等待，仅访问所属密钥的操作，独立限制并发以保留执行槽位。

Turbo 时间和解锁代次同时生效。新请求入队与执行前均核对授权，旧审批不会随 Turbo 自动执行。互动终端在重新开启 AI 接管时生成新的控制授权，同时核验用户、主机、终端、授权和可写队列，旧指令无法跨授权周期注入。

## 2.5.0 外部工具与身份隔离

`src/api/client_api` 对外部工具独立鉴权。客户端令牌的摘要、范围及目标分别存于 `client_keys` 和 `client_targets`，与浏览器会话隔离。MCP、REST、GPT Actions、OpenAI 和 Gemini 共用工具校验与分发。远端输出是非可信数据。用户禁用、密码和角色变更撤销密钥，主机目标或 SSH 指纹变化移除相应授权。

`client_requests` 保存去重标识、目标快照和状态。待审批参数与短时返回内容使用凭据库加密。凭据库锁定时仅提供缓存数据。启动将未完成的运行记录置为待核实，并避免重复执行。Compose、数据库和项目发布复用原有指纹、作业及校验路径。

`src/security/wrap/sso.rs` 为验证过的绑定封装解锁材料。身份回调与 TOTP 校验后，登录事务成功才激活对应权限。管理员创建外部密钥仍需单独复核身份。

## 2.4.0 存储与授权

`src/api/auth/sso.rs` 负责用户登录和已绑定身份。`src/api/catalog.rs` 管理项目与 GitHub App 注册，`src/api/projects/github.rs` 独立管理安装授权、令牌与仓库。`src/api/postgres_service.rs` 负责项目 PostgreSQL 19 部署，使用远端主机独立容器、密码文件、卷和私网。服务执行结果记入 `jobs`，中断后标记为待核查。

主存储默认 SQLite WAL。配置 PostgreSQL 后，`src/db/postgres.rs` 使用独占会话锁和按行 JSONB 事务作为持久层，启动时重建兼容查询库。工作连接与持久化按同一顺序加锁，提交失败停止服务。详见[存储约束与迁移流程](docs/POSTGRES_PRIMARY.md)。

## 升级前的结构

审计基线是本地 0.9.4。仓库没有初始提交，源文件和历史升级文档均为未跟踪文件。按目录索引了 src、web/src、tests、web/tests、deploy，并逐段追踪 AI 主链路。统计不含 target、node_modules 及构建产物。

- Dockerfile 两阶段构建 Vite 与 Rust，最终 distroless 非 root 单进程。Compose 挂载 /data，默认 256 MiB。src/main.rs 启动 Axum、Tokio、监控、定时作业和锁库清理。src/state.rs 持有共享池。数据库通过 spawn_blocking 加锁访问单个 SQLite WAL 连接，禁止在事务中等待 SSH 或 HTTP。
- db/mod.rs 依 schema_migrations 顺序执行 v1–8。hosts、known_hosts、host_metrics、hourly、agents、users、identities、reviews、jobs、audit_logs 与 ai_sessions、ai_messages、ai_files、ai_tasks、ai_action_proposals 各自保存身份、监控、作业和 AI 内容。v8 引入网关类型。附件及任务请求加密，消息、工具摘要与旧审批明文。
- security/access、auth、identity、vault、wrap 分管来源、Cloudflare、会话、角色、TOTP、解锁代次及恢复。UnlockedAuth 要求管理员和当前解锁代次，审批员另走 ops/reviews。老管理员共享历史。SSH 池支持 TOFU 和跳板，交互、监控和审批使用各自连接。SFTP 复用子系统，Compose 手动校验与部署独立于 AI。终端、实时监控、Docker 日志走 WS。
- monitor/collector 和 engine 有 SSH 与主动 Agent 两条采集路径，按主机保留近期样本、差分基线和广播，原始历史 JSON 写 host_metrics，按小时汇总。api/ops 管理巡检、告警、备份和手册。现有 L0 包括主机指标、历史、容器列表、日志、配置读取及受限命令。原命令校验部分仅检查程序名，仍需收紧参数。
- React AiWorkspace → streamSsePost → POST /api/v1/ai/chat → ai_chat_stream → routing::Client::turn → providers 的 Gemini / Chat Completions / Responses → tools::execute_tool_call。最近历史由浏览器裁剪，服务端附加全量格式化快照。最多 6 轮，逐个执行工具。SSE 队列 128，try_send 可丢帧，前端通过 runs 与 sessions 补读。每个会话一个 Reservation、最多 12 个。HTTP 客户端在单次任务内复用。快照格式化、重复序列化、输出缓存、附件及断点是内存风险点。

## 已复核的断点

1. tools::exec_propose_action 单独插入 pending，返回 pending_user_approval。ai_chat_stream 将这个结果立即配给原始 call_id，再发模型请求。save_turn 用成功回复清除 payload 和 partial。内存中的 Gemini 签名、Responses 上下文和调用序列随任务释放。
2. POST proposals/{id}/approve 经 ops::permit、pending 条件更新与单独的 tokio::spawn 执行。finalize_and_emit 独立写审批、审计与审批 SSE，忽略写入失败。审批表不含 task/session/actor/call 关联，无法可靠投递。原模型循环与审批执行均能脱离浏览器，断线并非根因。
3. runs::recover 将运行中任务置为 interrupted，restart 排除 has_tools。只有普通文本检查点，无恢复审批的消费端。tasks、stop、discard 等路径缺少逐用户约束。审批没有有效期或目标版本校验。退出码缺失被 unwrap_or(0) 判成功；SFTP 补丁直接覆盖文件；命令输出逐块原样广播。
4. 对话页仅在已知运行中或打开侧栏时刷新审批，跨标签页的短任务可能错过。前端在确认服务器接单之前就显示执行中。

## 增量设计

保留原 SSE、路由和 SSH 接口。审批创建时在同一事务持久化待配对的加密协议检查点、原始调用标识与不可变操作。此时退出模型循环并释放连接。真实结果、执行事件和恢复队列同事务提交。后台消费者只能重新领取模型和只读工作。执行中断且结果不明时封存，决不重新发出远程写入。重启后等待原账号解锁。具体交付与局限以 DEVELOPMENT_PROGRESS.md 和 TEST_REPORT.md 为准。

## 阶段 2 的执行边界

- `src/ai/diagnostics.rs` 注册并调度 L0 工具。Rust 先按会话主机、工具字段和整数边界校验。远端 SSH 固定运行 `python3 -I -B -c`，输入为标准输入 JSON。只读脚本与写入程序分离，不接收任意 Python、Docker 参数或 Runtime 命令。并发采样信号量为 2，单次 2 至 6 个点、间隔 1 至 5 秒，间隔总和最多 20 秒。进程按 PID、UID、启动 tick 前后核对。容器按精确名称、完整 ID 或 12 位短 ID 匹配，复查 ID、启动时间和成员。历史从 SQLite JSON 中抽取目标序列，遇到 ID 变化截断。
- `src/ai/diagnostic.py` 读取有限字段。管理套接字只接受预置的四种查询。实测发现，平滑重载后监听套接字原始对端仍可能是退出的旧进程，因此使用 Linux SCM_CREDENTIALS 核对每一块回复的发送者。原生 HAProxy 工作进程采样要求 Runtime PID 与内核提供的身份一致。容器默认采样 cgroup current。0.10.0 支持显式选择容器内工作进程 RSS，禁止不同口径间比较。
- `src/api/approval.rs` 在审批前重新读取配置，按原行和 SHA256 生成差异。`src/ai/config_patch.py` 只接受单行数值变更，校验常规文件、链接数、大小和身份，获取建议锁，在同目录预验证，备份后原子替换并同步目录。其他不遵守锁的写者仍可能在最后检查与替换之间竞争，不支持不可信写者可改的目录。整文件重新命名也可能不更新单文件绑定挂载。
- `src/ai/haproxy_reload.py` 是另一项需要明确授权的写操作。只接受单配置前台 master-worker 模式，核对配置、启动参数、主进程及工作进程身份，通过 pidfd 定向发送 SIGUSR2。审批结果中的信号已送达只说明该动作完成。后端另行读取新工作进程、前端监听、后端状态、配置摘要和采样窗口。对内存变更，按管理员预设检查回环 HTTP、增量日志与 CPU，不向模型返回健康正文或原始日志。参考 [HAProxy 管理手册](https://docs.haproxy.org/3.2/management.html) 和 [Runtime show info](https://www.haproxy.com/documentation/haproxy-runtime-api/reference/show-info/)。
- `engine.rs` 对识别出的内存诊断任务限制变更范围。无授权目标、无活跃负载、数据不全、健康状态未知、指标冲突均不能证明内存问题已经解决。健康窗口只说明短时达标。启发式意图分类及模型选工具仍可能漏判，审批约束在所有意图下独立生效。不能据此确认长期泄漏或外部业务可用性。
- 降低内存开销的改动包括自动快照只在读锁下投影标量、工具结果截断、有限通道、限制流量与任务数、按任务查询证据。精确分词和过期数据清理仍需单独验收。

## 0.10.0 的数据流

1. `src/api/engine.rs` 读取已解锁账户的检查点，确认授权目标和任务预算。`src/ai/context.rs` 在每次模型调用前构造临时视图。它按目标选择工具，固定顺序，保留首个目标、关键词识别的用户决定、近期对话和当前轮工具协议。早期文本以有限摘录替代，重复的大结果引用第一次证据。采样、审批、错误和协议标识保留。压缩不改写原消息与检查点，不额外调用模型。输入估算基于字节数与附件类型，无法保证精确分词。
2. `src/ai/nexus.rs` 从保存的网关源站读取模型档案。`src/ai/providers.rs` 以受支持的协议和授权路由选择 Google Generate、Anthropic Messages、DeepSeek Chat 或 OpenAI Chat / Responses。未开放原生路由时可使用已授权的统一接口。请求地址由本地规则构建。注册表提供能力信息，不能指定任意转发地址。支持缓存的 Anthropic 请求将静态系统前缀与易变快照分离。其他上游缓存命中以实报为准。
3. `src/ai/meter.rs` 关联逻辑轮次、协议尝试与延迟。`src/api/routing.rs` 核对 Nexus 请求 ID、任务 ID 及应用标识后接受回执。v10 在 `ai_usage_records` 追加 metadata，并建用量时间索引和证据调用索引。`src/api/usage.rs` 以当前身份过滤并按 UTC 汇总。模型计价覆盖和供应商估算均保留来源，不能用缺失价格推断免费。
4. 容器目标启用 `in_container` 后，SSH 主机以固定 Docker CLI 参数在目标容器内运行探针。配置补丁和重启分别绑定授权目标与执行前状态。重启后的启动时间应改变且容器 ID 保持不变。服务端把复测窗口放入原执行回执，核对目标、负载、日志游标、HTTP 和内存目标。未确认达标时保留不完整结论，禁止自动回滚与重试未知写入。
5. `web/src/components/RichMessage.tsx` 只关联当前消息所属任务的有效证据。证据卡显示工具、目标、采集时间及脱敏结果摘要。BLAKE3 用于核对保存结果，配置变更另用 SHA256。引用有来源不代表模型的解释一定正确。`UsagePanel.tsx` 展示主对话账本，网关额度以当前应用令牌为范围，两者可因其他调用、计价或统计窗口不同而有差异。
