# Copilot 任务接口

外部客户端请参阅 [2.9.0 工具与任务 API](docs/2.9.0/API.md) 及 [OpenAPI 3.1](docs/2.9.0/openapi.json)。本页继续保留 Web Copilot 的任务接口。

## 2.1.0 增量

- `POST /ai/chat` 可传 `image_mode`，取值 `auto`、`square`、`landscape` 或 `portrait`。显式生图接受最后一条用户文字，长度 1 至 8000 字节。附件、素材 ID 或终端关联与此模式互斥。通过 `file_created` 事件返回生成素材，会话的工具记录中保存 `images`。
- 仅发送片段时不绑定主机，`host_ids` 传空数组。实时共享需要当前用户的共享终端 ID 和唯一对应主机。只读共享显式传 `terminal_control=false`。开启接管还需要终端本身授权。
- `GET /ops/maintenance` 返回 `policy`、持续时间、今日批次、冷却期限、未恢复告警和最近记录。`PUT /ops/maintenance` 要求解锁的管理员，提交完整策略。`mode` 取 `off`、`local` 或 `ai`，`critical_only` 为布尔值，`cooldown_minutes` 为 5 至 1440 的整数，`max_daily` 为 1 至 96 的整数。UTC 零点重新计数。

以下路径以前缀 /api/v1 提供。沿用同源登录 Cookie、解锁管理员和会话所有者校验。普通查看者不能执行。查询历史不会触发模型请求。

|方法与路径|行为|
|---|---|
|POST /ai/chat|原有参数和 SSE。request_id 可传 UUID 去重。session 帧包含 task_id。done.status 为 waiting_approval 时只结束当前 SSE 段。|
|GET /ai/usage?session={id}|仅当前管理员账号的本会话、消息和 UTC 今日、近七日、本月、当月模型汇总。messages 最多返回最近 100 条。|
|GET /ai/providers/{id}/nexus?view=quota|只读当前 Nexus 应用令牌的额度。其他视图包括 usage/today、usage/month、cache/stats、models、providers、request。请求回执需额外提供 request_id。|
|GET /ai/tasks|返回本账号最近 100 个任务。session 查询参数可筛选会话最新任务。|
|GET /ai/tasks/{id}|返回状态、目标、计划、版本、计量、限制、证据、审批、执行及验证。费用缺失为 null。|
|GET /ai/tasks/{id}/events|SSE 按 seq 递增输出 id、event、info、time。Last-Event-ID 或 after 指定已消费序号。消费端按 id 去重，终态后关闭。|
|POST /ai/tasks/{id}|JSON 的 action 可选 pause、resume、cancel 或旧 discard。暂停阻止新步骤。执行中取消只停止后续操作。|
|GET /ai/proposals|保留原有字段，增加 expires、task_id、call_id、step、task_status 与 payload_hash。|
|POST /ai/proposals/{id}/approve|按原授权范围消费 pending。高风险、严重风险额外传 X-OpsLink-Confirm，值为当前提案 ID。开启双审时仍需独立审批人。SSE 输出经脱敏的 stdout、stderr 和真实 done。|
|POST /ai/proposals/{id}/reject|拒绝后禁止同任务再次创建变更，剩余分析只读。|

等待恢复可能需要原账号重新解锁。审批成功与资源验证各自有独立事件。execution_unknown 不可 resume；人工核实后可以结束任务。409 表示冲突或已消费，先读取最新状态。

## 工作区与工具

- `GET /ai/tasks/{id}` 的 `input` 和 `output` 只累计供应商实报。`usage[]` 提供模型、provider、成功与否、毫秒耗时、输入输出、估算标志和计价。估算请求在预算中计入，不能作为账单依据。`evidence[]` 包含证据 ID、step、call_id、tool、host、时间、成功标记、有限结果与摘要。`approvals[]` 提供当前状态和已提交的执行结果。审批失败时可能没有 exit_code。
- `OPSLINK_DIAGNOSTICS=true` 且选定主机后，新增固定工具。多机必须指定 host。主机名重复时使用唯一 ID。参数不允许接收命令、任意 Socket 路径或脚本。
- 主机只读工具 `get_metric_history` 接受 `minutes` 范围 5 至 43200，默认 60。超过 1440 分钟使用小时汇总，`source` 为 `hourly`，`ram_max` 为空。单机和多机监控图表的 `range` 可选 `5m`、`15m`、`1h`、`6h`、`24h`、`7d`、`14d`、`30d`。
- Docker 包括 `inspect_container_safe`、`get_container_metrics`、`get_container_processes`、`get_container_cgroup_stats`、`get_container_health`、`get_container_resource_limits` 和 `get_container_metric_history`。指定 container，历史 minutes 在 5 到 1440 之间。历史最多处理最近 4320 个匹配记录并抽样返回。趋势保留统计口径，数据不足标记为 insufficient_history。
- Linux 包括 `get_memory_pressure`、`get_top_memory_processes`、`get_process_memory`、`get_process_smaps_rollup`、`get_cgroup_memory`。单进程传入 pid、uid、start_ticks 三元组。未授权字段或进程消失时不能按零处理。
- HAProxy 包括 `get_haproxy_info`、`get_haproxy_pools`、`get_haproxy_stats`、`get_haproxy_activity`、`get_haproxy_memory`、`get_haproxy_connection_summary`、`get_haproxy_config_summary`、`validate_haproxy_config` 和 `get_haproxy_reload_status`。主进程受控重载只用于已授权的 `@host`。指定 `in_container=true` 时，容器内可读取 HAProxy 工作进程 RSS，选择 `sample_container_metrics` 进行采样。容器重启需要独立审批。不能从工具启用 Runtime。
- `sample_host_metrics`、`sample_process_metrics`、`sample_container_metrics`、`sample_haproxy_metrics` 使用 count、interval。`compare_metric_snapshots` 的 before 和 after 必须是本任务、本主机的真实窗口证据 ID。目标、计量、实例、窗口顺序与负载必须相符。仅配置单行补丁后 `verification.scope=disk_only`。重载或重启单独授权。若任务内存目标未获验证，最终状态为 partially_completed。变更后的内存复测还要求管理员预置的回环 HTTP 返回 200，增量错误日志窗口完整且无新增错误行，CPU 有有效读数。最终验证可含 http_status、new_error_lines、cpu_busy_pct 及 comparison。
- `propose_action` 的 HAProxy 配置操作以 `action_kind=config_patch`、`command=haproxy-config-patch` 和 `patch={sha256,line,before,after,container?}` 提交。行号从 1 起，值来自配置摘要。路径与 Diff 后端生成。使用 `shell_command` 类型和 `haproxy-master-reload` 申请受控重载。审批后端重新核对授权路径、当前文件及指定进程。默认拒绝未授权目标。旧的整份文件覆盖请求不再执行。
- `GET /ai/proposals` 的 payload_hash 覆盖提交给执行器的关键内容与资源绑定。决策端以当前记录重算。任务所属账号、会话、授权主机、待决状态、有效期和双审策略分别检查。真实结果通过原模型协议回注，拒绝与过期只返回未执行。

## 0.10.0 计量和引用

- `usage[].meta` 提供请求尝试序列 attempts、关联请求 ID、回执标志、协议、成本来源、首 Token 时间、缓存读写、推理量及 context。首次拒绝后的协议兼容重试保存在同一轮的 attempts 中，最终响应的用量只计一次。路由切换及新模型轮次分别记录。未报告的数值保留空值。
- `context` 记录 system、schema、history、snapshot、results、current、estimate、window、saved、omitted_messages 和 compacted_results。属于按文本字节和附件类型估算的输入分解。任务列表显示实报值，汇总接口将未报告项放入 estimated_tokens，未计价数量放入 unpriced。
- 内建 get_task_usage、get_session_usage、get_context_breakdown、get_model_usage_summary 从当前身份和当前任务读取，不接受任意用户、任务或会话选择器，不授予主机权限。
- 引用标记 `[E:<uuid>]` 只在消息关联到对应的已完成工具记录时可点击。证据 hash 是已保存脱敏结果的 BLAKE3 摘要。HAProxy 配置版本使用独立的 SHA256。执行记录内的 verification.window 保存受控 Docker 重启后的自动复测样本。
