# 监控兼容和恢复验证

## 采样与状态

控制器分别处理 Linux 和 Darwin 的采样输出。Linux 使用 procfs 计数器，macOS 使用 sysctl、vm_stat、top、netstat 及 APFS 挂载信息。诊断命令按远端系统分支运行，macOS 分支不依赖 free 或 GNU df 选项。

客户端工具 `fleet_status`、`host_metrics`、`containers_list` 和 `metrics_history` 返回 Unix 时间之外的 RFC 3339 采样时间、`age_secs`、`freshness`、`collection_status`、`error_reason` 与过期阈值。历史分页的元数据描述当前页最新样本。实时采集失败时保留历史读数，状态仍显示故障。缺少可用内存读数的样本不会覆盖上次可信样本。单机挂载和 Docker 统计中缺失的可选值以 null 表示。

| docker_status | 含义 |
| --- | --- |
| available | 已取得至少一个容器，包含停止的容器 |
| empty | Docker 返回有效空清单 |
| not_installed | 当前运行环境找不到 Docker CLI |
| unsupported | 当前平台或命令行版本不支持请求的功能 |
| connection_failed | Docker 命令失败，可能是守护进程、权限或超时 |
| unknown | 无有效采样、清单格式不完整或旧记录缺少原因 |

`docker_available` 字段保持兼容，只有 available 和 empty 为 true。总览在其他状态下将容器数量设为 null。有效清单中运行中容器若没有 CPU 或内存统计，在 `unavailable.docker_stats` 标记，仍可查看清单。已安装的独立 Agent 和 SSH 强制命令不会被本次源码修改自动替换。旧采集脚本原先只报告 DOCKER_ERR 的情况仍归入连接失败，区分不支持命令行版本需要使用新采样脚本。

## 根因及边界

旧的快速订阅计数可能在保险库锁定后仍为正，而实际快速采样任务已经停止。现仅运行中的采样任务可阻止后台定时采集。这个条件可导致恢复后持续陈旧，无法凭隔离测试唯一确定原机器九小时缺口的原因。

同主机同时间仅执行一次采集，SSH 连接失败仅回收监控专用连接，后台重试采用指数退避并受主机采样周期约束。Agent 断联仍按心跳超时处理，不擅自切换凭据。恢复后重新生成差分基线，关闭对应采集故障。缺失 CPU、温度、磁盘或容器统计不作为该指标恢复的证据。

排除 devfs、procfs、sysfs 与容器挂载，同一 APFS 容器共享容量仅计算一次。网络总量排除回环及常见容器虚拟链路，仍保留非回环接口明细。首次采样、计数器回绕或字段损坏时不猜测速率。非特权 macOS 无传感器数据时温度为 null。

## 隔离验证

- `cargo test --locked --lib monitor` 通过 11 项测试，包括 Linux 差分、Darwin APFS、畸形计数器、快速订阅中断和 Docker 状态。
- `python3 scripts/monitor30_native.py` 在本机 Darwin 验证概览、CPU、内存、磁盘、负载及运行时间。测试不访问 Docker 守护进程或展示本机采样内容。
- `python3 scripts/monitor30_native.py --linux` 在 Docker Desktop 已有的 python:3.13-alpine 镜像内完成同样检查，并验证缺失 Docker CLI 的错误语义。该容器断网、非 root、无挂载、只读、无额外 capabilities。
- `python3 scripts/monitor30_smoke.py` 通过本机真实 SSH 协议和固定模拟采样验证登录失败、采样不完整、后台自动恢复、故障去重与恢复关闭、六种 Docker 状态和重启后的历史读取。首轮恢复等待 3.6 秒，受调度相位影响，不构成服务保证。未访问生产主机。
