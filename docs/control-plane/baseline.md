# 升级前基线

utoptop/opslink main 的 ba9c5fd6199948b36f35c499088626ffe7052bc2。Debian 13 x86_64，4 CPU 配额，32 GiB 内存上限，Rust 1.101.0，Node 24.22.3，Chromium 156。本地 SQLite 和测试夹具。

|领域|基线实现|优先检查|
|---|---|---|
|入口|Axum 单进程，Rust 提供 Vite 构建，REST / OpenAI / Gemini / MCP 共用 client_api|资源可见性、协议协商、请求追踪|
|授权|会话、保险库、工作空间、API Key、OAuth、无人值守密封授权|授权选择、刷新与撤销后的执行及结果隔离|
|执行|client_requests 队列、幂等摘要、并发限制和未知结果，AI 提案另有审批引擎|紧急暂停、慢操作前复核、跨所有者隔离|
|资源|SSH、SFTP、Compose、监控、云账号与 GitHub 在各自模块授权|缓存或模拟测试不能证明真实上游读写可用|
|存储|SQLite WAL、单写锁、互斥连接，29 版迁移。可选 PG 19 通过工作库同步，仍是单写者|升级备份、版本检查、PG 变更跟踪、回滚|
|运维|Compose 单服务、只读根文件系统、数据卷、健康探测、加密快照|就绪、状态流、发布门禁|

## 复现

在仓库根目录执行以下命令。Chrome 缺失时，本次在仓库外继承 web/playwright.config.ts，指定系统 Chromium，保留单 worker、端口与断言。

```sh
(cd web && npm ci --no-audit --no-fund && npm run typecheck && npm run build)
cargo build --locked
cargo test --locked
(cd web && npm run test:ui)
```

两次前端构建成功，有大于 500 kB 分块警告。Rust 173 通过、0 失败、2 忽略（Docker PG 19、可选 OpenSSL 互操作）。SQLite 重启、健康、登录状态、前端脚本和首次设置页面均通过。Playwright 约 7.2 分钟，16 通过、15 失败、1 跳过（缺外部 Nexus AI）。以下为原始失败位置。

- tests/ui-standardization.spec.ts:381:3
- tests/ui-standardization.spec.ts:381:3
- tests/ui-standardization.spec.ts:465:1
- tests/clients.spec.ts:19:1
- tests/reliability.spec.ts:50:1
- tests/workspaces.spec.ts:21:1
- tests/workspaces.spec.ts:205:1
- tests/workspaces.spec.ts:432:1
- tests/monitor-deployment.spec.ts:9:1
- tests/projects.spec.ts:11:1
- tests/refresh.spec.ts:17:1
- tests/security.spec.ts:12:1
- tests/studio.spec.ts:17:1
- tests/workspace.spec.ts:17:1
- tests/workspace.spec.ts:1446:1
