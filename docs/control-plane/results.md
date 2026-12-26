# 隔离验收记录

本轮以 [ba9c5fd 基线](baseline.md) 为起点。首次提交 `45f5441` 引入授权、控制接口、事件窗口和导航改动。应用源码提交 `2df06b2` 增加连接模式和凭据操作保护。后续修订包括 OpenAPI 错误响应结构、测试和说明。全部服务在临时目录或本机 Docker 中运行。未接管生产部署。

## 已执行的验证

|项目|结果|证据及适用范围|
|---|---|---|
|Rust 默认套件|190 通过，0 失败，2 个默认忽略|166 个库测试及 24 个集成测试。覆盖跨租户、OAuth 选择与调用、令牌轮换、审批、并发、重启、资源授权、脱敏和备份。|
|Rust 可选套件|2 通过，合计 192 通过|Docker PostgreSQL 19 生命周期、OpenSSL 临时 GitHub App 签名互操作。|
|前端|TypeScript、Vite 构建通过|存在大于 500 kB 的分块警告。|
|Playwright 全量|34 通过，0 失败，1 跳过|Chromium 156，单 worker，12.8 分钟。缺少外部 NEXUS_BIN 跳过 Nexus AI。控制页新增的重复提交、暂停、过期审批断言另行定向运行通过。|
|MCP 与客户端协议|通过|临时服务和实际 HTTP、stdio、回环 SSH 和 PTY。验证能力、参数、受限目录、授权、同一请求的重复提交、跨密钥隔离与撤销。未连接外部模型。|
|工作空间 OpenAPI|通过|34 个操作、27 条路径、17 个示例。HTTP 回环验证 37 种操作与状态码组合，包括 403 和权限拒绝后的数据隔离。|
|SQLite|通过|原始 v29 二进制建立数据库，升级产生可解密快照并校验 v30。拒绝覆盖目标文件，恢复原 v29 并登录。|
|PostgreSQL 19.0|通过|独立 Docker 实例，升级、重启、写锁、API Key、旧 OAuth 失效、密文读取、pg_dump / pg_restore 和旧程序回滚。未测远程 TLS 和生产规模。|
|云服务|本地夹具通过，真实读写未验证|Cloudflare、Netcup、阿里云、腾讯云的凭据模式、分页、权限、作用域、撤销、读回及不支持操作拒绝。不同适配器的测试范围有差异。|
|低性能设备与断线|通过|系统 Chromium 禁用 GPU 和软件光栅化，确认不能创建 WebGL2，CPU 降速 4 倍，开启减少动画。浏览器断网并强制终止临时服务，重启后漏掉的调用在一次测试中于恢复联网约 2.74 秒后可见。|
|写入控制|通过|待审批任务重复提交只创建一次。暂停后新任务被拒绝，恢复后旧审批返回 409，未触发远端命令。另一用户的排队任务不受影响。|
|供应链|部分通过|Rust 源依赖清单 358 项，npm 非开发依赖清单 205 项。npm audit 报 4 条低危记录，涉及 katex、micromark-extension-math、rehype-katex、remark-math。未自动跨主版本降级。工作流本地静态及模拟检查通过，未执行正式 CI、双架构镜像扫描与签名发布。|

## 实测性能

本机 Linux x86_64，CPU 配额 4 核，内存上限 32 GiB。使用 HTTP/1.1 回环长连接，4 个线程，每个端点各 500 次 GET，单独的空 SQLite 库和测试管理员。检查响应内容与请求标识，控制接口还校验已登录会话。每行是一轮测量，未做预热。前四行有浏览器测试并行，其中调试构建还与 Docker 编译并行。后四行在编译和浏览器测试结束后重测。数据不足以估计实际生产容量，也不适合推断编译优化本身的收益。

|构建|路径|请求/秒|P50 ms|P95 ms|P99 ms|
|---|---|---:|---:|---:|---:|
|Debug|/api/v1/ready|700.9|2.310|20.305|37.432|
|Debug|/api/v1/control|199.7|5.420|47.691|419.304|
|镜像内 Release 程序|/api/v1/ready|1043.6|1.825|12.974|26.461|
|镜像内 Release 程序|/api/v1/control|1967.2|1.433|4.404|8.593|
|Release 重测|/api/v1/ready|1859.7|0.997|6.767|15.811|
|Release 重测|/api/v1/control|1533.6|1.959|5.839|8.726|
|Debug 重测|/api/v1/ready|3092.2|0.943|2.072|4.713|
|Debug 重测|/api/v1/control|758.6|3.005|11.857|18.381|

从本地镜像提取 Release 可执行文件后直接运行。交付包内 bench.jsonl 与 bench-release.jsonl 分别是并行测试时的 Debug 和 Release 结果。文件名以 -quiet 结尾的是测试结束后的重测。未经过代理、TLS 或容器端口映射。另在编译与浏览器测试并行时观察一个空闲 Debug SSE 连接，615.94 秒收到 285 个控制事件，最大间隔 11.47 秒。服务进程 RSS 首次 / 峰值 / 末次分别为 95,860 / 96,256 / 96,256 KiB。这一轮没有到达 300 事件的服务端主动轮换条件。高负载下不能假定每两秒准时送达，断线补偿由浏览器用例单独验证。

## 镜像与提交

- 本机 AMD64 开发镜像 `opslink:control-2df06b2`，OCI revision 为 `2df06b2e9474af19694046b229235849661ef3d7`。只读根文件系统、非 root、移除所有 capabilities、临时数据目录下通过 UI、就绪与容器健康检查。程序另通过 SQLite 和 PostgreSQL 升级与恢复演练，以及客户端多协议与回环 SSH 联测。
- 本地 image ID 为 `sha256:9e6b5ae86f1c438b9c18fe7de113713e934b4fc8a32ee7bd14c3538768586d58`。Docker save 压缩文件 SHA-256 为 `4ee304fe6694667aa42a862444b3547020225cf1f4456ee6412e0a84875ba9d2`。未生成注册表 digest。
- 镜像构建后，`fa7d820` 更新了内嵌工作空间 OpenAPI 的错误响应描述、测试和文档。镜像内的 OpenAPI 错误描述早于此修订。以源代码内契约为准。当前运行的本地 Debug 服务已重新构建并核对内嵌的 27 条路径与生成文件一致。正式发布必须从最终提交重新构建。

## 复现方法

使用 [基线环境](baseline.md)，预先构建前端以及新旧后端。测试脚本使用 Python 3.11 以上、jsonschema 4、asyncssh 和 psutil。为避免 CPU 争抢和短超时，建议串行执行。仅在测试环境使用下列命令。PG 测试需要可用的本机 Docker 和 postgres:19-alpine 镜像。

```sh
(cd web && npm ci --no-audit --no-fund && npm run typecheck && npm run build)
cargo build --locked
cargo test --locked --no-fail-fast
cargo test --locked --lib -- --ignored
python3 scripts/client_protocol_smoke.py --ssh
python3 scripts/workspace_schema.py --check --smoke
python3 scripts/control_upgrade_smoke.py /path/to/schema29/aegis-ssh
python3 scripts/postgres_upgrade_smoke.py /path/to/schema29/aegis-ssh
(cd web && OPSLINK_CHROMIUM=/usr/bin/chromium npm run test:ui)
(cd web && OPSLINK_CHROMIUM=/usr/bin/chromium OPSLINK_CONSTRAINED=1 npx playwright test tests/control.spec.ts)
python3 scripts/control_benchmark.py --requests 500 --workers 4
python3 scripts/control_benchmark.py --stream-seconds 616
```

## 仍需完成的生产验收

- 个人客户端写入、工作空间计划、AI 提案和管理员交互入口仍有不同的执行边界。全局急停、统一维护窗口和多阶段自动补偿尚未贯通。新事件流覆盖个人控制台，未作为全系统的持久事件总线。工作空间成员、角色和服务账号沿用现有模型。
- 外部 MCP 目录支持探测和导入。上游 SSE、直接代理执行、任意写入的取消和全客户端互操作仍未验收。没有针对 ChatGPT、Claude、Gemini、Grok 或 Codex 的实际厂商接入认证。
- 凭据恢复材料由部署者离线保管。未实现覆盖所有集成的主密钥轮换、完整的 OpenTelemetry 导出、高可用多写、远程执行节点或跨所有模块的资源 ID 与分页迁移。
- 控制台以 SVG 和 DOM 呈现最近调用。高密度 WebGPU / WebGL2 拓扑、Worker 渲染、设备丢失恢复、完整移动设备矩阵和多日压力测试尚未验证。未新建 Kubernetes、IaC 连接器。
- 未在生产云账户或外部 GitHub 仓库执行写入。未发布 ARM64、Docker Hub 或 GHCR 镜像。请勿据本地结果判定生产可用。

[架构](architecture.md) · [界面截图](navigation.md) · [协议](mcp.md) · [升级与回滚](upgrade.md) · [构建及发布](release.md)
