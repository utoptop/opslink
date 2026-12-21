# 真实 CLI 接入回归

[客户端接入说明](CLIENTS.md)说明日常配置。以下只介绍自动化测试，所有主机、身份、凭据和审批均在独立的临时实例中创建。请勿将测试策略复制到个人配置。

## 2.6.0 验收结果

2026-12-20 在 macOS 使用 [客户端页面的模板生成器](../web/src/components/clientTemplates.ts) 输出配置。测试读取模板原文，检查地址与认证字段，再交给对应的官方命令行程序。

| 客户端 | 实际运行 | 结果 |
|---|---|---|
| Codex CLI 0.179.0-alpha.5.1 | `codex exec` 经 HTTP MCP 调用本机独立 OpsLink | 11 次调用，结果与调用记录全部匹配 |
| Gemini CLI 0.74.1 | `gemini -p` 经 HTTP MCP 调用另一独立实例 | 11 次调用，结果与调用记录全部匹配 |
| Antigravity CLI 1.5.12 | 将生成的配置写入临时 `~/.gemini/config/mcp_config.json` 后运行 `agy mcp list` | 已识别 OpsLink HTTP 地址并标记启用。仅验证导入，未登录或调用工具 |

Codex 和 Gemini 进程确实完成了工具发现、鉴权、工具调用和结果回传。模型端由本地固定的 Responses SSE 和 Gemini 流式响应驱动，工具名必须由客户端实际发现。脚本逐步验证 CLI 传回的工具结果后才继续下一步。未调用付费模型，未登录用户的 ChatGPT 或 Google 账号，不评估模型的自主判断能力。自定义 GPT Actions 网页导入不在此脚本的覆盖范围内。

### 每个客户端的检查

1. 只有两台测试主机中的一台获得授权。核对 `hosts_list`、`fleet_status` 和 `host_metrics` 的可见范围、采样时间、时效与已保存的 CPU 和内存读数。
2. `server_exec` 返回待审批，确认 SSH 尚未收到输入。独立的管理员会话批准后，客户端通过 `request_wait` 验证实际 SSH 响应。
3. 管理员对临时终端明确开启 AI 控制，对当前密钥启用 5 分钟 Turbo。客户端调用 `terminal_list`、`terminal_send` 和 `request_wait`，确认入队回执不代表命令执行成功。再由 `terminal_tail` 读回约定输出。
4. 管理员立即关闭 Turbo 和终端控制。再次提交 SSH 操作，必须恢复逐次审批。管理员拒绝后，`request_status` 返回已拒绝，SSH 收到的消息数量保持不变。
5. 对照真实调用顺序、协议、最终状态和日志脱敏，撤销该密钥并验证后续请求返回 HTTP 401。

SSH 与 WebSocket PTY 使用真实传输。临时 SSH 服务只识别固定的测试文本并返回预设结果，不启动 shell。监控输入来自测试数据库中的合成样本。测试没有触及生产服务器。管理员口令与登录会话仅由测试脚本持有，模型请求和 CLI 输出均检查是否泄露客户端密钥。

## 复现

使用 Python 3.11+、AsyncSSH、Node.js 22.18+ 和相应客户端。验收环境使用 Python 3.13、AsyncSSH 2.24.2 和 Node.js 25.9.0。先将需要测试的命令加入 `PATH`。可在临时目录安装 Gemini CLI，保留全局安装与个人配置。

```sh
cargo build --locked
work=$(mktemp -d)
python3 -m venv "$work/venv"
"$work/venv/bin/python" -m pip install asyncssh==2.24.2
npm install --prefix "$work" --ignore-scripts --no-audit --no-fund @google/gemini-cli@0.74.1
PATH="$work/node_modules/.bin:$PATH" "$work/venv/bin/python" -I -B scripts/client_cli_smoke.py codex gemini agy
```

可仅传 `codex`、`gemini` 或 `agy` 单独运行。脚本默认启动 `target/debug/aegis-ssh`，可用 `OPSLINK_BINARY` 指定同平台编译的其他构建。需允许回环端口监听。测试使用临时 HOME、工作目录及一次性 API 密钥。脚本结束时这些临时数据自动清理。若使用上面的安装命令，依赖留在 `$work` 下便于重跑。

无交互模式下客户端可能在工具发送之前要求本地确认。本测试仅在临时配置中允许特定测试工具，以便验证 OpsLink 的审批机制。日常使用时仍应保留客户端确认策略，只有 OpsLink 管理员可为特定密钥开启限时 Turbo。
