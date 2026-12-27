# 控制台导航与界面回归

控制台保留监控作为默认入口。管理员从「概览 → 控制台」进入控制平面。「工作空间」继续使用独立的空间选择器与权限检查。仅有工作空间权限的账号不会加载主控台。

| 分组 | 入口 |
| --- | --- |
| 概览 | 控制台、监控 |
| 基础设施 | 主机库、终端、文件（SFTP） |
| 集成 | 项目与部署、工作空间 |
| AI 与 MCP | AI Copilot、授权中心 |
| 运维 | 运维中心、审批中心 |
| 安全 | 账号与安全 |
| 设置 | AI 管理中心 |

按 Ctrl+J 或 ⌘J 打开快速切换，中英文关键词均可搜索。主机库中的 Ctrl+K 保留本页搜索，其他未占用的页面可用 Ctrl+K 打开快速切换。上下键选择，回车打开，Esc 关闭，Alt+B 收起或展开侧栏。点击页标题旁的星标收藏当前页。快速切换按收藏、近期访问、其他页面排序。收藏仅在当前浏览器保存账号对应的页面标识，最近访问只存在于内存，锁定或退出后清空。

监控 Agent 部署默认不挂载 Docker 套接字。只有明确需要采集容器指标时才勾选。即使只读挂载，也可能授予宿主机管理权限。

## 授权中心

从「AI 与 MCP → 授权中心」进入。默认显示客户端列表，不自动选择密钥。输入名称、前缀或权限关键字，再按工作空间、认证方式和状态筛选。点选一行进入详情，返回时保留原有筛选。聚焦页签后可用左右方向键切换，Home 和 End 跳至首尾。

| 任务 | 入口与行为 |
| --- | --- |
| 连接客户端 | 在「客户端授权」复制 MCP 地址或打开直连指南。在「OAuth 应用」核查注册信息和活跃会话。 |
| 签发密钥 | 点「新建密钥」，填写名称并选择工作空间。默认仅在手动解锁时运行。需要后台运行时，先检查独立托管配置和 SSH 指纹。 |
| 选择资源 | 进入「资源权限」，按主机、云账户和 GitHub 分类选择。新勾选资源默认只读。批量角色设置只影响当前可见且已勾选的主机。更换工作空间会清空资源选择和动态标签。 |
| 核查权限 | 在「安全策略」配置审批要求。「预览与模拟」区分已保存工具和草稿估计，列出已有操作限制。模拟不会执行实际命令。 |
| 获取配置 | 在「接入配置」选择客户端模板。新令牌只显示一次，在 120 秒后或浏览器标签页隐藏时清除。签发成功后如列表加载失败，请使用「重试」更新列表。 |
| 处理请求 | 在「审批队列」按状态或关键字筛选，核实目标主机、参数和截止时间再确认。进入「调用审计」按密钥查看调用结果和耗时。 |

### 授权中心截图

列表、详情和 OAuth 确认页使用本地模拟数据。审批与审计截图来自独立的测试后端，部分字段已遮盖。未连接真实云账号。

- [深色列表](screenshots/access/keys.png) · [浅色列表](screenshots/access/light.png) · [移动列表](screenshots/access/keys-mobile.png)
- [密钥详情](screenshots/access/detail.png) · [资源权限](screenshots/access/resources.png) · [OAuth 授权确认](screenshots/access/consent.png)
- [审批队列](screenshots/access/client-approve.png) · [调用审计](screenshots/access/client-calls.png)

## 隔离测试截图

桌面与移动导航使用 Playwright 的固定测试数据。审批截图来自独立 SQLite 实例、模拟模型和离线主机。该场景重启服务后再次读取待审批任务，确认目标、命令与风险后，离线预检失败，未在远端运行命令。

控制台截图使用本机独立后端和临时数据库。测试创建虚拟主机、签发只读密钥并发起本地读取，未建立远程 SSH 连接。

- [桌面控制台](screenshots/control-1280.png)
- [平板控制台](screenshots/control-768.png)
- [移动控制台](screenshots/control-375.png)
- [桌面主机库](screenshots/infrastructure.png)
- [移动端导航](screenshots/mobile-navigation.png)
- [重启后待审批的 AI 任务](screenshots/approval.png)

安装依赖后，在 web 目录构建前端并复测导航、响应式布局和 OAuth 授权。使用系统 Chromium 时，将环境变量 `OPSLINK_CHROMIUM` 设为其可执行文件路径。

```sh
npm run build
npx playwright test tests/upgrade-320.spec.ts tests/ui-standardization.spec.ts tests/access-center.spec.ts tests/mcp-oauth-proxy.spec.ts --workers=1
```

运行 `npx playwright test tests/clients.spec.ts --workers=1` 可验证签发、复制配置、调用、审批和撤销。该测试需要仓库根目录的 `target/debug/aegis-ssh`，使用临时数据库和本地回环地址。测试报告目录下的 `client-approve.png` 和 `client-calls.png` 是审批与审计截图。
