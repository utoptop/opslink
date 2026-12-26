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

## 隔离测试截图

桌面与移动导航使用 Playwright 的固定测试数据。审批截图来自独立 SQLite 实例、模拟模型和离线主机。该场景重启服务后再次读取待审批任务，确认目标、命令与风险后，离线预检失败，未在远端运行命令。

控制台截图使用本机独立后端和临时数据库。测试创建虚拟主机、签发只读密钥并发起本地读取，未建立远程 SSH 连接。

- [桌面控制台](screenshots/control-1280.png)
- [平板控制台](screenshots/control-768.png)
- [移动控制台](screenshots/control-375.png)
- [桌面主机库](screenshots/infrastructure.png)
- [移动端导航](screenshots/mobile-navigation.png)
- [重启后待审批的 AI 任务](screenshots/approval.png)

在 web 目录使用项目配置复测导航和响应式布局。

```sh
npx playwright test tests/upgrade-320.spec.ts tests/ui-standardization.spec.ts tests/access-center.spec.ts --workers=1
```
