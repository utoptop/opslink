# Linux 与 macOS 独立监控 Agent

每台主机主动将本地快照发送到 OpsLink，默认一次上报完成后等待 15 秒。锁定凭据库、关闭浏览器、退出账号后，Agent 继续运行。OpsLink 重启或网络暂时中断时，Agent 会退避重试，连接恢复后提交新样本。离线期间的样本没有本地队列，图中可能出现空档。重启后计算 CPU 和网络速率需要相邻的两次采样。

## 一键部署

1. 先核对主机 SSH 指纹和 Python 3.8+。Linux 需要 systemd 247+ 和基本命令（含 `timeout`、`mkfifo`），安装账号需要 root 或可用 `sudo -n`。macOS 使用已经登录桌面的普通账号，安装过程不提权。
2. 在 [opslink.toml](../opslink.toml.example) 中配置 `server.public_url`，例如 `https://ops.example.org`。目标主机需能验证站点 TLS 证书并直达 `POST /api/v1/agent/push`。若站点要求 Cloudflare Access 服务凭据，请采用[手动配置](../UPGRADE-0.9.md)，避免取消站点的访问检查。
3. 管理员解锁后打开「监控 → 多机总览 → 部署 Agent」，选中服务器并核对地址，点击「一键部署」。对单台已注册机器升级时，选择「部署并轮换」。
4. 等待状态从「等待首报」变为「上报正常」。在单机详情中确认时间持续前移，核对 CPU、内存、磁盘与网络读数。已运行 Docker 的主机还需核对容器名称与统计值。
5. 依次测试锁库、退出与在维护窗口重启 OpsLink。每次等待至少两个采样周期，确认每台主机都有操作时间之后的新记录。启动时主机列表中的旧读数只代表历史快照。

安装时，服务端通过已核验指纹的 SSH 通道发送脚本和一次性的待注册令牌。脚本使用标准输入接收数据，令牌不出现在命令参数中。新凭据先通过连接探测，随后第一条有效采样与新凭据绑定一起提交。探测失败时安装器尝试撤销本次文件改动并恢复原服务。若机器断电、SSH 断开或数据库故障，请先核对已运行的两个单元和最新上报时间，再决定是否重新部署。

## macOS 服务和权限（3.0.1）

安装器先用临时文件探测控制端，通过后将脚本、主机标识与令牌写入 `~/Library/OpsLinkMonitor/`，文件权限为 0600。启动项 `~/Library/LaunchAgents/org.opslink.monitor.plist` 只引用令牌路径。采样进程使用该账号已有权限，不依赖 OpsLink Web 会话。退出 macOS 桌面会停止 LaunchAgent，下次登录恢复。无桌面登录的 Mac 可改用控制端独立 SSH 采集。

以安装账号执行 `launchctl print "gui/$(id -u)/org.opslink.monitor"` 检查服务。停用时先在控制端撤销发送令牌，再执行 `launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.opslink.monitor.plist"` 并核对、移除对应启动项和受管文件，避免下次登录继续尝试上报。

## Linux 服务和权限

| 位置 | 用途 |
| --- | --- |
| `opslink-monitor-sampler.service` | 执行固定的主机采集脚本，仅允许 UNIX 和 NETLINK 套接字。按需读取 Docker。 |
| `opslink-monitor-agent.service` | 通过 HTTPS 发送快照，使用 systemd 的 `LoadCredential` 获取令牌，隐藏 Docker 套接字。 |
| `/run/opslink-samples/metrics` | 两个服务通过私有 FIFO 传递快照。无 TCP 监听端口。 |
| `/var/lib/opslink-monitor/` | 受管脚本、主机标记和仅 root 可读的 `token` 文件。请勿将目录内容粘贴到聊天、工单或日志。 |
| `/etc/systemd/system/` | 常规 Linux 受管服务文件和启动链接。 |
| `/usr/local/lib/systemd/system/` | NixOS 受管服务文件和启动链接。需在 systemd 的单元查找路径内。 |

两个服务使用同名的 systemd 动态账号。采样服务在部署时检测 `/run/docker.sock`，将其非 root 组设为补充组。Docker 组具备管理守护进程的高权限，固定脚本只调用 `docker ps` 与 `docker stats`。上报服务不加入此补充组。首次部署时 Docker 未启动或后续套接字组发生变化，可在确认 Docker 状态后重新部署。主机没有 Docker 时仍可采集其他指标。

NixOS 依次查找系统路径和已有 Nix Store 中的 Python。为避免系统升级或垃圾回收后找不到解释器，建议在 NixOS 系统配置中声明 Python 3。这里的服务文件独立于 NixOS 声明式配置。启动链接放在 `/usr/local/lib/systemd/system` 时，部分 systemd 版本会将 `is-enabled` 显示为 `disabled`。请检查下面的 `multi-user.target` 依赖列表中是否存在 Agent。

## 排查和撤销

以系统管理员身份查看服务状态。以下命令只显示单元元数据。

```sh
systemctl show opslink-monitor-agent.service opslink-monitor-sampler.service \
  -p ActiveState -p SubState -p Result -p FragmentPath -p SupplementaryGroups
systemctl show multi-user.target -p Wants --value | tr ' ' '\n' | grep -x opslink-monitor-agent.service
```

- 「等待首报」持续出现时，核对安装权限、目标机系统时间、DNS、证书和站点反向代理。若目录已有其他安装、受管文件被替换或主机标识不符，安装器会拒绝覆盖。
- 「心跳超时」时，先确认采样和上报两个单元均为 active，再查阅服务日志中的 HTTP 状态码。保留已验证的站点地址和主机指纹，避免将令牌直接写入排查命令。
- 从手动安装的 `opslink-agent.service` 迁移时，确认新服务连续多次成功上报后，再停用旧服务。自动安装器不会修改手动部署的旧文件。
- 暂停采集时先停止上报服务，再停采样服务。准备永久停用时，在运维中心针对该主机撤销令牌，再由系统管理员核对并移除受管启动链接、两个单元和对应文件，执行 `systemctl daemon-reload`。撤销令牌仅使旧上报凭据失效，远端文件与服务仍需单独管理。
- 恢复到早于令牌签发或轮换的数据库备份后，核对每台主机状态，必要时重新部署。恢复 SSH 采集的主机仍需有效的独立采集密钥，或管理员登录解锁。

## 控制端锁定时的首次注册

仅适用于已有 SQLite 数据卷、已配置 HTTPS 站点且维护人员有控制端和目标机独立 SSH 权限的首次部署。正常使用优先通过上面的部署窗口。控制端本地命令 `--prepare-agent` 要求主机名称、地址、端口和登录用户名与清单完全一致，单跳连接另需显式指定已保存且名称唯一的跳板主机，多跳、已注册目标和重复安装会被拒绝。它只准备当前主机的安装包，不能解锁凭据库。数据库和审计记录只存令牌摘要、任务及状态。

先确认控制端和目标机的 SSH 指纹与受信任记录一致。以下示例中的别名和清单字段应替换为实际值。安装包内含新令牌，切勿把控制端命令单独运行、重定向到文件或写入日志。

```bash
set -o pipefail
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes control-host \
  'docker exec opslink /usr/local/bin/aegis-ssh --config /etc/opslink/opslink.toml --prepare-agent edge edge.example.org 22 root' \
  | ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes edge '/bin/sh -s'
```

单跳时，在控制端命令的用户名后追加清单中的跳板主机名称，并为接收端 SSH 命令添加对应的 `-J` 跳板别名。先核对两台主机的 SSH 指纹。

命令返回成功后，仍应在服务端核对首份真实快照和后续心跳。首次注册若在传输中断，待注册凭据在 180 秒后失效。先检查服务是否已接管，再决定是否重试。使用 PostgreSQL 主存储时请使用管理员部署窗口。

