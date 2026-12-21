# OpsLink 2.9.0 无人值守 SSH 操作手册

**默认使用手动解锁。** 只需要浏览监控、告警或历史数据时，创建一把限定主机、只有 `monitor` 权限的密钥即可。持续采样可使用[独立监控 Agent](../MONITOR_AGENT.md)。只有在退出 Web 或服务重启后仍需通过 SSH 诊断、读文件、管理容器等场景，才需要配置本页的服务授权。

## 三种独立的状态

| 状态 | 谁控制 | 对 AI 客户端的影响 |
| --- | --- | --- |
| Web 会话 | 用户登录、退出或会话过期 | 退出不会撤销 Bearer 密钥。Web 管理、解锁和审批需要有效的管理员会话 |
| 客户端密钥 | 签发者指定主机、工具、期限和审批策略 | 每次调用都验证密钥及签发者状态。禁用签发者、移除其管理员角色、撤销或过期会阻止继续使用 |
| SSH 凭据 | 手动解锁的 Web 凭据库，或指定密钥和主机的服务授权 | 无授权时必须手动解锁。独立授权成功后，即使 Web 凭据库已锁定，也可执行该主机上已获准的 SSH 工具 |

服务授权只解决获取 SSH 凭据的问题。它不增加主机、工具或直控权限。需要审批的任务仍需管理员同意。没有管理员在线时，这类任务会等待，10 分钟未获批则过期。服务授权不继承 Web 的临时 Turbo 权限。

## 部署者准备

1. 备份现有配置与数据。在经过授权的维护窗口操作。为每套环境单独准备 32 字节随机**二进制**文件。配置中只写路径，不写密钥值。不要使用十六进制文本、Base64 字符串、管理员密码、SSO 密钥、`service.key`、SSH 私钥或保险库主密钥。
2. 将密钥保存在数据目录外的受保护位置。推荐由宿主机密钥管理服务投放，容器内以只读文件挂载。2.9.0 直接读取本地文件，不会调用云 KMS。文件必须是单链接普通文件、非符号链接、权限为 `0400` 或 `0600`，路径必须为绝对路径，服务进程必须能读取。禁止将密钥放入源码、构建上下文、镜像、日志或与数据库相同的备份包。
3. [默认镜像](../../Dockerfile) 使用 UID/GID `65532:65532`。下面的 Linux 示例在宿主机以管理员权限运行，用于没有 UID 重映射的部署。它拒绝覆盖已有密钥，且不会在终端打印密钥。若启用用户命名空间，按实际 UID 映射调整属主。

```sh
set -eu
umask 077
install -d -m 0700 /etc/opslink-secrets
key=/etc/opslink-secrets/unattended-v1
(set -C; openssl rand 32 > "$key")
test "$(wc -c < "$key")" -eq 32
chmod 0400 "$key"
chown 65532:65532 "$key"
```

4. 修改现有 [opslink.toml](../../opslink.toml.example) 中的同名配置段，避免重复表头。

```toml
[unattended]
enabled = true
key_file = "/run/secrets/opslink-unattended"
```

5. 可直接使用[服务授权覆盖文件](../../deploy/compose.unattended.yml)。若维护独立 Compose，则在 [docker-compose.yml](../../docker-compose.yml) 的 `services.aegis-ssh.volumes` 中**追加**以下条目，保留已有的数据和配置挂载。

```yaml
- type: bind
  source: /etc/opslink-secrets/unattended-v1
  target: /run/secrets/opslink-unattended
  read_only: true
  bind:
    create_host_path: false
```

6. 运行 `docker compose config --quiet` 检查配置。确认镜像版本、备份和维护窗口后，使用 `docker compose up -d --no-deps --force-recreate aegis-ssh` 使新挂载生效。在「API 与客户端」里打开对应密钥的「无人值守」，确认显示“服务密钥可用”。仅启动服务不会创建任何主机授权。

## 管理员分配与验证

1. 在独立可信渠道取得目标主机的 SSH 公钥指纹。先在 Web 终端核对并信任该指纹。API 连接要求已有主机身份记录。第一次授权只支持直连主机，且已保存密码或私钥。跳板连接继续使用手动解锁。
2. 登录签发账号并解锁 Web 凭据库。进入「API 与客户端」，为每个客户端单独创建密钥，指定主机和 1 至 90 天有效期，选择实际所需权限。令牌只在创建和轮换时返回。用受保护的客户端密钥存储保存完整令牌。
3. 在对应密钥的「无人值守」中找到主机，再次核对指纹，选择「授权」。输入当前管理员密码，已启用身份验证器时输入新的六位动态验证码。同一时间步的验证码不能重复使用。即使通过单点登录进入，管理操作仍需本地管理员密码复核。
4. 先执行一次授权范围内的只读检查。锁定 Web 凭据库并退出后复测。在隔离环境或已授权的维护窗口重启服务，**在任何人重新登录前**再次测试。确认同一主机的另一把未授权密钥在锁库时只能访问其获准的缓存，SSH 返回 423。

| 权限 | 能力和限制 |
| --- | --- |
| `monitor` | 缓存、历史、告警等查询。仅此权限不能创建 SSH 服务授权 |
| `diagnose` | 固定 SSH 诊断和 Compose 项目列表。建议先用此权限验证 |
| `network` | 从获准源主机发起受限诊断，目标也须在该密钥允许的主机中 |
| `files`、`shell` | 分别控制 SFTP 读取和命令执行。即使只读文件也可能涉及敏感数据 |
| `containers`、`compose` | 分别控制受支持的容器与 Compose 操作 |
| `database` | 检查、启动、停止或备份已存在的项目 PostgreSQL 实例，不授予创建或删除实例的能力 |
| `projects`、`deploy`、`terminal` | 项目元数据、发布、共享终端权限。服务授权不提供项目凭据，不接管 Web 终端 |
| `operate` | 兼容旧版的宽权限。涵盖 Shell、文件、容器及 Compose。与 `projects` 同时授予还包含项目发布和数据库权限 |

写操作默认审批。需要完全自动执行时，应单独创建只含必要操作和主机的密钥，再明确启用“直控”。**直控适用于该密钥全部获准的写操作。** 尤其要限制 SSH 登录账号本身的权限。启用 Shell 后，远端账号能做的操作可能远超其他工具的限制。

## API 示例

使用 HTTPS。以下请求路径均以 `/api/v1` 开头。启用 Cloudflare Access 等入口控制时，还应按本站策略为客户端配置入口认证。

### 管理端

管理端使用同源 Web 管理员会话和已解锁的凭据库。Bearer 密钥不能调用这些管理接口。示例中的占位符仅说明请求结构，实际密码和验证码应通过 Web 表单提交。

| 方法及路径 | 用途 |
| --- | --- |
| `POST /api/v1/clients` | 创建密钥，返回 `id` 与一次性可见的 `token` |
| `GET /api/v1/clients/{key_id}/unattended` | 查看签发者名下该密钥的服务状态 |
| `POST /api/v1/clients/{key_id}/unattended` | 对一台主机执行 `grant`、`lock`、`unlock`、`rotate` 或 `revoke`，成功返回 `{"ok":true}` |
| `POST /api/v1/clients/{key_id}/rotate` | 更新 Bearer 令牌，可同时变更主机、权限、期限和直控策略 |
| `DELETE /api/v1/clients/{key_id}` | 撤销整把客户端密钥 |

创建诊断密钥的请求体

```json
{"name":"night-check","host_ids":["<host_id>"],"scopes":["monitor","diagnose"],"days":7,"direct":false,"password":"<管理员密码>","otp":"<动态码>"}
```

授权请求体。解锁、轮换使用相同字段，替换 `action` 即可。未启用动态验证时省略 `otp`。

```json
{"host_id":"<host_id>","action":"grant","fingerprint":"SHA256:<已核实的指纹>","password":"<管理员密码>","otp":"<动态码>"}
```

锁定或撤销仅需主机和动作。

```json
{"host_id":"<host_id>","action":"lock"}
```

查询响应中的 `configured` 表示配置已开启，`ready` 表示本次能读取符合要求的密钥文件。主机 `status` 为 `manual`、`enabled`、`locked` 或 `unavailable`，`updated` 为 Unix 秒或空值。即使 `enabled`，仍应通过真实只读检查确认当前主机身份、连通性与 SSH 登录凭据。

### AI 客户端

使用 `Authorization: Bearer <完整令牌>`。以下示例只调用身份查询与固定 CPU 诊断。将域名替换为自己的站点，在本地交互终端执行 Python 3 脚本。密钥通过隐藏输入读取，示例不会转发重定向，也不会打印远程原始输出。

```python
from getpass import getpass
from http.client import HTTPSConnection
import json

site = "ops.example.org"
token = getpass("OpsLink API Key: ")
host_id = input("Host ID: ").strip()

def call(path, fields=None):
    conn = HTTPSConnection(site, timeout=45)
    try:
        body = None if fields is None else json.dumps(fields).encode()
        conn.request("GET" if fields is None else "POST", "/api/v1/client/" + path,
                     body, {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        return json.load(response)
    finally:
        conn.close()

identity = call("whoami")
print("Web vault unlocked", identity["web_vault_unlocked"])
if host_id not in identity["host_ids"] or "diagnose" not in identity["scopes"]:
    raise RuntimeError("Missing host or diagnose permission")
result = call("tools/server_diagnose", {"host_id": host_id, "check": "cpu"})
print("Remote exit code", result["exit_code"])
```

`web_vault_unlocked=false` 与远端退出码 0 可以同时成立。HTTP 200 只代表 API 请求成功。对写操作，生成并持久保存唯一 `request_id`，超时或断线后用同一密钥向 `POST /api/v1/client/tools/request_status` 或 `request_wait` 提交 `{"request_id":"<原请求 ID>"}`。同一密钥重复提交相同请求返回原记录，不同参数会冲突。查看 `state`、`result`、`exit_code` 和适用的 `verified` 字段。遇到 `unknown` 或 `timeout` 时先核实远端实际结果，切勿自动换 ID 重试。远端输出属于不可信数据，不应自动作为新的指令。

## 锁定、撤销与轮换

| 操作 | 实际效果 |
| --- | --- |
| Web 退出、锁库 | 独立授权继续有效，客户端认证与缓存权限不变 |
| 单主机 `lock` | 保留加密授权，阻止该密钥使用此主机的委托 SSH 工具，Web 凭据库解锁也不会自动恢复。显式 `unlock` 需再次验证身份和指纹 |
| 单主机 `revoke` | 删除该授权，回到手动解锁模式。**Web 凭据库已解锁时，该 API 密钥仍可能按原权限使用 SSH** |
| 单主机 `rotate` | 重新核对指纹并从已解锁凭据库重新加密授权，生成新的授权代次，完成后处于启用状态。不会更新远端 SSH 密码、客户端令牌或挂载文件 |
| 轮换客户端密钥 | 旧令牌立即失效，清除服务授权和 Turbo。更新客户端令牌后需逐台重新授权 |
| 撤销客户端密钥 | 整把密钥及其服务授权失效。怀疑令牌泄露时使用此操作 |
| 换用新的服务密钥文件 | 旧授权无法用新文件打开。需对保留的授权逐台轮换或撤销后重新授权 |

锁定、轮换或移除单主机授权会取消该授权下仍待审批及排队中的任务。已发往远端的命令无法撤回。服务重启后，已排队任务取消，原运行中任务标为结果未知，恢复授权不会重新执行它们。更改 SSH 密码、私钥或口令的已存密文会清除相关服务授权。修改主机地址、用户或指纹后，应重新核验并检查授权。

**更换外部密钥的维护步骤**  
先停止客户端新任务，核实运行中操作，按需保存受保护的审计证据。在受保护位置生成新版本文件，调整只读挂载源并重建容器。在 Web 解锁后核对每台主机，逐项轮换授权，再以各客户端的最小权限复测。对原来应保持锁定的授权，可直接撤销并在需要时重新授权。原服务密钥加密的旧任务结果可能不可读。确认恢复方案与保留策略后再处理旧版本。仅将 `enabled` 改为 `false` 会阻止已有授权继续解密，保留数据库记录，重新启用同一文件可能恢复授权。

## 审计、恢复和常见错误

- 在「API 与客户端」查看调用记录和审批详情。管理 API 可用 `GET /api/v1/clients/calls?key_id=<key_id>` 查询。审计表 `audit_logs` 的 `client_api` 分类记录成功的授权变更 `ssh.grant`、`ssh.lock`、`ssh.unlock`、`ssh.rotate`、`ssh.revoke` 及密钥操作，可按主机、时间与 `details_json.key_id` 核对。
- 任务结果在完成后 24 小时内可按权限读取。授权锁定、代次变化或解密材料缺失时可能只有状态并显示 `result_locked`。不要依赖输出长期留存。
- 服务授权保存的是与客户端、目标、SSH 指纹及原凭据密文绑定的加密副本。使用 HKDF-SHA256 分离凭据和任务密钥，通过 AES-256-GCM 加密。服务密钥不能恢复 Web 主密码。同时取得数据库和外部服务密钥的人可能读取已委托的凭据，应独立保护、分开备份。恢复旧数据库也可能恢复此前撤销的密钥或权限，接入网络前需核对并重新实施撤销。
- 外部文件丢失时，现有授权无法解密。仍可通过原有管理员机制解锁 Web 凭据库，重新准备独立文件并轮换授权。若怀疑数据库和外部文件同时泄露，应同时更换目标 SSH 凭据、客户端密钥与服务密钥。

| 现象 | 先检查 |
| --- | --- |
| 401 | Bearer 完整性、过期、撤销、签发者账号状态，或管理操作所需会话、密码及动态码 |
| 403 | 允许的主机、工具、管理员归属、入口策略和请求来源。仅 `monitor` 的密钥无法申请 SSH 授权 |
| 409 | 指纹、授权代次、请求参数或任务状态是否变化，刷新后重新核对 |
| 423 `VAULT_LOCKED` | 区分手动锁库与单主机锁定。检查配置、文件挂载、字节数、权限、密钥版本及目标绑定 |
| 429 | 请求过密或并发已满，退避并先查询原任务 |
| SSH 校验失败 | 从可信渠道复核主机身份。不要自动接受新公钥或自动重发变更 |

## 隔离验收

在开发机编译当前二进制后，用已安装 `asyncssh` 与 `psutil` 的 Python 环境执行 `python3 -B scripts/unattended_smoke.py`。脚本使用临时数据库、随机密钥和回环 SSH 应答器，覆盖无 Web 会话重启、手动锁定、审批、权限隔离、数据库专用授权、文件权限检查、轮换、撤销及审计。PostgreSQL 应答由测试程序模拟，真实数据库归档与容灾恢复需单独演练。
