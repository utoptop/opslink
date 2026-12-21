# OpsLink 登录与双重验证

## 部署配置

使用部署目录的 `opslink.toml`。在现有小节中编辑以下字段，避免重复声明。文件以只读方式挂载到 `/etc/opslink/opslink.toml`，修改后重建容器。配置密钥仅限服务账号读取。应用参数必须成对配置，启用任何 OAuth 服务都需要站点根地址。

```toml
[server]
public_url = "https://ops.example.org"

[auth]
secure_cookie = true
session_ttl_secs = 86400
vault_idle_secs = 1800
login_cache_secs = 1800
require_totp = false
# 可选。独立生成 32 字节随机密钥，使用 64 个十六进制字符。
# sso_key = ""

[google]
client_id = ""
client_secret = ""

[github]
client_id = ""
client_secret = ""
```

- `server.public_url` 只填写站点根地址，不含路径、查询、用户信息或片段。本地开发允许 HTTP 回环地址。代理需保留回调请求的查询参数，建议访问日志仅记录路径。
- Google 使用 Web 应用类型的 OAuth 2.0 客户端。将 `https://ops.example.org/api/v1/auth/sso/google/callback` 加入授权重定向 URI。登录使用 `openid`，服务端校验 RSA 签名、签发方、受众、时效和单次 nonce。参见 [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)。
- `[github]` 仅用于登录和绑定身份。在 GitHub OAuth App 中将 Authorization callback URL 配置为 `https://ops.example.org/api/v1/auth/sso/github/callback`，域名替换为实际的 `server.public_url`。OpsLink 只申请 `read:user`，获取 [GitHub 用户标识](https://docs.github.com/en/rest/users/users#get-the-authenticated-user) 后丢弃令牌。授权结果若包含额外范围，登录会被拒绝。登录不会创建项目连接，解绑登录也不会切断项目授权。
- 项目仓库使用[独立的 GitHub App 授权](PROJECTS.md)。升级后请检查原 OAuth 应用在 GitHub 的授权范围。如果曾经使用同一个 OAuth App 授予仓库权限，请先迁移依赖原授权的部署，再在 GitHub 中撤销原授权并重新登录。
- [GitHub](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) 和 [Google](https://developers.google.com/identity/openid-connect/openid-connect) 每次发起登录或绑定均请求 `prompt=select_account`。未绑定、取消或失效会返回登录页，选择「切换 GitHub 账号」或「切换 Google 账号」会开启全新验证。也可以使用本地账号密码登录。绑定冲突须切换到原账号解除绑定，系统不会覆盖身份归属。
- 留空一组应用参数即可隐藏对应登录入口。修改部署配置后重建 OpsLink 容器即可。若已开启 Cloudflare Access，回调也必须经过 Access。Turnstile 在发起登录时验证。
- 代理和浏览器时钟应与服务器同步。没有第三方凭据时可继续使用本地账号密码。

## 启动时提示 `OAuth requires server.public_url`

已填写 OAuth 应用参数时，必须在原有 `[server]` 下设置 `public_url`。例如浏览器访问 `https://ops.example.org` 时就填这个根地址。不要填写回调路径、内部监听地址或示例注释。修改前先备份，保留原有配置和密钥。

在部署目录先使用只读临时容器校验宿主机上的新文件。校验通过后重建服务，使单文件挂载读取最新版本。将示例中的服务名替换为实际 Compose 服务名。

```sh
docker compose run --rm --no-deps opslink --config /etc/opslink/opslink.toml --check-config
docker compose up -d --no-deps --force-recreate opslink
```

## 分步登录

- 已绑定 Google OIDC 或 GitHub 时，从登录页或锁定页选择对应账号。验证成功后，未启用动态码的用户直接进入工作区。已启用时只输入六位动态码，验证通过再创建会话。管理员同时解锁凭据库，其他成员进入原有角色对应的工作区。
- 本地登录使用账号 ID 和密码。已绑定验证器的用户进入独立动态码页。未知账号与密码错误返回同一提示。新装首次创建管理员、旧版迁移、管理员恢复使用各自流程。

动态码挑战有效期三分钟，刷新可恢复，取消即作废。第一步不会提前创建已登录会话或解锁凭据库。第二步只提交六位动态码。服务重启会终止待完成的本地密码挑战。可重新选择已绑定的服务商，或重新输入账号密码。

## 绑定与解绑

1. 先用已有账号登录。管理员进入「账号与安全 → 登录与恢复 → 登录方式」，只读成员和审批员在值班界面操作自己的登录方式。
2. 绑定身份验证器时，用手机扫描二维码，输入当前账号密码和新设备的六位动态码。更换设备还需原动态码。动态码每 30 秒更新，请避免重复使用同一验证码。
3. 解绑身份验证器需要当前密码和有效的动态码。`auth.require_totp = true` 时不能解绑，仍可更换。首次强制启用前应先完成成员绑定并离线保存管理员恢复码。
4. 点击 Google 或 GitHub 的「绑定」，验证本地密码及已有动态码，再前往服务商授权。一个外部身份仅能关联一个本地账号，每个账号最多绑定一个 Google 身份和一个 GitHub 身份。服务端使用稳定 ID 的摘要，不按邮箱、名称或登录名自动注册与合并用户。
5. 通过已绑定的服务登录时，已有双重验证仍须通过。OAuth 授权请求使用 S256 PKCE、一次性状态和五分钟浏览器凭据。验证后的动态码挑战三分钟有效，失败后请重新发起登录。账号登录和绑定流程不保存访问令牌。项目授权的凭据由加密库另行管理。
6. 解绑外部服务需要当前密码和已有动态码。更换 TOTP 或解绑会注销本账号的所有会话。使用管理员恢复码、由管理员重置成员密码或重置成员验证器后，原有 SSO 关联撤销，需重新绑定。

## 登录缓存与加密库

登录页勾选「在此设备保持登录」后，浏览器保存带 `HttpOnly`、`SameSite=Lax` 的限时 Cookie，HTTPS 部署自动使用 `Secure`。服务器只存储会话令牌摘要。`auth.login_cache_secs` 默认为 1800 秒，支持 60 至 86400 秒，设为 0 关闭跨浏览器重启保留。取消勾选后使用浏览器会话 Cookie。有关生命周期参见 [MDN Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)。

只有页面实际交互会续期，轮询不会续期。会话寿命仍受 `auth.session_ttl_secs` 限制。手动锁库会取消当前会话的持久化，保留只读监控入口。退出会删除服务器会话。短时登录、第三方授权和密码输入不会保存在前端本地存储中。

锁定后，管理员可以继续查看只读监控，也可选择 Google 或 GitHub 重新授权。主动开始单点登录会注销当前锁定会话。旧会话不会因另一次解锁而恢复权限。外部登录不会触发仓库授权。

## 单点登录解锁与 2.4 升级

2.5 为每个已验证的管理员绑定保存独立的加密封装，分别关联本地账号、服务商和外部主体。凭据库仍使用原数据密钥，只有外部身份、可用绑定、本地角色及动态码（如已开启）均通过检查后，才会给新会话发放解锁权限。仅持有旧登录 Cookie 的浏览器不能恢复锁定的凭据库。解绑会删除对应封装，管理员恢复会清除全部个人登录绑定。

**从 2.4 迁移**时旧绑定没有可解锁的封装。首次成功使用本地管理员密码和必要的动态码登录后，OpsLink 自动补齐该账号原有绑定，无需解绑重绑。已有有效解锁权限的会话可以通过正常页面交互触发补齐。旧绑定尚未迁移时，单点登录会提示完成一次本地登录。新绑定在验证和授权时直接创建封装。

- 推荐在首次授权前通过 `[auth].sso_key` 提供一个专用随机密钥。配置中只填 64 位十六进制值，避免与备份、监控或 OAuth 应用密钥共用。配置和数据库分开保管。
- 未配置时，在首次需要封装时创建 `data_dir/sso.key`，默认容器路径为 `/data/sso.key`，权限 `0600`。自动生成模式下，该文件与数据库同目录。完整数据目录副本包含解密所需材料，请为备份加密并限制访问。保护好 `service.key`，它还用于独立的动态码与监控凭据。
- 切换存储、重建目录或恢复备份时需要匹配的单点登录密钥。仅恢复数据库不能恢复所有解锁方式。已有封装时不会因文件丢失自动生成新密钥。密钥不可用时保留本地密码入口，可恢复匹配密钥，或使用本地密码登录后逐一解除旧绑定、修复部署密钥并重新绑定。请保留离线管理员恢复码。
- 需要轮换密钥时，先验证本地密码和恢复码可用性，再解除全部单点登录绑定，更新专用配置后重启并重新绑定。请勿在聊天、日志或截图中暴露该密钥。

## 接口与验收

以下接口使用 `/api/v1` 前缀，申请或管理登录方式时使用同源请求。配置和结果中均不返回第三方密钥。

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/auth/status` | 查看已启用的服务、缓存时长和是否需要完成单点登录动态码 |
| POST | `/auth/login/start` | 校验用户名和密码，`login_pending` 指示是否进入单独的动态码页 |
| POST | `/auth/login/verify`、`/auth/login/cancel` | 提交动态码完成登录，或撤销本次验证 |
| POST | `/auth/login`、`/auth/setup` | `remember` 控制浏览器持久化 |
| POST | `/auth/activity` | 更新有效会话缓存，管理员须处于解锁状态 |
| GET | `/auth/methods` | 查询当前用户的验证器和绑定状态 |
| POST | `/auth/methods` | `totp.bind`、`totp.unbind`、`google.unbind`、`github.unbind` |
| POST | `/auth/sso/{provider}/start` | `bind=true` 启动当前账号绑定，其余情况进入登录流程 |
| GET | `/auth/sso/{provider}/callback` | 接收服务商回调并清除临时流程凭据 |
| POST | `/auth/sso/verify`、`/auth/sso/cancel` | 完成或取消单次动态码挑战 |

单元测试使用临时数据库，浏览器回归使用占位客户端 ID、隔离数据卷和本机回环地址。真实 Google、GitHub 同意页面及回调需要部署者配置实际应用后验证。

