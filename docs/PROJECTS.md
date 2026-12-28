# 项目与部署

## 项目、环境和服务

「项目」管理应用及其环境。创建项目会建立默认环境，可增加测试或预发布环境。进入环境后，选择「添加服务」并配置来源、分支、主机和部署方式，或者在「数据库」中[创建 PostgreSQL 19](POSTGRES_SERVICE.md)。不同环境中的同一仓库使用独立的 Compose 项目名。若 Compose 自行指定容器名称、固定端口或外部卷，仍需排查跨环境冲突。

[集成 → GitHub](control-plane/github.md) 管理仓库授权。「Git 来源」提供快速发布。已有快速发布可以关联环境并保存为服务。「发布历史」展示已确认执行的记录。未确认的预览只在原会话短时有效，重启后需重新预览。旧记录不自动归属到新服务。「密钥库」保留手动凭据和既有授权。

隔离演示界面可查看[项目环境](screenshots/2.4.0/project-services.png)、[移动端服务](screenshots/2.4.0/project-services-mobile.png)、[连接向导](screenshots/2.4.0/github-create.png)、[仓库选择](screenshots/2.4.0/github-repos.png)及[项目数据库](screenshots/2.4.0/project-db.png)。

## 使用 GitHub App 连接仓库

[GitHub 账号登录](AUTHENTICATION.md)只验证 OpsLink 身份。`[github]` 是登录专用的 OAuth App，回调路径为 `/api/v1/auth/sso/github/callback`。登录、绑定或切换登录账号不会建立项目来源，也不会更改部署授权。只有解锁凭据库的管理员可以连接项目来源，所有已解锁的管理员共享这些来源。

### 创建并连接

1. 在 `opslink.toml` 的 `[server]` 设置 `public_url = "https://ops.example.org"`。请改成浏览器实际使用的 HTTPS 站点地址，修改配置后重启服务。
2. 进入「集成 → GitHub」的 GitHub App 设置，选择个人账号或组织，点击「创建 GitHub App」。**部署组织仓库时先选「组织」，输入拥有仓库的 GitHub 组织名**，由组织所有者或获授权的应用管理员完成操作。[私有 GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private) 仅能安装在创建它的账号或组织上。个人私有应用无法安装到组织。浏览器将跳转到 GitHub 确认创建私有应用，默认只读 Contents 和 Metadata，不订阅 Webhook。完成后 OpsLink 通过 [GitHub App Manifest](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest) 换取应用凭据并加密保存在凭据库。注册回调路径为 `/api/v1/projects/github/manifest/callback`，有效期 10 分钟。
3. 点击「安装 GitHub App」，在 GitHub 选择安装账号及需要部署的仓库。如需组织批准，请等批准生效后再继续。安装完成后返回 OpsLink。
4. 点击「授权并获取安装列表」，选择有权访问该安装的 GitHub 账号。浏览器回调路径为 `/api/v1/projects/github/callback`。完成后返回原站点，选中对应账号或组织的安装实例，点击「连接」。授权和选择步骤各有 5 分钟有效期，需在发起时的同一浏览器会话完成。同一会话再次发起授权会替代之前的请求，旧标签页的回调无法覆盖新请求。
5. 在「仓库来源」点击「选择仓库」。可搜索已加载的仓库或加载更多，每页最多 50 条。选择仓库后可选分支，也可使用标签或指定提交。公开仓库允许直接填写仓库地址。无需连接 GitHub 登录身份。

项目授权使用随机状态和 S256 PKCE。服务端仅用 GitHub 用户令牌查询[当前用户可访问的应用安装](https://docs.github.com/en/rest/apps/installations#list-app-installations-accessible-to-the-user-access-token)，随后丢弃用户令牌和刷新令牌。只允许选择该会话、该应用刚刚查到且未暂停的安装。部署权限范围取决于 GitHub App 安装时选中的仓库，确认连接前请核对授权范围。

项目来源只保存加密的安装引用。列出仓库、读取分支和下载私有源码时，服务端使用[只读安装令牌](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app)，在内存中加密缓存最多 10 分钟。在 GitHub 更改授权范围后，可在密钥库执行「验证」刷新缓存。重新连接同一个安装会更新版本，原发布计划需重新预览。

### 手动配置独立 GitHub App

已有 GitHub App 的部署者可直接在同一份 `opslink.toml` 配置下列字段，跳过创建步骤。文件配置优先于凭据库中的应用。只允许服务用户读取此文件，不要将其提交到版本库。App ID 为纯数字，`slug` 是 `https://github.com/apps/<slug>` 中的名称，Client ID 与登录 OAuth App 必须不同。

```toml
[github_app]
app_id = 12345
slug = "my-opslink-deploy"
client_id = "替换为项目 GitHub App 的 Client ID"
client_secret = "替换为该应用的 Client Secret"
private_key = """-----BEGIN RSA PRIVATE KEY-----
替换为完整 GitHub App 私钥
-----END RSA PRIVATE KEY-----"""
```

在 GitHub App 的 Callback URL 填写 `https://ops.example.org/api/v1/projects/github/callback`，替换为实际域名，授予仓库 Contents、Metadata 和 Checks 读取权限。无需配置安装后跳转或自动授权。重启 OpsLink 后执行安装及关联步骤。

### 仓库列表为空或认证失败

- **能登录 OpsLink 但没有仓库**。先确认「仓库来源」中已有安装实例或 GitHub 令牌。仅创建应用仍需安装及关联。
- **安装列表为空**。检查当前 GitHub 账号、应用所属用户或组织，以及[安装状态和范围](https://github.com/settings/installations)。确认组织已批准、应用未暂停且已包含目标仓库，重新授权并选择正确账号。
- **出现回调地址不匹配**。对照登录、项目授权、注册的三个回调路径，逐项检查站点协议、域名和端口。请勿共用登录客户端。
- **验证通过但无法拉取**。检查 Contents 读取权限、目标仓库、分支和组织策略。空仓库需要先推送一次提交。遇到请求配额耗尽，请等待 GitHub 配额恢复。
- **旧版本升级**。现有手动令牌和旧版 OAuth 来源仍可使用。旧授权失效时，新建独立 App 来源并调整使用它的服务，再移除旧连接。移除仅删除本地连接，撤销上游权限请在 GitHub 管理应用安装。撤销曾与登录共享的旧 OAuth 授权可能要求下次登录时重新授权。

## 访问权限与令牌

仅已解锁的管理员可以管理这套共享凭据和发布记录。服务令牌与登录账号、SSO 的 OAuth 应用凭据独立存储。

- 在「集成 → GitHub」添加 GitHub 个人令牌。已有 Cloudflare 用户 API Token 由项目密钥库管理。使用不会泄露令牌的名称。建议对目标仓库使用仅含 Contents 和 Checks 读取权限的细粒度 GitHub 令牌，见 [GitHub 仓库归档接口](https://docs.github.com/en/rest/repos/contents#download-a-repository-archive-tar)。
- 明文只在输入时可见。保存时使用 OpsLink 凭据库加密，密钥 ID 和服务商作为加密附加数据。页面不提供导出或回显。已解锁管理员可使用保存的 GitHub 密钥拉取其授权范围内的仓库。
- 「验证」会向服务商发起一次只读请求。GitHub App 查询可访问仓库，手动令牌和旧 OAuth 来源使用[当前用户接口](https://docs.github.com/en/rest/users/users#get-the-authenticated-user)，仓库权限在预览阶段另行验证。Cloudflare 使用[用户令牌状态接口](https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/)，不修改 DNS。这里支持用户 API Token，未接入 Global API Key 或账户级令牌。
- 在上游生成新令牌后执行「轮换」，验证成功后去服务商撤销旧令牌。「移除」只删除本机数据库中的密文。历史备份可能仍含旧密文，撤销以服务商为准。

## 从 GitHub 发布

3.7.0 的 Compose 部署需同一提交的 CI 与安全检查均成功，镜像使用不可变摘要，禁止现场构建。执行前复核旧配置和所需镜像，服务集未变化且旧版仍可验证时会在启动失败后尝试恢复。无健康检查只能判定容器是否运行。预先备份数据卷，配置恢复不会撤销数据写入。详见[部署条件](control-plane/github.md#事件和部署)。

1. 先在终端确认目标服务器的 SSH 指纹。远端需要 Linux、GNU tar、gzip、awk、flock 等基础工具。Compose 模式还需要 Docker Compose v2 及启动服务的权限。OpsLink 需要通过 HTTPS 访问 `api.github.com` 和 `codeload.github.com`。
2. 选定项目和环境，保存服务或直接发布。选择已连接的仓库，也可手动输入 `owner/repo` 或仓库地址，选择公开访问或已有密钥。指定分支、标签或完整提交 SHA，选择目标主机与操作。选择「仅拉取」只解压源码。选择「Compose 部署」时还需要填写仓库内的 YAML 相对路径。
3. 预览会调用 [GitHub 提交接口](https://docs.github.com/en/rest/commits/commits#get-a-commit)，固定完整 SHA。检查提交、SSH 指纹、目标目录、Compose 清单与 Dockerfile 后，输入完整仓库名确认。计划与管理员会话、主机信息、指纹、密钥版本绑定，10 分钟内可确认一次。
4. 后台下载该提交的归档，只通过 SSH 标准输入传输文件。服务端不会把 GitHub 令牌或签名下载 URL 放入 SSH 命令。未配置仓库凭据注入，目标主机若需私有镜像，需提前配置镜像拉取权限。
5. 每次发布使用独立的 `~/.opslink/projects/<项目>/<发布 ID>` 目录，防止覆盖旧版本。Compose 按主机、仓库、清单路径生成稳定项目名。已保存服务的项目名还包含服务标识的哈希，同一主机上不同环境的服务互不覆盖。首次从临时发布切换至已保存服务会建立新的 Compose 项目，请先检查端口和卷。配置校验完成后执行 [Compose up](https://docs.docker.com/reference/cli/docker/compose/up/) 并等待启动，未定义健康检查的服务仅能确认运行状态。
6. 历史列表保留最近 100 条和待核实记录。页面切换不影响已提交的任务。可打开 Compose 管理、重新解析原分支或复用某个提交，后两项都需重新确认。SSH 超时、服务中断或部署可能部分执行时，先检查服务和主机，再标记已核实，系统不会自动重发。

仅对受信任的代码执行 Compose 部署。构建或启动仓库代码可能获得目标 Docker 主机上的高权限。配置校验不能判定仓库是否可信。相对路径挂载和本地 `.env` 随发布目录改变，跨版本数据应使用命名卷或独立受控路径。旧目录不会自动删除。复用旧提交不会回退持久数据或保证未锁定的外部镜像版本。

当前只支持 GitHub.com 归档，限制压缩包 32 MiB、展开的 tar 流 256 MiB、文件条目 2 万个、Compose 文件 256 KiB。拒绝软硬链接、特殊文件、路径穿越和含 `.gitmodules` 的子模块工程，不执行 git clone 或递归子模块更新。源码只包含该提交的快照。

## 验收

- `cargo test --offline --lib api::projects::` 核对安装选择与会话隔离、令牌缓存、密文、轮换、锁库、来源校验、服务隔离、确认绑定和中断恢复。安装 OpenSSL 后加上 `-- --include-ignored` 可用临时密钥验证 GitHub App JWT 签名。
- `cd web && npx playwright test tests/projects.spec.ts` 使用临时 `opslink.toml` 与独立数据库验证授权请求、取消与重放、锁库限制，模拟授权后的仓库列表与发布响应，检查搜索分页、默认分支、密钥管理、方案确认、页面切换、轮询及历史。真实 GitHub 授权和私有仓库访问需由部署者配置应用并完成同意。
- `python3 -I -B scripts/projects_smoke.py` 使用 Docker Desktop 本地缓存的 `debian:bookworm-slim` 离线验证解包与错误处理。真实 Compose CLI 解析本地测试清单，使用不存在的 Docker 套接字。启动步骤由隔离的命令记录器验证，不启动仓库负载。
- 为上述脚本增加 `--public` 时，需安装 asyncssh 并准备调试二进制。通过无令牌 GitHub 公开仓库、临时 SSH 服务和无网络临时容器验证真实下载、传输和解包。测试不读生产账号或主机。
- 增加 `--compose` 时，额外使用本地缓存的 Debian 镜像，在两个临时目录依次启动及替换内置无网络测试服务。验证健康状态和容器更换后清理。只运行脚本中固定的测试清单。
