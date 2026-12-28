# 开发构建与发布门禁

提交 2df06b2 的开发构建使用 `3.4.0-dev` OCI 标签和源代码 Git SHA。程序仍显示 Cargo.toml 里的 3.4.0。两者与生产版应通过 revision 和镜像摘要区分。开发镜像仅供隔离演练。加载镜像不会运行或更新任何服务。

```sh
sha256sum -c SHA256SUMS
docker load --input opslink-control-2df06b2-amd64.tar.gz
docker image inspect opslink:control-2df06b2 \
  --format '{{.Architecture}} {{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}'
```

如需从源码复现，选定相同提交并使用干净工作目录。以下命令仅写本机 Docker 和本地清单。若构建网络依赖内部证书，应通过 BuildKit 临时挂载受信 CA，并在 npm 和 Cargo 下载阶段指向它。不要关闭 TLS 校验或向最终镜像复制临时 CA。

```sh
docker build --build-arg VCS_REF="$(git rev-parse HEAD)" --build-arg VERSION=3.4.0-dev \
  --tag "opslink:control-$(git rev-parse --short HEAD)" .
cargo fetch --locked
python3 scripts/rust_sbom.py > opslink-rust.cdx.json
(cd web && npm sbom --package-lock-only --omit=dev --sbom-format=cyclonedx) > opslink-web.cdx.json
(cd web && npm audit --omit=dev)
```

Rust 清单覆盖 x86_64 Linux 的 Cargo 编译依赖，包括构建辅助依赖，排除只用于开发的边。哈希来自 Cargo.lock。前端清单读取 npm 锁文件的非开发依赖，可包含平台可选包。它们不能证明所有包均被编入程序，也不涵盖基础镜像中的系统库。发布时还需对最终镜像扫描和生成证明。基础镜像和工具链仍存在浮动引用，本轮未验证逐字节可复现。

## 正式发布

1. 先在隔离环境演练数据迁移和回滚。确定新版本，同时更新 Rust、前端清单和锁文件。验证源码在 main 的提交历史中。保护版本和 sha- 标签，在两个镜像库为这些标签启用不可变策略。允许发布工作流更新 latest，限制其他写入者。
2. 仓库管理员在 [Actions Secrets](https://github.com/utoptop/opslink/settings/secrets/actions) 中配置 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`，前者为 Docker Hub 登录用户名，后者为同一账户创建的 Read & Write 访问令牌。该用户必须对 utoptop/opslink 有写权限。启用必要的 Actions、OIDC 和 GHCR 权限。使用新建的 v 版本标签触发发布工作流，禁止从失败任务手工提升。前端、Rust、浏览器和依赖扫描成功后，构建两个架构并分别扫描。
3. 工作流检查两个平台的 SBOM 和来源证明，用 GitHub Actions OIDC 身份签名并验证 GHCR 索引，再发布版本与提交 SHA 标签。Docker Hub 同步步骤先复核 GHCR 签名和两个标签，再按摘要复制完整索引，验证摘要一致、独立签名和验证后才创建正式标签。已有版本和提交 SHA 标签若指向不同摘要则拒绝覆盖。
4. 每个镜像库通过验签及固定标签核对后，正式稳定版将该库的 `latest` 指向相同的双架构索引，写入后再读回核验。预发布版本跳过此步骤。若当前 `latest` 更新，则保留较新版本。若当前两个平台的版本标签不一致、无法核实或同版本摘要冲突，工作流停止并报告错误。两个仓库的写入不具备原子性。如果只有 Docker Hub 同步失败，GHCR 版本仍然可用。修复仓库权限或登录凭据后，在原 Actions 运行中选择 Re-run failed jobs。不要重新构建镜像或移动版本标签。
5. 从工作流摘要保存源码 SHA、版本、各仓库 digest 及签名验证结果。部署固定到已验证的 digest。发生异常按[恢复手册](upgrade.md)恢复数据库、配置与旧镜像，先隔离出站操作。

镜像文件的 SHA-256 校验和、本机 Docker image ID 和注册表 manifest digest 含义不同，不能互换。

## 为已签名的稳定版同步标签

在 [Build and publish signed release](https://github.com/utoptop/opslink/actions/workflows/docker-publish.yml) 选择 Run workflow，选择 main，填写版本号，例如 `3.8.0`。也可以使用 GitHub CLI。

```sh
gh workflow run docker-publish.yml --repo utoptop/opslink --ref main -f version=3.8.0
```

此操作只接受 main 历史中的已有稳定版 Git 标签。工作流检查 GHCR 的版本与提交标签、原发布标签的 Cosign 身份、两个平台的源码和版本，以及 SBOM 和溯源证明。通过后才更新 GHCR 的 latest，再将同一摘要复制、签名并发布到 Docker Hub。同步过程不编译程序，不移动 Git 标签。自动发布的签名身份以 `@refs/tags/v<版本>` 结尾，手工补发的 Docker Hub 签名以 `@refs/heads/main` 结尾。GHCR 始终要求原发布标签的签名。

```sh
for image in ghcr.io/utoptop/opslink docker.io/utoptop/opslink; do
  docker buildx imagetools inspect "$image:3.8.0"
  docker buildx imagetools inspect "$image:latest"
done
```

生产部署应使用已验证的索引摘要。latest 会随新稳定版变化。
