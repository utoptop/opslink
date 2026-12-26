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

1. 先在隔离环境演练数据迁移和回滚。确定新版本，同时更新 Rust、前端清单和锁文件。验证源码在 main 的提交历史中。保护版本标签并在两个镜像库启用不可变标签策略，限制其他写入者。
2. 仓库管理员在 Actions Secrets 中配置 DOCKERHUB_USERNAME 和 DOCKERHUB_TOKEN，确保对 utoptop/opslink 有写权限，并启用必要的 Actions、OIDC 和 GHCR 权限。使用新建的 v 版本标签触发发布工作流，禁止从失败任务手工提升。前端、Rust、浏览器和依赖扫描成功后，构建两个架构并分别扫描。
3. 工作流检查两个平台的 SBOM 和来源证明，用 GitHub Actions OIDC 身份签名并验证 GHCR 索引，再发布版本与提交 SHA 标签。Docker Hub 同步步骤先复核 GHCR 签名和两个标签，再按摘要复制完整索引，验证摘要一致、独立签名和验证后才创建正式标签。任一仓库发现已存在且指向不同摘要的标签时拒绝覆盖。工作流不更新 latest。
4. 两个仓库的写入不具备原子性。如果只有 Docker Hub 同步失败，GHCR 版本仍然可用。修复仓库权限或登录凭据后，在原 Actions 运行中选择 Re-run failed jobs。不要重新构建镜像或移动版本标签。
5. 从工作流摘要保存源码 SHA、版本、各仓库 digest 及签名验证结果。部署固定到已验证的 digest。发生异常按[恢复手册](upgrade.md)恢复数据库、配置与旧镜像，先隔离出站操作。

镜像文件的 SHA-256 校验和、本机 Docker image ID 和注册表 manifest digest 含义不同，不能互换。
