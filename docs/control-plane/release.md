# 开发构建与发布门禁

开发构建使用 `3.4.0-dev` OCI 标签和源代码 Git SHA。程序仍显示 Cargo.toml 里的 3.4.0。两者与生产版应通过 revision 和镜像摘要区分。开发镜像仅供隔离演练。加载镜像不会运行或更新任何服务。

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
2. 仓库管理员配置 Docker Hub 凭据及必要的 Actions 和 GHCR 权限。使用新建的 v 版本标签触发发布工作流，禁止从失败任务手工提升。前端、Rust、浏览器和依赖扫描成功后，构建两个架构并分别扫描。
3. 核对两个索引的架构、SBOM、来源与 digest，使用 GitHub Actions OIDC 身份签名和验证。工作流检测既有版本与 SHA 标签冲突，只补充缺失标签。多仓库标签写入不具备跨服务原子性，遇到部分失败先核对两边的 digest 和签名，再决定是否补发。
4. 从工作流摘要保存源码 SHA、版本、各仓库 digest 及签名验证结果。部署固定到已验证的 digest。发生异常按[恢复手册](upgrade.md)恢复数据库、配置与旧镜像，先隔离出站操作。

本轮未创建版本标签，未向外部仓库写入内容。镜像文件的 SHA-256 校验和、本机 Docker image ID 和注册表 manifest digest 含义不同，不能互换。
