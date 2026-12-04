# 自动更新发布签名与六资产流水线：本地验证

日期：2026-12-04

任务：task-25

状态：**VERIFIED WITH CAVEATS（最新稳定 supervisor 的 test-only 快照已通过；非生产发布）**

## 1. 实现边界

本轮仅涉及发布签名命令、发行构建、GitHub/Gitee Release 同步、对应 CI 与打包测试。未修改业务控制面、frp 源码、连接端同步协议或真实系统服务。

新增 `cmd/yunqiao-release-sign`：

- 从显式 `-key-file` 读取普通、非符号链接且权限恰为 `0600` 的 PKCS8 PEM Ed25519 私钥；不生成生产密钥。
- 接收 `-version`、`-release-seq`、`-commit`、`-dist`、`-key-file`、`-published-at`、`-expires-at` 和 `-rollback-safe`。
- `published-at` 默认当前 UTC 时间，`expires-at` 默认其后 30 天；core 强制有效期不超过 90 天。
- 严格 stable `vX.Y.Z`，禁止前导零；`release_seq` 为 `1..MaxInt64`；commit 为 40/64 位小写十六进制。
- 先验证六包、六行 `SHA256SUMS`、包内版本、角色 ELF/架构和必需入口，再签原始 JSON。
- 调用 `autoupdate.VerifyManifest` 对产物自验；签名是原始 64 字节 Ed25519 detached signature，不是 base64 文本。
- `update-manifest.json` 和 `update-manifest.sig` 默认以 `O_EXCL` 创建，不覆盖既有文件；第二份输出失败时清理本次新建的第一份。
- 标准输出只含版本、rollback 标志、43 字符 RawStdEncoding 公钥 base64、公钥 SHA256 fingerprint 和输出路径，不输出私钥。公钥输出不能被解释为 Release 自证信任或自动写入应用信任配置。

签名清单的六个资产均含 `name/role/os/arch/sha256/size/data_schema/rollback_safe`。DataSchema 固定来自 buildinfo：

- manager：`manager-m1-http-tcp-private-ledger-6`
- connector：`connector-local-state-syncmodel-1-credential-1`

### rollback_safe 是维护者断言

`-rollback-safe` 默认 `false`。只有维护者审阅过数据迁移、回滚兼容性和恢复证据后，才能显式传 `true`。工具不会因为 schema 字符串未变就推断安全；schema 不变本身不构成兼容证据。破坏性迁移必须更新 schema 并重新评估，不能继续标为可安全自动回滚。

`false` 仍允许生成签名产物，以便发布可下载但不可自动安装的版本；自动安装门禁由 supervisor 执行。CI 仅在 repository variable `YUNQIAO_ROLLBACK_SAFE=true` 时传出 true，其他已校验取值明确使用 false。

## 2. 包契约

- 四个 Linux tar.gz 保留唯一顶层 `yunqiao-{role}-linux-{arch}/`，由 core 安全剥离。
- 每个 Linux 包新增同平台、同构建身份的 `bin/yunqiao-supervisor`。
- 每个 Linux 包携带 `systemd/yunqiao-{role}-autoupdate.service`，来源为 `packaging/autoupdate/` 的对应模板。
- `update-manifest.json` 和 `.sig` 是外部 Release 资产，不能嵌入被签名的 tar；supervisor 验签后才把它们写入 release 目录。
- 两个 fnOS FPK 不携带 supervisor，也不声明支持该 Linux 自动更新器。
- FPK 外层 manifest 版本使用 Release tag 去掉 `v`，内层 `yunqiao-version` 保留完整 tag；六包共享同一版本。
- `SHA256SUMS` 始终只列六个安装包，不把 manifest 或 signature 加进六包计数。

正式构建将 `YUNQIAO_RELEASE_VERSION`、当前 HEAD commit 和 `YUNQIAO_RELEASE_SEQUENCE` 通过 `-X` 注入 manager、connector 与 supervisor。CI 额外要求 tag 的 commit 与 HEAD 相同。

本地非发布构建保留，但只能使用 `version=dev`、`release_seq=0`，并明确输出 unsigned/unpublishable 警告；严格签名器拒绝 dev 版本。

## 3. 发布与双源同步门禁

Release workflow 在任何发布前先要求：

- secret `YUNQIAO_RELEASE_SIGNING_KEY_PKCS8_PEM`；
- variable `YUNQIAO_RELEASE_SEQUENCE`；
- secret `GITEE_ACCESS_TOKEN`，缺失即失败，不再跳过 Gitee；
- 明确校验过的 `YUNQIAO_ROLLBACK_SAFE`；
- tag commit 与当前 HEAD 一致。

CI 中私钥写入独立临时 `0600` 文件并由 trap 清理，不 echo、不写构建日志。发布包含九项：六包、`SHA256SUMS`、原始 JSON manifest 和 raw64 签名。

同步脚本：

- 从本地签名 manifest 绑定 tag 和 commit，并在网络操作前复核六包大小、SHA256 与六行摘要。
- GitHub/Gitee 的 tag 必须解析到同一签名 commit；新建 Gitee Release 使用固定 commit，不使用浮动 `main`。
- 同名 Gitee 资产必须实际公开下载并核对大小、SHA256 和完整字节，匹配才幂等跳过；不匹配直接失败，不覆盖。
- 上传 POST 不进行可能重复副作用的盲目自动重试；失败后可通过已验证资产恢复续传流程。
- 最终分别回读两端九项资产并与本地一致。GitHub 公开资产下载不携带仓库 token；API token 不随重定向转发。
- FPK 即使随签名 manifest 分发，仍不冒充 fnOS 原生正式签名包。

## 4. 实际本地验证

所有测试均未监听端口、未访问真实服务、未访问网络。Go 使用项目缓存工具链，`GOTOOLCHAIN=local`、`GOPROXY=off`、`GOFLAGS=-mod=readonly`，构建缓存位于项目 `.cache` 或独立临时目录。

| 命令/范围 | 实际结果 |
|---|---|
| `go test -json ./cmd/yunqiao-release-sign -count=1` | exit 0；9 个顶层测试、28 个测试通过事件（含子测试） |
| `go test ./internal/autoupdate -count=1` | exit 0，`ok`；独立 core 不依赖签名 CLI |
| `go vet ./cmd/yunqiao-release-sign ./internal/autoupdate` | exit 0 |
| manager/connector/supervisor × linux amd64/arm64 离线交叉编译，注入 `v9.8.7`/HEAD/42 | 六个二进制均构建成功；仅编译，未执行 |
| `SKIP_BUILD=1 scripts/build_release.sh` | 11 项 source/mock 检查通过；真实构建组明确 SKIP |
| 其中 mock GitHub/Gitee 同步 | 九项幂等回读通过；同名错签名内容被拒绝，未发送 POST；公开下载未带 token |
| `sh -n scripts/setup-autoupdate.sh` + `python3 -B tests/autoupdate_install.py` | 14/14 通过，无 root/真实 systemctl/socket/网络 |
| 临时六资产 signed-metadata fixture + 六行 SHA256SUMS 检查 | 通过；raw64 长度、字段、角色、schema、大小与摘要一致 |
| PyYAML 解析 `ci.yml` 与 `release.yml` | 两个文件均解析通过 |
| 快照内真实 `scripts/build_release.sh` | exit 0；六个正式格式包均生成，8/8 real-artifact 检查通过 |
| 快照 `dist/SHA256SUMS` 独立 `sha256sum -c` | 六包全部 OK |
| 快照临时测试签名 + `--signed-artifacts-only` | exit 0；2/2 signed-artifact 检查通过 |
| OpenSSL 独立密码学验签 | `Signature Verified Successfully`，不是只检查签名长度 |
| 快照 amd64 manager/connector `--version` | 无服务启动；均返回 `v0.0.1`、快照 commit、序列 1 和对应 DataSchema |
| `git diff --check`（本任务范围） | exit 0 |

签名 fixtures 使用临时测试 Ed25519 key；未读取用户私钥，未生成或保存生产密钥。微型的 tar/FPK fixtures 只证明签名与预检逻辑，不冒充真实发行包。

### 4.1 独立快照真实六包补验

为不覆盖 live `dist/`，在 `.cache/review/release-final-snapshot/` 完成真实六包构建与签名验证。当前快照的 test-only 本地 commit 为 `eee3cc9db8288fed2475ec7024e4c70312a3970b`；版本 `v0.0.1`、序列 `1`、六资产 `rollback_safe=false` 均只用于测试，不是正式发版。

> **本次最终刷新：** 从 live HEAD `2655e2301105fe205b474ece2de3212b26a2f1b3` 替换快照的 `internal/updatesupervisor` 与 `cmd/yunqiao-supervisor`，包含 bootstrap 锚点修复；23 个相关源文件逐一 SHA256 匹配 live 输入，再创建上述新 commit。六包、8 项 artifact、六行 SHA、临时测试签名、2 项 signed 检查、OpenSSL 独立验签和 amd64 链接身份均在该 commit 上重跑通过。本文只把该 commit 作为当前快照证据，不沿用此前快照日志；它仍不是生产发布证据。

- amd64 输入采用已复核的 `dist/frp_0.72.0_linux_amd64.tar.gz.api`，在快照输入区恢复官方文件名，SHA256 为锁定的 `daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804`。另一个 `.cache/frp/` amd64 文件摘要不匹配，未采用或修改。
- arm64 输入采用 `.cache/frp/v0.72.0/frp_0.72.0_linux_arm64.tar.gz`，SHA256 为锁定的 `02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf`。
- 首次快照复制使用 tar 时受 `umask 077` 影响，fnOS hook 从 live 0755 变为 0700，artifact 断言正确失败。逐文件按 live `chmod --reference` 恢复后重跑通过；未放宽权限断言。
- 六包、版本一致性和摘要结果保存在快照 `dist/`；`SHA256SUMS` 六行均经独立 `sha256sum -c` 回读。
- 测试私钥只存在独立 `/tmp` 的 0700 临时目录，签名后已删除。快照仅保留 test-only 公钥用于复核，不作为生产 trust key。
- Go 签名 CLI 自验之外，还使用独立 OpenSSL 对原始 JSON 和 raw64 签名验证：

```sh
openssl pkeyutl -verify -pubin \
  -inkey .cache/review/release-final-snapshot/.cache/test-only-release-public.pem \
  -rawin \
  -in .cache/review/release-final-snapshot/dist/update-manifest.json \
  -sigfile .cache/review/release-final-snapshot/dist/update-manifest.sig
```

实际返回 `Signature Verified Successfully`。本次测试公钥 SHA256 fingerprint 为 `1eb5c28470ef93eda9fb9d7499b4dc379f77f53b491bad3aa1a0df7e970d7de7`，只用于定位这份测试证据。

九项测试资产均位于快照 `dist/`。复核日志位于快照 `.cache/`：`final-supervisor-source-sha256.txt`、`final-snapshot-commit.txt`、`final-live-source-head.txt`、`final-build.log`、`final-sha256-check.log`、`final-sign.log`、`final-signed-check.log`、`final-structure.log`、`final-linked-versions.jsonl` 和 `test-only-openssl-verify.txt`。

### 4.2 lead 独立复验

以下由 lead 独立执行并反馈，不冒充为本代理执行：

- 对 `eee3cc9db8288fed2475ec7024e4c70312a3970b` 核对 snapshot HEAD、23/23 Go 源、六资产 size/manifest SHA/SHA256SUMS、九个顶层文件、raw64 签名和 OpenSSL 验签，全部 PASS。
- 从两个 amd64 Linux 包分别解出 manager/connector 并运行 `--version`，均为 `eee3cc9…`、`v0.0.1`、序列 1 和正确 DataSchema，全部 PASS。
- live v3 全量结果：1723 个 test/subtest、22 个 package，8 个 test skip、3 个 package skip、0 fail。skip 保持明确记录，不计为通过。

## 5. 明确未执行

- **live `dist/` 正式重建与推广：not_run。** 真实六包已在独立 snapshot 构建并验证，但没有覆盖或替换 live 旧包；snapshot 的 test-only 版本、commit 和密钥不得作为正式发行版推广。
- **真实生产签名：not_run。** 未读取真实私钥，未生成生产 key，未留下生产签名产物。
- **GitHub/Gitee 实际发布与网络回读：not_run。** mock 结果不替代真实双端 Release 证据。
- **真实 Linux systemd、fnOS 安装/启动/升级：not_run。** 隔离 setup 和 hook 测试不替代真机。
- **本代理全量 `go test ./...`：not_run。** 本代理只运行与发布直接相关且无监听的包；lead 独立全量结果见 4.2，不能与本代理测试混算。

本代理未在 live 仓库 commit；仅隔离 snapshot 创建了上述 test-only 本地 commit。未上传、未发布、未启动或停止任何真实服务。
