# 云桥 / Yunqiao

云桥是一个面向 NAS 与自托管用户的远程访问管理项目，采用 **官方 frp 二进制 + 自研控制面 + Server Manage Plugin**，不 fork frp。

## 已实现

- Linux 管理中心与 Linux / fnOS 连接端，分别构建和分发。
- 每设备独立 frps 进程、端口、凭据和生命周期。
- HTTP 通道创建、编辑、删除、启停和多公网端口映射。
- 配置版本、实际生效状态、原子应用、失败恢复和撤销隔离。
- 五段状态监测；没有独立外部探测时，公网段保持 `unverified`。
- SQLite 在线备份、SHA256 校验、恢复和本地解绑备份。
- 首次网页设置管理员密码和管理中心地址，后续密码登录。
- 中文自定义 404 页面，使用官方 `custom404Page`。
- Linux amd64/arm64 与 fnOS amd64/arm64 安装包。

M1 的历史范围是 HTTP 通道。后续 TCP、Windows 和其他能力的实现状态以[验收追踪表](docs/planning/13-覆盖与验收追踪表.md)为准，代码存在不等于完整验收或已发布。

## 后续开发规划

已确认的长期范围覆盖应用访问、P2P/虚拟组网、桌面协助、文件与数据、设备操作、成员协作、全平台、多中转与自动化。开发入口为[长期路线与执行索引](docs/planning/00-长期路线与执行索引.md)，包含逐版本功能规格、对标来源、依赖、接口和验收追踪。规划中的后续能力按各项验收证据确认完成。多角色规划、开发分派和独立验收使用[多角色协作任务说明](docs/planning/14-多角色协作任务说明.md)。

## 签名自动更新

Linux 管理中心/连接端的 amd64、arm64 四种安装包提供**显式 opt-in** 的签名自动更新接入；默认不启用，也不再提供远程脚本管道一键安装或重复运行即覆盖更新的命令。

首次启用需要独立受信的 supervisor、管理员已核对的 Ed25519 公钥，以及同一 Release 的安装包、签名 manifest 和 detached signature。初始化与启动分开执行，使用全新 Root 和外置 DataDir；旧服务仍在运行时初始化会失败，脚本不会自动停止旧服务。

部署、权限边界和旧数据人工迁移流程见[签名自动更新文档](docs/deployment/automatic-updates.md)。当前接入代码和模板不代表签名 Release 已在 Gitee/GitHub 双源发布或真实升级已验收；fnOS 不在此自动更新路径。旧 `scripts/install-manager.sh` 仅保留安全提示并非零退出。

## 手动下载

见 [GitHub Releases](https://github.com/qq85423296/yunqiao/releases)：

| 安装物 | 平台 |
| --- | --- |
| `yunqiao-manager-linux-amd64.tar.gz` | Linux x86_64 管理中心 |
| `yunqiao-manager-linux-arm64.tar.gz` | Linux ARM64 管理中心 |
| `yunqiao-connector-linux-amd64.tar.gz` | Linux x86_64 连接端 |
| `yunqiao-connector-linux-arm64.tar.gz` | Linux ARM64 连接端 |
| `yunqiao-connector-fnos-amd64.fpk` | fnOS x86_64 连接端 |
| `yunqiao-connector-fnos-arm64.fpk` | fnOS ARM64 连接端 |

未签名 FPK 标记为社区测试包，不冒充正式签名发行版。

## 宝塔部署

不需要使用“添加 Go 项目”表单。上传并解压管理中心包后，在宝塔终端执行：

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./start.sh
```

后台运行：

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
nohup ./start.sh > start.log 2>&1 &
```

详见 [简单安装手册](docs/deployment/quickstart.md)。

## 连接端

在管理中心生成一次性接入材料，到连接端“一键导入”。连接端只展示管理地址、连接状态、本地目标、映射后的公网地址和状态，不编辑通道。

编辑管理连接需要新的接入材料；本地解绑会停止同步与 frpc，并保留本地备份，但不会冒充管理中心撤销设备。

## 构建与验证

```sh
go vet ./...
go test ./...
node --check web/manager/app.js
node --check web/connector/app.js
sh -n packaging/start.sh
sh -n packaging/stop.sh
```

发行构建必须显式绑定不可变版本标签、全局单调递增序列和真实提交；以下版本与序列是占位示例，不能直接当作已发布版本：

```sh
export GO_BIN=/path/to/go
export FRP_AMD64_ARCHIVE=/absolute/path/frp_0.72.0_linux_amd64.tar.gz
export FRP_ARM64_ARCHIVE=/absolute/path/frp_0.72.0_linux_arm64.tar.gz
export YUNQIAO_RELEASE_VERSION=vX.Y.Z
export YUNQIAO_RELEASE_SEQUENCE=1  # 示例：替换为未使用过的单调递增序列
export YUNQIAO_RELEASE_COMMIT="$(git rev-parse HEAD)"
scripts/build_release.sh
python3 tests/package_release.py
```

签名是发布负责人的独立显式步骤，私钥必须为本地 `0600` PKCS8 Ed25519 文件：

```sh
export YUNQIAO_ROLLBACK_SAFE=false  # 仅在人工确认数据兼容和可回滚后改为 true
go run ./cmd/yunqiao-release-sign \
  -version "$YUNQIAO_RELEASE_VERSION" \
  -release-seq "$YUNQIAO_RELEASE_SEQUENCE" \
  -commit "$YUNQIAO_RELEASE_COMMIT" \
  -dist dist \
  -key-file /absolute/path/reviewed-ed25519-pkcs8-0600.pem \
  -rollback-safe="$YUNQIAO_ROLLBACK_SAFE"
python3 tests/package_release.py --signed-artifacts-only
```

`-rollback-safe` 是维护者对数据兼容与回滚安全的人工断言，签名 CLI 不能自动证明该事实；未核实时必须保持 `false`。构建、签名和结构检查都不等于发布完成，Gitee/GitHub 双端仍需同步并回读相同版本、资产和签名元数据。

CI 会下载并校验官方 frp v0.72.0，再运行 Go、JavaScript、Shell 和发行包检查。fixture、浏览器测试和真实 frp/fnOS 验证分别记录，不能互相替代。

## 目录

```text
cmd/                  管理中心与连接端入口
internal/             控制面、frp 接入、同步、备份和诊断
web/                  管理中心与连接端正式 UI
packaging/            Linux、fnOS 与启动/停止脚本
scripts/              构建与 GitHub 安装脚本
tests/                Go、集成、真实 frp 和浏览器测试
docs/                 部署与开发文档
.github/workflows/    CI
```

## 开源与算法边界

- 本仓库采用 Apache-2.0，第三方声明见 [NOTICE](NOTICE)。
- 云盘私有算法、凭据和真实部署数据不进入公开仓库。
- 默认管理备份使用本地 SQLite 在线备份、SHA256 校验和恢复检查。
- 真实 VPS/NAS 地址不得提交到源码、测试或文档；示例使用 `203.0.113.10` 和 `192.168.1.100`。
- 生产公网长期使用建议 HTTPS；`start.sh` 的 HTTP 模式用于开发或可信网络，不代表公网 SLA。

安全报告见 [SECURITY.md](SECURITY.md)，贡献说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。
