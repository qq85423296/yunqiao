# 云桥正式开发说明

## 当前实现范围

当前正式 Go 主模块已实现 M1 本地闭环：

- 管理中心和连接端独立构建、独立 UI、独立发行包。
- SQLite 设备、接入码、attempt 幂等、端口分配、审计和撤销持久化。
- 每设备独立官方 frps 实例、数据 token、bindPort、vhostHTTPPort、远程端口范围和独立 Admin 凭据。
- Server Plugin 鉴权、代理白名单、撤销和 fail-closed 策略。
- 连接端出站长轮询、版本化配置、真实 frpc 应用、备份、失败恢复和状态上报。
- HTTP 通道创建、启停、真实代理注册与外部 HTTP 内容检查。
- 五段诊断、设备撤销、禁止拉起、SQLite 重启恢复和备份恢复。
- 旧配置脱敏导入审核、在线备份、Linux 和 fnOS 发行构建。

真实运行状态严格区分：desired、verified、applied、observed_healthy、external_unverified。进程存在或 reload 返回 200 不会被当作公网可用。

## 代码入口

```text
cmd/yunqiao-manager/       管理中心程序
cmd/yunqiao-connector/     连接端程序
internal/controlplane/    接入、限频、审计、撤销和设备投影
internal/persist/         SQLite 与在线备份
internal/channels/        通道、版本、报告、诊断与导入草稿
internal/frp/             官方 frpc/frps 进程、Admin 和插件
internal/connector/       同步、凭据、配对、重绑定和本地状态
internal/engine/          frp 到连接端接口的适配
internal/manager/         管理中心集成、HTTP API 和备份
internal/importer/        有边界的旧 frpc TOML 审核
internal/syncmodel/       配置信封、哈希和诊断协议
internal/tlsconfig/       显式 TLS 信任与开发证书
web/                      管理中心和连接端正式静态 UI
prototype/                独立的模拟交互原型
```

## 一条命令开发启动

Linux 管理中心发行包提供 `quickstart.sh`：

```sh
./quickstart.sh 你的VPS公网IP
```

它自动创建数据目录、持久化开发密钥，并通过 `-dev-insecure` 允许无证书 HTTP。当前源码在未启用该参数时仍调用 `ValidateServerExposure` 校验非回环 HTTPS，这是现有实现中的兼容差异。已确认的产品规划将 HTTP 与 HTTPS 均作为正式路径，后续开发需按[共享契约 COM-T08](planning/01-开发与验收契约.md)覆盖初始化、配对、同步及各类入口，并将 HTTP 运行方式从开发模式语义中独立出来。连接端配对已允许两种管理地址。

真实验证：

```sh
tests/quickstart_smoke.sh
```

该测试覆盖 quickstart 启动、健康接口、Admin API、0600 密钥、连接端绑定和真实 frp HTTP 内容。

## 主要 API

| 接口 | 鉴权 | 用途 |
|---|---|---|
| `GET /api/health` | 无 | 角色、frp 版本、引擎与协调错误 |
| `POST /api/v1/enrollments` | Admin Bearer | 创建 10 分钟有效的一次性接入材料 |
| `POST /api/v1/enrollments/exchange` | 接入码 | 原子兑换设备身份与专属实例 |
| `GET /api/v1/devices` | Admin Bearer | 不含秘密的设备公开视图 |
| `POST /api/v1/devices/{id}/revoke` | Admin Bearer | 撤销凭据并停止专属实例 |
| `POST /api/v1/devices/{id}/sync/long-poll` | 设备 Bearer | 获取配置信封与诊断任务 |
| `POST /api/v1/devices/{id}/report` | 设备 Bearer | 上报真实应用状态与证据 |
| `POST /api/v1/devices/{id}/diagnostics/result` | 设备 Bearer | 上传本地诊断结果 |
| `GET/POST /api/v1/tunnels` | Admin Bearer | 创建和列出 HTTP 通道 |
| `POST /api/v1/diagnostics` | Admin Bearer | 创建诊断任务并汇总五段证据 |
| `GET /api/v1/audit` | Admin Bearer | 查询不含秘密的审计 |
| `POST /api/v1/backup` | Admin Bearer | 在管理工作目录内创建 SQLite 在线备份 |
| `POST /api/v1/devices/{id}/imports` | Admin Bearer | 创建脱敏旧配置导入草稿 |
| `POST /api/v1/devices/{id}/imports/{importId}/publish` | Admin Bearer | 发布审核后的停用通道 |
| `GET /api/status`（连接端） | 本地只读 | 绑定、同步、版本、错误与引擎状态 |
| `POST /api/pair`（连接端） | 本地表单 | 使用完整材料绑定 |
| `POST /api/rebind`（连接端） | 本地表单 | 编辑管理中心连接；先停止并备份，再重新绑定 |
| `POST /api/unbind`（连接端） | 本地确认 | 停止同步与引擎，隔离备份当前身份；不撤销管理中心设备 |

协议字段使用 snake_case；连接端本地状态保留 `frpConnected` / `frpConnectionState` / `engineState` 作为边界字段。`/api/status` 与 `/api/health` 的 `frpConnectionState` 当前固定为 `unverified`：尚无独立、经认证的 frp 控制连接证据，legacy `frpConnected` 保持 `false`，不代表已经证实断开；`engineState=running` 只说明进程运行。UI 对显式 `unverified`、空值或未知连接枚举显示“未验证”，只有新字段缺失时才兼容旧布尔值。管理连接、引擎运行、frp 控制连接与公网外部验证分别陈述。

## 运行与验证

```sh
go vet ./...
go test -count=1 ./...
go build -o /tmp/yunqiao-build/yunqiao-manager ./cmd/yunqiao-manager
go build -o /tmp/yunqiao-build/yunqiao-connector ./cmd/yunqiao-connector

tests/pairing_e2e.sh
tests/m1_local_e2e.sh
tests/gateway_socket.sh
node tests/browser-production.mjs
node tests/browser-ui.mjs
node prototype/test-browser.mjs
```

`tests/m1_local_e2e.sh` 会真实执行：

1. 生成测试 CA 与服务器证书，启动 HTTPS 管理中心。
2. 启动两个独立连接端和官方 frpc/frps。
3. 创建两条 HTTP 通道并检查不同后端内容。
4. 创建脱敏旧配置导入，确认通道默认停用。
5. 验证五段前四段证据和第五段未验证。
6. 撤销第一台设备，确认第二台不受影响。
7. 创建 SQLite 在线备份，在干净路径恢复，确认撤销实例不复活。
8. 检查设备公开视图与日志不包含接入秘密、控制 token 或数据 token。

## 发行构建

```sh
export GO_BIN=/path/to/go
export FRP_AMD64_ARCHIVE=/absolute/path/frp_0.72.0_linux_amd64.tar.gz
export FRP_ARM64_ARCHIVE=/absolute/path/frp_0.72.0_linux_arm64.tar.gz
scripts/build_release.sh
```

生成：

- `dist/yunqiao-manager-linux-{amd64,arm64}.tar.gz`
- `dist/yunqiao-connector-linux-{amd64,arm64}.tar.gz`
- `dist/yunqiao-connector-fnos-{amd64,arm64}.fpk`
- `dist/SHA256SUMS`

每个包只含当前角色和架构所需内容。管理中心包含 frps，连接端包含 frpc；不会混合角色或双架构。

## 验证证据

- [综合验证报告](../data/m1-verification-2026-11-25.json)
- [M1 本地端到端报告](../data/m1-local-e2e-2026-11-25.json)
- [正式 UI 验收](../data/production-ui-results.json)
- [发行包 SHA256](../dist/SHA256SUMS)

## 尚未完成的环境验证

- 真实 fnOS 安装、桌面路由、升级、卸载和恢复。
- 独立公网客户端的 HTTP 成功与撤销后失效验证。
- Windows、TCP、多节点、自动切换、流量统计和公共服务。
- Go 竞态检测（当前环境没有 gcc/CGO）。
- 读屏、200% 缩放、真实触屏和暗色全页对比度专项验收。

因此当前准确状态是：**M1 本地开发闭环完成，可进入真实 fnOS 和公网环境验收，不应直接宣称已在所有环境生产完成。**
