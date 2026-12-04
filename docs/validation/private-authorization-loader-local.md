# 私有授权单事务快照与五秘密加载器：本地 focused 验证

开发及复验日期：2026-12-04。状态：**本地 task-17 定向测试与静态检查通过；生产授权/执行验收仍未运行**。

本文只覆盖 task-17 新增的 durable authorization snapshot 与 manager loader。没有 listener、真实 socket、真实 frp、生产 handler、renderer、runner、connector、runtime 恢复或外部 `RuntimePermit` 接线；开发子代理没有下载、安装、修改系统服务、push 或 commit。主代理随后独立复验并负责限定范围的本地提交。`AuthorizationSnapshot` 是一次完整持久化读取，**不代表 allow、executable、native 认证完成、connected、有效 lease 或已建立 RunID**。

## 1. 接口与实现边界

- `AuthorizationSnapshot` 固定为 `Policy`、`PluginCredential`、`Binding`、`InstanceGeneration`、`InstanceRevocationEpoch`、`OwnerID`、`ServiceID` 七字段。后两个字段来自同事务内实际 grant/service 与双方 endpoint owner 关联，不是调用者提供的 expected 身份。
- `AuthorizationLoaderFunc(ctx, instanceID, grantID, now)` 每次调用重新读取。adapter 只保证 owner/service 非空及关联；未来 `RuntimePermit` 必须把完整快照与可信启动/签发记录比较，snapshot 自身不能证明 expected 身份。
- `ErrAuthorizationUnavailable` 是唯一对外错误。所有缺行、重复行、schema/列错误、撤销、到期、关联错误、Vault/解析/校验和 COMMIT 错误都返回**零快照 + 该精确 sentinel**，不包装数据库、文件、ref、target 或秘密细节。
- `String`、`GoString` 和 `MarshalJSON` 不序列化任何字段；JSON 固定为 `{"redacted":true}`。快照不含 admission 明文、RunID、deadline、lease、connected 或 runtime permit 字段。
- manager 使用 `p.db.BeginTx(...ReadOnly...)` 的同一 read Tx：schema6 必须恰好一行且 SQLite 类型为 `integer`；随后读取 grant、service、provider/visitor endpoints、指定 private instance，并分别检查 provider/visitor device tombstone。没有调用 `PrivateRelayInstanceByDevice`、其他多查询 getter 或 `ledger.mu`。
- 校验实际存在的 active/bool/counter/expiry/revoked_at 列，不虚构 service/endpoint revoked_at。所有 counter 必须为正整数且小于 MaxInt64；grant epoch、instance generation、instance revocation epoch 独立，正常夹具实际为 `3/7/8`，第二次读取为 `4/8/9`。
- grant↔service↔provider↔instance、grant↔visitor 及双方 owner 均严格一致。numeric target 使用 `net.SplitHostPort` + `netip.ParseAddr`，执行与 Gate 相同的 zone/unspecified/multicast/global-unicast/loopback 与端口规则。
- 在同一 Tx 内按 admission/plugin/provider/visitor/grant 顺序调用纯文件 `Vault.Resolve`。五个 refs 与五个**原始 decoded 32-byte 值**分别做 10 对判重；不是比较十六进制大小写拼写。私有 resolver seam 只用于测试故障注入，长度和判重仍由 loader 自己做，默认仅为 `p.vault.Resolve`。
- 所有临时 `[]byte` 在成功和失败路径均清除。COMMIT 成功后才生成快照中的十六进制 secret 字符串；COMMIT 失败丢弃快照。Tx 返回前没有外部 permit 回调。

## 2. 先红与中间态证据

### 2.1 自有测试首次 RED

实现前执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
  .cache/toolchains/go1.26.0/bin/go test \
  ./internal/privateaccess ./internal/manager \
  -run 'Authorization' -count=1 -timeout=120s
```

退出码 **1**。实际编译错误包括 `AuthorizationLoaderFunc`、`AuthorizationSnapshot`、`ErrAuthorizationUnavailable` undefined，以及 `privateStore.authorizationLoader` undefined；不是通过跳过测试制造的 RED。

### 2.2 中间错误与修正

- 契约初写时 `AuthorizationLoaderFunc` 混用未命名 `context.Context` 与命名参数，gofmt 报 `missing parameter name`。补上 `ctx context.Context` 后恢复；函数类型未变化。
- task-18 同包开发中，manager 首次 GREEN 尝试被 `plugin_adapter.go:366:45` 的 `json.Delim` map key 类型错误阻断。已直接协调该代理，未修改其文件；对方修复后重跑。另一次 09:48:10 的 JSON 只有 transient `FailedBuild`、无编译器文本，立即单包重跑已通过，最终以 task-18 冻结后的五轮结果为准。
- 第一轮 manager 实现测试暴露**夹具**问题：SQLite INTEGER affinity 将 `CAST(0 AS REAL)` 等整值 REAL 又存为 INTEGER，`expires_at+0.5` 也因纳秒大数浮点精度失去小数。没有放宽生产检查或删除断言；改用实际非整数 REAL，并为 schema 重建 REAL/TEXT 表以精确保留 `6.0`/`'6'` 类型。修正后同一拒绝矩阵通过。
- 静态自查将 expiry 比较从可能溢出的 `now.UnixNano()` 改为 `now.Before(time.Unix(0, expiresAt))`，并新增公元 9999 年拒绝用例。
- 一次仅用于统计的 Python f-string 写法产生 `SyntaxError`，未计为测试通过或失败；修正统计脚本后完整重跑，以下数字均来自后续真实 Go JSON events。

## 3. task-17 精确复验与五轮结果

以下命令在 `云桥/` 下执行，使用缓存 Go 1.26、离线模块模式和项目 GOCACHE。没有监听 socket。

```sh
set -o pipefail
TASK17='^(TestAuthorizationSnapshotContractAndRedaction|TestPrivateAuthorization.*)$'
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
  .cache/toolchains/go1.26.0/bin/go test -json -p=1 \
  ./internal/privateaccess ./internal/manager \
  -run "$TASK17" -count=5 -timeout=180s |
python3 -c 'import json,sys; events=[json.loads(line) for line in sys.stdin if line.strip()]; passed=[e for e in events if e.get("Action")=="pass" and e.get("Test")]; failed=[e for e in events if e.get("Action")=="fail"]; skipped=[e for e in events if e.get("Action")=="skip" and e.get("Test")]; packages=[e for e in events if e.get("Action")=="pass" and not e.get("Test")]; top=sum("/" not in e["Test"] for e in passed); sub=len(passed)-top; print("packages=%d pass_events=%d top_level=%d subtests=%d fail_events=%d skip_tests=%d"%(len(packages),len(passed),top,sub,len(failed),len(skipped))); [print(e) for e in failed+skipped]'
```

实际退出码 **0**：

```text
packages=2 pass_events=900 top_level=75 subtests=825 fail_events=0 skip_tests=0
```

即五轮共 **900 个 test pass events**；每轮 **180 = 15 顶层 + 165 子测试**，两包均 pass，失败和跳过均为 **0**。稳定单次 `-count=1` 也已实际执行为 `packages=2 pass_events=180 top_level=15 subtests=165 fail_events=0 skip_tests=0`。

覆盖包括：正常/逐次最新读取、独立 counters、schema5/7/REAL/TEXT/重复/缺行/缺列、grant/service/双方 endpoint/instance 撤销与非法 bool/counter/expiry/revoked_at、双方 tombstone、owner/service/device/client/instance 关联、expiry 前/等于/之后/超 UnixNano 范围、Gate target 规则、五 ref 缺失/resolver error/0/31/33-byte、refs 全 10 对、decoded values 全 10 对、uppercase hex alias、固定脱敏、取消导致 COMMIT 失败、失败后的连接复用，以及确定性 readTx–Vault barrier 并发撤销只返回完整旧快照且后续加载拒绝。

静态检查：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
  .cache/toolchains/go1.26.0/bin/go vet \
  ./internal/privateaccess ./internal/manager
```

实际退出码 **0**，无输出。

## 4. 相关既有回归

另用同一 Go 环境、`-json -p=1 -count=1 -timeout=120s` 精确枚举 task-17 及以下既有测试：四个 Policy 测试；`TestVaultGenerateResolveAndPrivatePersistence`、`TestVaultInvalidReferencesAndIdempotentDelete`、`TestVaultConcurrentGenerateResolveDeleteAndClose`、`TestVaultErrorsNeverIncludeCallerInput`；十个 private instance/migration/counter 测试；以及 `TestPrivateStorePreservesReferencedAndDamagedCredentials`、`TestPrivateInstanceInternalAllocationAndVaultRecovery`、`TestPrivateStoreV5InstanceMigrationReconcilesWithoutNewSecret`、`TestPrivateStoreRejectsCorruptInstanceGenerationAndRevocationState`。

实际结果：**2 packages，238 test pass events = 37 顶层 + 201 子测试，0 fail，0 skip**。该数字包含上述 task-17 单轮 180 events；不是整包或全仓库测试。

## 5. 文件范围与剩余缺口

仅新增 task-17 允许的五个文件：

- [authorization.go](../../internal/privateaccess/authorization.go)
- [authorization_test.go](../../internal/privateaccess/authorization_test.go)
- [private_authorization_loader.go](../../internal/manager/private_authorization_loader.go)
- [private_authorization_loader_test.go](../../internal/manager/private_authorization_loader_test.go)
- [private-authorization-loader-local.md](private-authorization-loader-local.md)

未修改既有生产文件、task-15 的四文件、task-16 的 `private_instance_test.go` 或 task-18 文件。

剩余缺口：

- `CGO_ENABLED=0` 且未找到 gcc，**race 未运行**；没有安装工具链。五轮串行测试不冒充 race 证据。
- COMMIT 失败通过最后一个 Vault resolver 取消 context 实际触发，验证了零快照与连接释放；未注入 SQLite driver 特有的 ambiguous-COMMIT/返回错误，也未注入 `Rows.Close` 错误。
- 没有运行未过滤整包/全仓库测试；主代理负责后续统一串行回归和独立验收。task-18 的 93 events 是该代理自己的结果，不计入本文 task-17 数字。
- 没有真实 socket、官方 frp、插件 HTTP listener、外部 permit、runtime/lease/RunID/connected 恢复、浏览器、真机、公网或系统服务验收。当前 loader 不能被宣告为生产授权闭环。

## 6. 主代理独立复核与冻结树复验

2026-12-04，主代理逐段读完两份生产源码，并检查测试夹具、拒绝矩阵及确定性 readTx–Vault barrier 撤销测试。共享工作树先独立运行第 3 节的精确正则 `-count=1 -timeout=60s`，获得 **180 pass events = 15 顶层 + 165 子测试**，2 packages pass、0 fail、0 skip；同时运行适配器重复测试和两包 vet，整个命令退出 0。这些授权结果不包含 task-18 的测试计数，也不替代适配器额外对抗探针。

为排除 task-18/task-19 未提交源码的隐式依赖，随后以基线 `c4ba3dabe8edec0539bc88b3fff093e2eeab3ec2` 的 `go.mod`、`go.sum`、`internal/`、`web/` 构造独立冻结树，仅覆盖本任务四份 Go 文件。再次执行相同授权正则与两包 vet：**15 顶层 + 165 子测试，169 个叶用例，2 packages pass，0 fail，0 skip；整条命令退出 0**。没有运行其他包的测试主体、监听 socket 或生成生产运行态许可。

冻结源码 SHA256：

| 文件 | SHA256 |
| --- | --- |
| [authorization.go](../../internal/privateaccess/authorization.go) | `baec444bb7efee2ab91f9f5dda5bce65c22abd6e32cc498d610234ce09b3db30` |
| [authorization_test.go](../../internal/privateaccess/authorization_test.go) | `a163a6fa8dad57356cea5badac934aafdea8776ba8c205b1a13cb1880a3f2f3d` |
| [private_authorization_loader.go](../../internal/manager/private_authorization_loader.go) | `fe73a3ef315f05fbbcac4793ce6ac069d68ed8d6d6ed636d71eaca1b61a0ad66` |
| [private_authorization_loader_test.go](../../internal/manager/private_authorization_loader_test.go) | `f71cb9edc096861e4e023abbb362d5ca6276f012d2d12242da4c0e703c53de34` |

冻结树第一次构造漏掉基线 `web/` 编译依赖，manager setup failed（退出 1），没有执行 manager 授权测试；privateaccess 仅执行并通过 1 个契约测试。该失败保留于忽略缓存中的 `private-authorization-isolated-independent.json`，不计为成功。补入基线依赖后另存成功证据 `private-authorization-isolated-complete-independent.json`，未覆盖原失败记录。共享树原始证据为 `private-authorization-independent.json`。上述缓存均不纳入提交。

**结论：VERIFIED WITH CAVEATS，仅限单事务持久化授权加载器与脱敏快照契约。** 对于 IPv4-mapped target，当前 loader 沿用 Gate 的可解析规则；后续更严格私有 wire 绑定适配必须显式拒绝或按正式契约处理，不得把加载成功当作可直接签发租约。生产可信启动、process-local issuance/monotonic permit、插件接线与实际执行验收均仍未完成。
