# 私有 Server Manage Plugin 逐操作适配器：本地验证

日期：2026-12-04。状态：**VERIFIED WITH CAVEATS：仅请求解析、授权顺序与进程内状态单元测试通过；真实 frp 回调、生产 RuntimePermit、生产接线和数据面均未验收**。

## 1. 范围与新增 API

本次只新增：

- [plugin_adapter.go](../../internal/privateaccess/plugin_adapter.go)：请求级 `http.Handler`；
- [plugin_adapter_test.go](../../internal/privateaccess/plugin_adapter_test.go)：无 socket 的定向测试；
- 本文档。

```go
type RuntimePermitFunc func(AuthorizationSnapshot) error
type RequestTeardownFunc func(context.Context, ControlBinding, string)

func NewPluginAdapter(
    load AuthorizationLoaderFunc,
    permit RuntimePermitFunc,
    teardown RequestTeardownFunc,
) (*PluginAdapter, error)
```

三项依赖缺一即返回固定 `ErrPluginAdapterConfiguration`。没有新增 listener、manager、main、engine、生产 RuntimePermit 或后台 goroutine，也没有修改 task17 的授权实现。开发子代理未提交或 push；主代理随后独立复验并负责限定范围的本地提交。

## 2. 官方 v0.72.0 query/body 兼容依据

固定 tag 的 GitHub Contents API 实际返回 HTTP 200；响应 base64 在内存解码，没有执行上游代码或下载二进制。主代理也独立解码、核对 Git blob 并逐行读回 ignored 缓存，本代理随后读取了相同缓存的相关行。

- 官方 [`httpPlugin.do`](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/http.go#L85-L99)：`json.Marshal(r)` 生成 body，`v.Set("version", r.Version)`、`v.Set("op", r.Op)`，随后 `POST p.url+"?"+v.Encode()`。因此 **query 必须允许且仅允许 `version` 与 `op` 各一个值，并与同一 body 双向一致**。固定 tag [Contents API](https://api.github.com/repos/fatedier/frp/contents/pkg/plugin/server/http.go?ref=v0.72.0) 对应 blob `b05b909e59a04afe08ebb44e2002fc95b51dfc7e`。
- 官方 [`plugin.go`](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/plugin.go#L21-L29)：`APIVersion = "0.1.0"`，六个操作常量为 `Login`、`NewProxy`、`CloseProxy`、`Ping`、`NewWorkConn`、`NewUserConn`。固定 tag [Contents API](https://api.github.com/repos/fatedier/frp/contents/pkg/plugin/server/plugin.go?ref=v0.72.0) 对应 blob `3d3c8cfdd656b70892014cfbe4cea52256aa2e53`。

拒绝未知、重复、缺失或错误编码的 query 参数，以及拒绝 JSON duplicate fields，是**本实现的 fail-closed 收紧策略**，不声称上游自身会拒绝这些输入。query 两个参数的顺序不作限制；解析使用 `url.ParseQuery` 并检查错误，没有使用会静默丢弃编码错误的 `URL.Query()`。

早期 raw GitHub `web_fetch` 曾失败；上述结论只采用随后实际成功的 Contents API、解码文本和逐行读回结果，不沿用此前被主代理撤回的提前声称。

## 3. 实现的授权与生命周期边界

每个语法有效且身份可定位的 known op 都重新调用 `Load(ctx, instanceID, grantID, now)`，不缓存 snapshot 或 allow。顺序为：

1. POST、canonical path、严格 query、不超过 64 KiB 的单 JSON envelope；
2. Login 从顶层身份取 `grant_id`，其他操作只从 nested `UserInfo` 取，禁止顶层 fallback；
3. fresh `Load`；loader 必须在返回前关闭自己的 read transaction；
4. 将 path 中 64 hex 解码为 32 字节，与**专用** `PluginCredential` 恒时比较；
5. 校验 snapshot 的 instance/grant、Binding、非空 OwnerID/ServiceID、独立 counters，以及 plugin 与 provider/visitor/grant refs/解码值不混用；
6. 调用强制 `RuntimePermit`，然后才执行 `Policy.AuthorizeAt`；
7. 只有完全通过且 `ControlObserved=true` 的 nonLogin 才观察 `(instanceID, RunID)`。

`RuntimePermit` 的生产责任不是检查一个 wall-clock deadline，也不是把 snapshot 自己当作 expected 来源。它必须把完整 snapshot 与当前进程可信启动/签发记录比较，包括 OwnerID、ServiceID、InstanceID、InstanceGeneration、InstanceRevocationEpoch 及其余绑定，并执行当前进程 monotonic 许可。本任务只使用 fake permit，未提供该生产实现。

Login 无论携带空、任意或已观察 RunID，都不创建、清理、恢复或 fence 状态，也不代表 native authentication/connected ACK。CloseProxy 同样不能清状态。nonLogin 绑定 role、device、client、grant、grant epoch、target、OwnerID、ServiceID 及两个独立 instance counters；测试显式区分 `3/7/8`。

同一 instance 内同一 RunID 的身份变化会先把**原观察记录**写入永久 process-local fence，再在观察 mutex 外调用 `RequestTeardown(ctx, oldControlBinding, "run_identity_conflict")`。old binding 是此前已通过 fresh Load、Permit 和 Policy 的完整 tuple；它可能对应已经转发流量的控制，因此关闭对象不是刚被拒绝的 incoming binding。原 map entry 保持 fenced，incoming 当前请求仍固定拒绝。hook 不是 teardown ACK，也不声称 incoming 或双侧已经关闭。不同 instance 的相同 RunID 使用不同 key。hook 不接收 secret、ref、RunID、raw request 或 raw URL。

观察与 fence 共用一个最多 **1024** 项的 map，没有 eviction。无法新增项时永久置位 saturation latch，后续观察 fail closed；已有 key 的新冲突仍先 fence。测试把上限缩为 2 以直接覆盖饱和、不可复活与 fence 保留。

响应只允许 `reject`、`unchange` 和拒绝时的固定 `reject_reason`：允许为 `reject=false/unchange=true`，拒绝为 `reject=true/unchange=true`。不回写 content 或 RunID，不透传 loader/permit 错误。敏感 request、identity、ControlBinding、run key/state 的 String/GoString/JSON 均固定脱敏；没有 URL 日志。

## 4. 先红证据

task17 七字段快照稳定后、生产 adapter 写入前执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess \
  -run '^TestPluginAdapter' -count=1 -v
```

实际退出 **1**，编译器报告 `ControlBinding`、`PluginAdapter`、`NewPluginAdapter`、`RuntimePermitFunc` 和 `maxPluginAdapterBodyBytes` 未定义。没有通过删除负测、跳过冲突或放宽断言获得最终绿色结果。

### 复核 RED：hex 解码后的语义别名

主代理独立 probe 于 `2026-12-04T10:01:05+08:00` 观察到 provider/visitor/grant 三项均为 `reject=false`；原始 JSON 保存在本地 ignored `.cache/review/private-plugin-alias-probe-red.json`。根因是 path 已按 decoded bytes 认证，初版 alias 检查却调用原始字符串 `samePrivateSecret`：同一 32 字节秘密的 hex 大小写变体未被识别。旧数字型夹具没有 `a-f`，无法发现该问题。

新增 provider/visitor/grant × 插件大写/插件小写六项矩阵，统一使用含 `a-f` 的 64 hex，并保留“不同且大写的插件秘密”正例。生产修复前执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess \
  -run '^TestPluginAdapterRejectsPluginCredentialAliases$' -count=1 -v
```

实际退出 **1**：六个新增双向语义别名全部 `reject=false`，六项既有 ref/value 负测和 distinct-uppercase 正例通过。修复只在 adapter 内将双方有效 hex 各解码为 32 字节后恒时比较；没有修改 `policy.go` 或其原始字符串比较辅助函数，也没有规范化插件秘密的原 Value。

### 复核 RED：冲突 teardown 必须针对旧观察

初版验收曾断言 hook 收到 incoming epoch 9 / visitor role；主代理复核指出该对象错误：旧记录 A 才可能已有转发，incoming B 已被拒绝。现有 incoming 断言因此改为 old epoch 8 / provider，并新增独立完整 tuple 矩阵，而不是静默删除原断言。

生产修复前执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess \
  -run '^TestPluginAdapterConflictTeardownTargetsObservedBinding$' -count=1 -v
```

实际退出 **1**，以下 **8/8** 子用例均观察到 hook 错收 incoming：epoch 8→9、provider→visitor、跨 grant、target、OwnerID、ServiceID、InstanceGeneration、InstanceRevocationEpoch。修复后内部 observe 返回 fence 前的 old ControlBinding，map 继续保存并 fence 旧 tuple；导出 API 不变，incoming 仍 deny，hook 仍在锁外。

## 5. 最终定向绿色证据

### Adapter 自身

以下为本轮实际执行的命令；`pipefail` 防止计数脚本掩盖 Go 失败：

```sh
set -o pipefail
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess \
  -run '^TestPluginAdapter' -count=5 -json |
python3 -c 'import json,sys; es=[json.loads(s) for s in sys.stdin]; ps=[e for e in es if e.get("Action")=="pass" and e.get("Test")]; ns={e["Test"] for e in ps}; print("pass_events=%d distinct_top=%d distinct_sub=%d fail_events=%d skip_events=%d"%(len(ps),sum("/" not in n for n in ns),sum("/" in n for n in ns),sum(e.get("Action")=="fail" and bool(e.get("Test")) for e in es),sum(e.get("Action")=="skip" and bool(e.get("Test")) for e in es)))'
```

实际退出 **0**：

```text
pass_events=545 distinct_top=14 distinct_sub=95 fail_events=0 skip_events=0
```

`545 = 5 × (14 top + 95 sub)` 是五轮 Go `-json` 测试 pass 事件总数，包含同时具有子用例的父用例，不是叶用例数；`distinct_top=14`、`distinct_sub=95` 才是一轮中的不同测试名称数。另有 1 个 package pass，不计入 545。

覆盖：六 op 逐次 fresh Load/Permit 与两种 query 顺序；query 缺失/重复/未知/不一致/错误编码；单 JSON、精确顶层 key（含大小写变体）、全层级 duplicate、content object、64 KiB/64 KiB+1 边界；canonical path、RawPath/fragment/转义/额外段；admission/provider/visitor/grant 四种秘密替代及 admin 负测；插件凭据与三类 Policy 秘密的 ref/value alias、含 `a-f` 的双向 hex 大小写语义 alias、distinct-uppercase 正例；fresh revoke/epoch/target/role；Login/CloseProxy 状态边界；永久 fence、锁外 reentrant hook、八类冲突均针对完整 old binding、跨 instance、16 轮并发冲突确定性；nil 依赖、六 op permit deny、load failure、Permit 先于 wall Policy、fake startup identity 错绑、storage saturation 和 redaction。

### 精确枚举的周边回归

```sh
set -o pipefail
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess \
  -run '^(TestPluginAdapter.*|TestAuthorizationSnapshotContractAndRedaction|TestPrivateLoginIsPreNativeAuth|TestPrivateNewProxyExactPolicy|TestPrivateCallbackOutputRedaction|TestPrivateOperationBoundaries|TestPrivateServerPluginCredentialIsolation)$' \
  -count=5 -json |
python3 -c 'import json,sys; es=[json.loads(s) for s in sys.stdin]; ps=[e for e in es if e.get("Action")=="pass" and e.get("Test")]; ns={e["Test"] for e in ps}; print("pass_events=%d distinct_top=%d distinct_sub=%d fail_events=%d skip_events=%d"%(len(ps),sum("/" not in n for n in ns),sum("/" in n for n in ns),sum(e.get("Action")=="fail" and bool(e.get("Test")) for e in es),sum(e.get("Action")=="skip" and bool(e.get("Test")) for e in es)))'
```

实际退出 **0**：`pass_events=735 distinct_top=20 distinct_sub=127 fail_events=0 skip_events=0`，即五轮 `5 × (20 top + 127 sub)`。另执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go vet ./internal/privateaccess
```

实际退出 **0**，无输出。没有运行整包 Go 测试，因为同包既有 gate/runtime 测试可能监听端口；这里仅精确枚举无 socket 用例，vet 只做静态分析。

## 6. 明确未覆盖与非能力声明

| 项目 | 状态 |
|---|---|
| 官方真实 frps 驱动本 handler 的六操作回调 | **not_run** |
| 生产 current-process monotonic RuntimePermit / 启动签发记录 | **not_run；本任务没有实现** |
| listener、manager、main、engine、renderer、runner 接线 | **not_run** |
| SQL readTx 关闭与 Vault 错误屏障的真实 loader 验证 | **不在本适配器命令中；task17 单独验证** |
| native authentication 成功、connected、proxy/data plane 可用 | **not_run，Login 放行不作此声称** |
| 真实 teardown 完成或既有数据流截止 | **not_run；hook 仅针对 old binding 发请求，不声称 incoming 或双侧已关闭** |
| 重启后的进程内 observation/fence 保留 | **not_run且不支持；必须由 fresh RuntimePermit 防恢复** |
| 真实公网、Linux/fnOS、独立客户端、撤销 SLA | **not_run** |
| `go test -race`、整包或全仓库测试 | **not_run** |
| 下载/安装包、系统服务、commit、push | **未执行** |

所有 HTTP 测试只使用 `httptest.NewRequest`、`httptest.NewRecorder` 和直接 `ServeHTTP`，没有 `httptest.NewServer` 或端口监听。并发测试的 goroutine 仅存在于测试进程；生产 adapter 不启动后台 goroutine。

## 7. 主代理独立复验

主代理在独立冻结树更新本适配器两份 Go 文件，保留原始 semantic-alias 失败探针，再新增独立 old-binding 探针（epoch、target、role 三项变化；验证完整旧 tuple、恢复旧 snapshot 仍 fenced、hook 只调用一次）。执行：

```sh
# PROBE 为忽略缓存中的独立冻结树；不启动 listener
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go -C "$PROBE" test -json ./internal/privateaccess \
  -run '^(TestRoot.*Probe|TestPluginAdapter.*)$' -count=1 -timeout=60s
```

实测退出 **0**：**16 顶层 + 101 子测试，1 package pass，0 fail、0 skip**。其中适配器本体 14+95，两个主代理 probe 合计 2+6；不可把 117 条 pass 事件全部称为独立叶用例。原始三项 alias RED 留存，没有覆盖或删除。

共享树单独执行 `go test ./internal/privateaccess -run '^TestPluginAdapter' -count=5 -timeout=60s` 退出 0；`go vet ./internal/privateaccess ./internal/manager ./internal/syncmodel` 退出 0。另外全仓 `go test -json -p=1 ./... -run '^$' -count=1 -timeout=90s` 得到 **15 包 compile-only pass、0 测试执行、0 fail**，`go vet ./...` 退出 0。此项只是编译/静态检查，不撤销第 6 节全仓测试主体 `not_run`。

复验源码 SHA256：

- `plugin_adapter.go`：`2828aee983dec47e9c55f8c3eaf341f0e1882283453ce64161fbe90b1a891560`
- `plugin_adapter_test.go`：`b4b8ed99e2d56a263042f4cf43840ced71490bf09d2b46c3594974f98d73a709`

主代理只提交这两份源码和本文档。所有执行验收、原生认证、frp connected、实际 teardown 完成、生产可信启动与 monotonic permit 仍 **not_run**。
