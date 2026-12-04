# T4B 单事务私有租约完整绑定加载器：本地验证

开发及复验日期：2026-12-04。基线 HEAD：`849dd8f`。状态：**本地 task-20 定向测试、task-17 完整定向回归、五轮重复与静态检查通过；签发、许可、生产认证传输及真实执行验收均未实现、未运行。**

本文只覆盖 manager 的 durable `privateLeaseAuthorization` 加载器。开发子代理未 commit、push、下载、安装、修改系统服务或监听 socket；主代理负责最终审查与提交。测试只使用临时目录中的 SQLite/Vault 文件和内存值，没有 listener、`httptest` server、真实 frp、公网或生产数据。

## 1. API、字段与非能力边界

新增私有类型与加载器签名：

```go
type privateLeaseAuthorization struct {
    Snapshot privateaccess.AuthorizationSnapshot
    Binding  syncmodel.PrivateBinding
}

func (p *privateStore) leaseAuthorizationLoader(
    optional ...privateAuthorizationResolver,
) func(context.Context, string, string, time.Time) (privateLeaseAuthorization, error)
```

`Binding` 完整填充并校验以下 13 个字段：

| 字段 | 同一 durable readTx 中的来源 |
|---|---|
| `OwnerID` | provider endpoint owner，且必须与 visitor owner 相同 |
| `ServiceID` / `ServiceRevision` | grant 关联的实际 `private_services` 行 |
| `InstanceID` | 调用参数与实际 private instance 精确匹配后的身份 |
| `InstanceGeneration` / `InstanceRevocationEpoch` | 实际 `private_relay_instances` 行的两个独立 counter |
| `GrantID` / `GrantEpoch` | 实际 `access_grants` 行，epoch 独立 |
| `DeviceID` | provider/source device，不是 visitor device |
| `ClientID` | 逻辑 visitor 身份 |
| `VisitorDeviceID` | visitor endpoint 的真实 `device_id`，绝不从 `ClientID` 推导 |
| `TargetIP` / `TargetPort` | 实际 service target，经更严格 wire 规则校验 |

正常 fixture 的 grant epoch / instance generation / instance revocation epoch 为 **3/7/8**，service revision 独立为 1；`visitor-device != client`。第二次读取及写屏障后的最新读取同时更新 service revision、真实 visitor device 和独立 counters，防止缓存、字段遗漏或混读。

本类型只是完整持久化读取结果，**不签发 lease、不生成 RuntimePermit/permit、不建立生产 transport、不声明 native authentication、connected、RunID、撤销完成或执行 ACK 受信**。`Snapshot` 仍严格保持 T17 的七字段，不增加 `ServiceRevision`、`VisitorDeviceID`、lease、deadline、permit 或 admission 明文。

## 2. 单事务与秘密处理

- 小范围共享重构后的 `loadCommittedAuthorization` 同时服务旧 `authorizationLoader` 与新 `leaseAuthorizationLoader`。每次调用都新建 `ReadOnly` Tx，并复用 `readAuthorizationDurableState`；没有先取 snapshot 再调用 getter，也没有 `PrivateRelayInstanceByDevice`、公共 `ConfigEnvelope`、permit/ledger 锁或网络接线。
- 同一 Tx 精确读取 schema6、grant、service、provider/visitor endpoints、private instance 及双方 device tombstone。schema、缺行、重复行、缺列、SQLite 动态类型、active/revoked/pending/revoked_at、expiry、关联和 counter 均沿用严格检查。
- durable counter 继续要求正整数且**小于 MaxInt64**，因为 MaxInt64 已耗尽、不能安全递增。新测试逐项确认 grant epoch/revision、service/endpoint revisions、instance generation/revocation epoch 的 MaxInt64 均返回固定错误；另用纯 wire 值确认 T19 `PrivateBinding.Validate` 仍按自身契约接受 MaxInt64。两者没有截断、别名或互相比较。
- 五个 resolver 调用仍按 admission/plugin/provider/visitor/grant 顺序发生在同一 readTx 内。五个 refs 与五个原始 decoded 32-byte 值分别做全 10 对判重，长度由 loader 自行验证，测试 resolver 不能绕过。
- 临时 `[]byte` 在成功和失败路径均清除。只有 `COMMIT` 成功后才生成十六进制秘密字符串并返回成功；取消导致的 COMMIT 失败返回全零值且释放连接。
- 所有对外失败都返回 `privateLeaseAuthorization{}` 与精确的 `privateaccess.ErrAuthorizationUnavailable`，不包装或泄露数据库、resolver、ref、target、身份或秘密细节。

## 3. 更严格的 wire target 与脱敏

旧 loader 的 `authorizationTarget` 和七字段 snapshot 语义未改。内部 durable state 额外保留 service revision、真实 visitor device 与原始 target 文本；新 loader 在已 COMMIT 的同一读取结果上构造 `syncmodel.PrivateBinding`，不会再访问数据库。

新路径先用 `net.SplitHostPort` 取得原始 host，再检查 `netip.ParseAddr`、无 zone、`!Is4In6()` 和 `address.String()==host`，最后执行完整 `PrivateBinding.Validate()`。因此：

- IPv4-mapped IPv6（包括十六进制 mapped 拼写）、IPv4/IPv6 link-local、非规范/大写 IPv6、zone、unspecified、multicast、hostname 和非法端口均返回固定 sentinel + 全零外层值。
- 不调用 `Unmap`，也不会把 mapped 地址改写为纯 IPv4 后接受。兼容测试同时确认旧 loader 仍接受 mapped target，并保留 mapped 字符串；`netip.Addr.String()` 本身不会自动 Unmap。
- canonical numeric IPv4/IPv6、loopback、global unicast 与 ULA 可按 T19 规则通过；结构校验通过仍不是许可决策。

`privateLeaseAuthorization.String()`、`GoString()` 固定输出占位符，`MarshalJSON()` 固定输出 `{"redacted":true}`。即使嵌套 `Binding` 自身可序列化为 wire DTO，外层 loader 结果也不会经 JSON 或格式化泄露身份、target、refs 或秘密。

## 4. 先红与中间失败的真实日志

### 4.1 测试语法修正

首次只新增测试后执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
  .cache/toolchains/go1.26.0/bin/go test ./internal/manager \
  -run '^TestPrivateLeaseAuthorization' -count=1 -timeout=120s
```

实际退出 **1**：

```text
FAIL	yunqiao/internal/manager [setup failed]
FAIL
# yunqiao/internal/manager
internal/manager/private_lease_authorization_test.go:326:7: expected boolean expression, found assignment (missing parentheses around composite literal?)
```

这是测试自身的 composite literal 语法错误，不计为有效 API RED。修正该语法并 gofmt 后重新执行同一命令。

### 4.2 有效 API RED

生产类型和方法尚不存在时，同一命令实际退出 **1**：

```text
FAIL	yunqiao/internal/manager [build failed]
FAIL
# yunqiao/internal/manager [yunqiao/internal/manager.test]
internal/manager/private_lease_authorization_test.go:20:71: undefined: privateLeaseAuthorization
internal/manager/private_lease_authorization_test.go:25:32: undefined: privateLeaseAuthorization
internal/manager/private_lease_authorization_test.go:41:58: undefined: privateLeaseAuthorization
internal/manager/private_lease_authorization_test.go:41:112: (&privateStore{}).leaseAuthorizationLoader undefined (type *privateStore has no field or method leaseAuthorizationLoader)
internal/manager/private_lease_authorization_test.go:42:27: undefined: privateLeaseAuthorization
internal/manager/private_lease_authorization_test.go:50:25: f.store.leaseAuthorizationLoader undefined (type *privateStore has no field or method leaseAuthorizationLoader)
internal/manager/private_lease_authorization_test.go:92:25: f.store.leaseAuthorizationLoader undefined (type *privateStore has no field or method leaseAuthorizationLoader)
internal/manager/private_lease_authorization_test.go:142:25: f.store.leaseAuthorizationLoader undefined (type *privateStore has no field or method leaseAuthorizationLoader)
internal/manager/private_lease_authorization_test.go:150:24: f.store.leaseAuthorizationLoader undefined (type *privateStore has no field or method leaseAuthorizationLoader)
internal/manager/private_lease_authorization_test.go:216:27: f.store.leaseAuthorizationLoader undefined (type *privateStore has no field or method leaseAuthorizationLoader)
internal/manager/private_lease_authorization_test.go:216:27: too many errors
```

没有删除负测、跳过测试或先加生产 stub 来制造 RED。

### 4.3 首轮 GREEN 尝试中的 fixture 修正

实现后第一次运行同一测试命令实际退出 **1**，仅两个 mapped 子用例的旧路径预期不匹配：

```text
--- FAIL: TestPrivateLeaseAuthorizationLoaderStrictWireTargets (1.74s)
    --- FAIL: TestPrivateLeaseAuthorizationLoaderStrictWireTargets/mapped_IPv4 (0.08s)
        private_lease_authorization_test.go:310: legacy target semantics changed: [private authorization snapshot; secrets omitted], <nil>
    --- FAIL: TestPrivateLeaseAuthorizationLoaderStrictWireTargets/mapped_hexadecimal (0.12s)
        private_lease_authorization_test.go:310: legacy target semantics changed: [private authorization snapshot; secrets omitted], <nil>
FAIL
FAIL	yunqiao/internal/manager	10.606s
```

实际旧 loader 返回成功，且 `netip.Addr.String()` 保留 canonical mapped 形式；测试误写成纯 IPv4。只修正旧路径期待值为 `::ffff:192.0.2.1`，没有放宽新 loader 的 mapped 拒绝。随后同一命令通过：`ok yunqiao/internal/manager 10.668s`。

## 5. 最终可复现命令与真实结果

以下均在 `云桥/` 下执行，固定使用缓存的 Go 1.26.0、`GOTOOLCHAIN=local`、`GOPROXY=off` 和项目 GOCACHE。所有 Go 测试均无 socket。

### 5.1 T20 单次 JSON 统计

```sh
set -o pipefail
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test -json ./internal/manager \
  -run '^TestPrivateLeaseAuthorization' -count=1 -timeout=180s |
python3 -c 'import json,sys; events=[json.loads(line) for line in sys.stdin if line.strip()]; passed=[e for e in events if e.get("Action")=="pass" and e.get("Test")]; failed=[e for e in events if e.get("Action")=="fail"]; skipped=[e for e in events if e.get("Action")=="skip" and e.get("Test")]; packages=[e for e in events if e.get("Action")=="pass" and not e.get("Test")]; top=sum("/" not in e["Test"] for e in passed); print("packages=%d pass_events=%d top_level=%d subtests=%d fail_events=%d skip_tests=%d"%(len(packages),len(passed),top,len(passed)-top,len(failed),len(skipped))); [print(e) for e in failed+skipped]; sys.exit(1 if failed or skipped or len(packages)!=1 else 0)'
```

实际退出 **0**：

```text
packages=1 pass_events=120 top_level=12 subtests=108 fail_events=0 skip_tests=0
```

`120` 是 Go JSON 的 test pass events，包含同时拥有子用例的父测试，不冒充叶用例数；package pass 单独统计。

### 5.2 T17 完整定向回归 + T20，单次与五轮

精确正则：

```sh
TASK1720='^(TestAuthorizationSnapshotContractAndRedaction|TestPrivateAuthorization.*|TestPrivateLeaseAuthorization.*)$'
```

两包均以 `-json -p=1` 运行 `./internal/privateaccess ./internal/manager`，分别使用 `-count=1 -timeout=180s` 与 `-count=5 -timeout=300s`。JSON 统计器按 `Action=="pass" && Test` 统计 test events，按无 `Test` 的 pass 统计 package，分别统计所有 fail 和 test skip，并在 fail/skip/包数不符时退出 1；shell 启用 `set -o pipefail`。

实际结果：

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `-count=1` | 0 | `packages=2 pass_events=300 top_level=27 subtests=273 fail_events=0 skip_tests=0` |
| `-count=5` | 0 | `packages=2 pass_events=1500 top_level=135 subtests=1365 fail_events=0 skip_tests=0` |

因此 T17 原有 180 events 与 T20 新增 120 events 在每轮均实际执行；五轮不是单轮结果的推算，而是五轮 JSON events 的直接统计。

覆盖包括：完整 13 字段与七字段 snapshot 等价、3/7/8 独立 counters、真实 visitor device、最新读取、schema/行/列损坏、stale expiry、撤销、MaxInt64 exhausted、关联/target mismatch、严格 mapped/link-local/canonical 规则、五秘密全 ref/value 对、错误长度/resolver 细节脱敏、临时 buffer 清零、COMMIT/输入失败与连接复用，以及旧 loader 完整回归。

确定性并发测试在**第五个 resolver** 屏障暂停读操作，另一连接以 `BEGIN IMMEDIATE` 同时修改 service revision 和真实 visitor device，并更新独立 counters；另一子测试同时撤销 grant。暂停中的加载只能返回完整旧 snapshot + 完整旧 binding，且旧 snapshot 与屏障前旧 loader 结果逐值一致。写事务 COMMIT 后，新加载返回完整新值并与旧 loader 的最新七字段 snapshot 一致；撤销场景则新旧 loader 均返回各自全零值和固定 sentinel。没有依赖任意 sleep 来安排读写顺序。

### 5.3 T19 wire 回归与 vet

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/syncmodel \
  -run '^TestPrivateWire' -count=1 -timeout=120s

GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go vet \
  ./internal/privateaccess ./internal/manager ./internal/syncmodel
```

实际结果：T19 wire 命令退出 **0**，`ok yunqiao/internal/syncmodel 0.034s`；vet 退出 **0** 且无输出。

## 6. 文件范围与未执行项

本任务只写以下四个交付文件：

- [private_authorization_loader.go](../../internal/manager/private_authorization_loader.go)：共享单事务读取/五秘密/COMMIT 路径的小范围重构；旧 API 与七字段 snapshot 不变。
- [private_lease_authorization.go](../../internal/manager/private_lease_authorization.go)：新增完整绑定 loader、严格 wire 转换与脱敏。
- [private_lease_authorization_test.go](../../internal/manager/private_lease_authorization_test.go)：新增 RED→GREEN、边界、秘密和确定性并发测试。
- 本文档。

工作区已有的其他代理文档/API 改动未触碰。任务结束时 HEAD 由主代理前进到 `5ea8f0a`（仅另一份规划文档的提交）；本任务四文件仍未提交。Go 构建缓存由指定测试命令正常使用，不属于交付文件。

未执行或未实现：race、未过滤整包/全仓库测试、真实 socket、真实 frp/frps、listener、浏览器、真机、公网、安装/系统服务、lease 签发、process-local issuance、RuntimePermit/permit、生产认证 transport、connector、ACK 信任、实际撤销 SLA。本文结论仅限：**本地单事务完整绑定加载器 VERIFIED WITH CAVEATS**，不能据此宣告 T4/T5 或私有预览生产闭环完成。

## 7. 主代理独立复验与第二审查

2026-12-04 主代理对实际交付源码独立运行上述 T17+T20 精确正则：

| 检查 | 主代理观察 |
|---|---|
| 两包 `-count=1` | 27 顶层 + 273 子测试 = 300 test pass events，0 fail/skip，exit 0 |
| 两包 `-count=5` | 135 顶层 + 1365 子测试 = 1500 test pass events，0 fail/skip，exit 0 |
| 单轮中的 T20 子集 | 12 顶层 + 108 子测试 = 120 test pass events（由实际联合 JSON 筛选） |
| `go test ./internal/syncmodel -run '^TestPrivateWire' -count=1 -timeout=120s` | exit 0，`ok yunqiao/internal/syncmodel 0.077s` |
| 三包 `go vet`、随后 `go vet ./...` | 均 exit 0，无诊断 |
| 全仓 `go test -json -p=1 ./... -run '^$' -count=1 -timeout=90s` | exit 0；仅编译检查，未执行测试主体 |
| 三个 Go 交付文件 gofmt、旧 T17 测试 diff、文档相对链接 | gofmt 无输出；旧测试未改；链接均存在 |

原始 JSON 位于本地忽略缓存 `.cache/review/private-lease-loader-{independent,five-independent,compile-independent}.json`，不进入提交。三个 Go 文件的 SHA256 分别为：

- 共享 loader：`b91bbefc17c162bf71ca3729ed346e8ab7579134692c202fca6622e904c882e4`。
- 完整 binding loader：`a345071718c9a0ff0db58a968be45b97cfde09d56f8abc3745693b3ac86038af`。
- 新测试：`e4b5e82e8f38470b2e5a2bd7927dc22fee53b9a06c656238c03f7a65a782e682`。

另由现有国产路由 `yapy/kimi-k3.1-pro` 的独立审查代理只读检查这四个交付文件；未发现阻断提交的生产缺陷或弱化旧断言。其审查为静态检查，不冒充第二次测试运行。

**并发证据限制：**第五 resolver 屏障验证了当前实现的完整旧结果及写提交后的新结果；生产代码也明确让所有 durable 查询使用同一个 `*sql.Tx`。但这个测试本身没有记录每条查询的事务身份，也没有在 release 前确定性证明 writer COMMIT 尚未返回。因此，假设未来把所有读取提前拆成多个独立事务，仍可能逃过这个具体屏障测试。此次同事务结论同时依据源码审查与运行观察，不把屏障称为对所有错误事务实现的完备证明。强化需另加事务身份跟踪或测试 driver hook，不能靠 sleep 推断。

以上仍不覆盖签发、可信 Start、permit、认证传输、真实执行或撤销时限；本地 loader 可限定提交，生产门禁保持未验收。
