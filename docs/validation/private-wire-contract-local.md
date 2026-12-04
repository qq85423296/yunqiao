# T4A 独立私有租约 wire 契约：本地验证

日期：2026-12-04。状态：**VERIFIED WITH CAVEATS：纯 wire 类型、结构校验、摘要、严格 JSON 编解码及脱敏单元测试通过；许可、认证、网络、运行态恢复和 T4/T5 生产接线均未实现、未验收。**

## 1. 范围与独立 API

本次只新增：

- [private.go](../../internal/syncmodel/private.go)：独立 DTO、固定哨兵、校验、摘要及严格解码；
- [private_test.go](../../internal/syncmodel/private_test.go)：只使用内存的契约测试；
- 本文档。

没有修改公共 `ConfigEnvelope` 或既有公共 `SchemaVersion`，没有 import `privateaccess`，也没有改 manager、listener、进程执行器、数据库或状态恢复。私有协议固定使用独立常量：

```go
const PrivateSchemaVersion = 1
const PrivateRoleProvider = "provider"
const PrivateRoleVisitor = "visitor"
```

公开 API 为：

```go
type PrivateBinding struct { /* 冻结的 13 个字段 */ }
func (PrivateBinding) Validate() error
func (PrivateBinding) Digest() (string, error)

type PrivateLease struct { /* 冻结的 7 个字段 */ }
func (PrivateLease) Validate() error
func (PrivateLease) EffectiveTTL() (time.Duration, error)
func (PrivateLease) RecipientDeviceID() (string, error)

type PrivateRevocation struct { /* 冻结的 6 个字段 */ }
func (PrivateRevocation) Validate() error

type PrivateExecutionACK struct { /* 冻结的 8 个字段 */ }
func (PrivateExecutionACK) Validate() error

func DecodePrivateLease([]byte) (PrivateLease, error)
func DecodePrivateRevocation([]byte) (PrivateRevocation, error)
func DecodePrivateExecutionACK([]byte) (PrivateExecutionACK, error)
```

四类均实现固定 `String`/`GoString`。公开错误只返回 `ErrPrivateBinding`、`ErrPrivateLease`、`ErrPrivateRevocation`、`ErrPrivateExecutionACK` 中对应的固定哨兵，不拼接或包装输入值、JSON 键、地址、身份、目标或标准库错误正文。

## 2. 完整绑定与确定性摘要

`PrivateBinding` 的 JSON key 按字段顺序固定为：

```text
owner_id, service_id, service_revision, instance_id,
instance_generation, instance_revocation_epoch, grant_id,
device_id, client_id, visitor_device_id, grant_epoch,
target_ip, target_port
```

语义边界：

- `DeviceID` 是 provider/source 设备；`VisitorDeviceID` 是 visitor 设备；`ClientID` 只是逻辑 visitor 身份，绝不能替代 `VisitorDeviceID`。
- 所有 ID 均为 1–64 字节 ASCII `[A-Za-z0-9_-]`。helper 在 `syncmodel` 内私有实现，没有为复用而引入 `privateaccess` 依赖。
- `ServiceRevision`、`InstanceGeneration`、`InstanceRevocationEpoch`、`GrantEpoch` 互相独立，只要求 `1..MaxInt64`。`3/7/8` 是合法组合，结构校验不要求它们相等，也不比较新旧。
- `TargetIP` 必须是 `netip.ParseAddr` 可解析且 `address.String()` 与原字符串逐字一致的规范 numeric IP；接受无 zone 的 global unicast 或 loopback，拒绝 link-local（包括 `fe80::1`、`169.254.1.1`）、hostname、非规范拼写、unspecified、multicast、limited broadcast、zone 及所有 IPv4-mapped IPv6。`TargetPort` 为 `1..65535`。
- wire 与 Gate 对齐拒绝 link-local；wire 对 IPv4-mapped IPv6 则有意比当前 Gate 更严格，仍一律拒绝。未来 loader/adapter 不得因 Gate 较宽松而静默 `Unmap`、改写地址或放宽该 wire 契约；任何变化都需重新审查并版本化。
- 这些仅是自包含 wire 不变量，不是许可决策。

`Digest` 对以下固定顺序的 ordered struct 执行标准 `json.Marshal`：先编码 `domain="yunqiao.private-binding"` 和 `version=1`，再按上述顺序编码全部 13 个绑定字段；随后计算 SHA-256 并输出无算法前缀的 64 个小写 hex。完整 JSON 字符串编码避免字段边界拼接歧义，显式 domain/version 提供域隔离与版本隔离。测试使用独立 literal canonical JSON 计算 golden digest，并逐字段突变全部 13 个字段。

**Digest 不是 terminal latch 的主键，也不是授权证明。** 摘要覆盖绑定不意味着可以把完整绑定哈希当作绕过 GrantID 生命周期的替代身份。

## 3. Lease、Revocation 与 owned-source ACK

### Lease

`PrivateLease` 只含 `schema_version`、`lease_id`、`role`、`agent_boot_id`、`binding`、`lease_ttl_millis`、`grant_remaining_millis`。没有 wall expiry、`IssuedAt`、`RunID`、秘密、凭据 ref 或重复 `RecipientDeviceID`。

- Role 只接受两个私有角色常量。
- `LeaseTTLMillis` 为 `(0,30000]` ms；`GrantRemainingMillis > 0`，可以是 `MaxInt64`。
- `EffectiveTTL` 先在整数毫秒域取 `min(LeaseTTLMillis, GrantRemainingMillis)`，再转换为 `time.Duration`；转换上限已为 30 秒，不会由 `MaxInt64` remaining 溢出。
- `RecipientDeviceID` 在完整校验后推导：provider 返回 `Binding.DeviceID`，visitor 返回 `Binding.VisitorDeviceID`；不从 `ClientID` 推导，也不接收 wire 中重复 recipient 字段。

### Revocation

`PrivateRevocation` 的 Role 同样只允许 provider/visitor。`lease_id` key 必须存在且不能为 null；其值可以显式为空，以 fence 尚未签发 lease 的 grant。非空时遵守 ID 语法。

wire 层不验证“撤销 counter 必须等于旧 lease counter”。合法的较新独立 counter 可以通过结构校验；与当前状态的单调比较、撤销是否较新及实际断流都属于运行态上下文。

### ExecutionACK

`PrivateExecutionACK` 只允许 `Role=provider`、`HadGate=true` 和非空合法 `LeaseID`。内存值的 `Validate` 要求 `ObservedAt` 非 zero 且能由 `time.Time.MarshalJSON` 表示为 RFC3339。Decode 还必须在 `time.Time` 归一化之前校验 raw 字符串：固定日期/时分秒数字与分隔符、大写 `T`/`Z`、小数点后的至少一个 ASCII 数字、数值 zone 的 `±HH:MM` 语法及 `HH<=23`/`MM<=59`，最后由 `time.Parse(time.RFC3339Nano, value)` 检查非法日期和时钟范围。因此 `+00:60`、`-00:60` 和逗号小数等不能被 Go 的宽容解析悄悄接受。

wire 校验不与当前时间比较，不捏造“最新”或“当前”判断，古早和未来但可表示的时间均不因 wall-clock 比较而被此层拒绝。

**Decode/Validate 通过绝不是执行 ACK 受信证明，不能据此清 pending。** 未来 manager 仍须认证 device/boot，核对完整 binding、revocation、已签发 lease 与时间窗，并确认 ACK 的来源和单调性。

## 4. 严格 JSON 与可传输性

三个 Decode 函数各自固定 required key 集合，所有名字均为 snake_case。共用 decoder 在普通 struct unmarshal 前，先扫描顶层对象及 nested `binding` 原始字段，以补足 `encoding/json` 默认行为：

- 输入至多 64 KiB；恰好 64 KiB 的合法对象加尾随空白可读，64 KiB+1 拒绝。
- 必须是一个 JSON object；scalar、null、array 和 trailing JSON 均拒绝，普通前后空白允许。
- 顶层与 binding 的 required key 必须恰好各出现一次；缺失、未知字段、拼写/大小写别名和所有重复 key 均拒绝。
- 两层任何字段值为 null 均拒绝；Revocation 只允许显式空字符串 `lease_id`，不允许省略 key 或 null。
- 最终类型解码拒绝字符串/数字/bool/object 等错类型，以及浮点、指数形式、负数越界和整数溢出；随后再执行完整 Validate。

这些 DTO **没有 redacted `MarshalJSON`**。标准 `json.Marshal` 输出包含必要 identity/target，能够由对应 Decode 真正 roundtrip。非时间字段逐值相等；`ObservedAt` 只保证 `time.Time.Equal` 所表达的同一 instant，不保证任意 `time.Time` 内部表示 `reflect.DeepEqual`，也不保留 monotonic reading、location 名称或原始 offset 拼写。测试显式覆盖非 UTC FixedZone 和带 monotonic 的 `time.Now()`。

这与日志脱敏是有意分离的：**wire JSON 含必要身份和目标，但不含秘密，不等于日志安全。** 普通 `%v`、`%+v`、`%s`、`%#v` 的 String/GoString 输出均固定为占位符；需要传输时可显式 Marshal，需要日志时不得把该 JSON 当作 redacted DTO。

## 5. 状态、恢复与未来生产接线边界

以下语义是后续实现的强制边界，本任务没有实现它们：

1. terminal latch 最终必须以 **GrantID** 为授权生命周期键并持有完整 binding。不能只按 LeaseID，也不能以完整 binding digest 为主键绕过 GrantID 终态。
2. 进入 terminal 后，新 LeaseID、更高 epoch/counter 或 wall-clock rollback 都不能恢复旧授权；恢复能力必须来自新的授权 **GrantID**。
3. 重启后不从 wire 或 DB 重建执行 authority。持久化记录可以是待核对证据，不能自动变成当前进程许可；必须重新经过可信启动和签发链路。
4. 未来 manager `RuntimePermit` 必须同时匹配可信的 current frps `Start` 记录和**当前 process-local 内仍有效的 issuance/lease 记录**。已认证 provider 请求及其 `RecordLease` 调用本身绝不是执行许可；缺少当前进程有效签发/租约时，provider 请求、数据库 deadline、wire ACK 或进程 running 均不足以许可执行。
5. T4/T5 生产接线尚未完成。本任务不产 permit/readiness、不接 `notifySync`、不声明 native authentication、proxy/data plane 可用、撤销完成或私有预览能力。

## 6. 先红证据

在只有 `private_test.go`、尚无 `private.go` 时执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/syncmodel \
  -run '^TestPrivateWire' -count=1
```

实际退出 **1**：

```text
internal/syncmodel/private_test.go:23:32: undefined: PrivateBinding
internal/syncmodel/private_test.go:33:30: undefined: PrivateLease
internal/syncmodel/private_test.go:35:18: undefined: PrivateSchemaVersion
internal/syncmodel/private_test.go:41:35: undefined: PrivateRevocation
internal/syncmodel/private_test.go:49:28: undefined: PrivateExecutionACK
internal/syncmodel/private_test.go:43:18: too many errors
```

没有删除负测、放宽断言或跳过冲突来取得绿色结果。lead 在先红前确认 API，并将初始提议更正为独立 `PrivateSchemaVersion` 与私有 Role 常量；测试在 red 命令前已采用该最终接口。

### 独立审查发现的第二轮先红证据

独立 probe 为 [main.go](../../.cache/review/private-wire-probe/main.go)，只构造值并调用 inert `NewGate`，没有 `Start` 或 listener。修复前实际运行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go run .cache/review/private-wire-probe/main.go
```

关键输出：

```text
target=fe80::1 wire_err=<nil> gate_err=invalid gate binding
target=169.254.1.1 wire_err=<nil> gate_err=invalid gate binding
target=::ffff:192.0.2.1 wire_err=invalid private binding gate_err=<nil>
time loc="plus-eight" marshal_err=<nil> decode_err=<nil> deep_equal=false instant_equal=true
time loc="Local" marshal_err=<nil> decode_err=<nil> deep_equal=false instant_equal=true
timestamp="2026-12-04T01:02:03+00:60" decode_err=<nil>
```

随后先只修改测试，把 link-local 加入拒绝矩阵，加入 raw RFC3339 拒绝/接受矩阵和非 UTC/monotonic instant roundtrip 测试。生产修复前执行：

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/syncmodel \
  -run '^(TestPrivateWireExecutionACKRejectsInvalidRawRFC3339|TestPrivateWireBindingRejectsInvalidIDsCountersPortsAndIPs)$' \
  -count=1
```

实际退出 **1**，失败项为：

```text
ip/fe80::1: error = <nil>, want ErrPrivateBinding
ip/169.254.1.1: error = <nil>, want ErrPrivateBinding
reject/2026-12-04T01:02:03+00:60: error = <nil>, want fixed sentinel invalid private execution ack
reject/2026-12-04T01:02:03-00:60: error = <nil>, want fixed sentinel invalid private execution ack
reject/2026-12-04T01:02:03,123Z: error = <nil>, want fixed sentinel invalid private execution ack
```

最后一项同时证明标准 Go 时间解析会接受逗号小数，因此不能只靠 `time.Parse` 或后验 `MarshalJSON`。修复后同一 probe 复跑，两个 link-local 与 `+00:60` 均返回固定 ACK/binding 错误，mapped 仍拒绝；非 UTC 和 monotonic 输入仍为 `instant_equal=true`。

## 7. 最终可复现验证

### 精确正则、单次 JSON 统计

```sh
set -o pipefail
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/syncmodel \
  -run '^TestPrivateWire' -count=1 -json |
python3 -c 'import json,sys; es=[json.loads(s) for s in sys.stdin]; ps=[e for e in es if e.get("Action")=="pass" and e.get("Test")]; print("pass=%d top=%d sub=%d fail=%d skip=%d"%(len(ps),sum("/" not in e["Test"] for e in ps),sum("/" in e["Test"] for e in ps),sum(e.get("Action")=="fail" and bool(e.get("Test")) for e in es),sum(e.get("Action")=="skip" and bool(e.get("Test")) for e in es)))'
```

实际退出 **0**：

```text
pass=494 top=15 sub=479 fail=0 skip=0
```

`494` 是单次 Go `-json` 的测试 pass 事件数，包含同时具有子用例的父用例，不是叶用例数；另有 package pass，不计入 494。

### 同一定向集合重复五次

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/syncmodel \
  -run '^TestPrivateWire' -count=5
```

实际退出 **0**：`ok yunqiao/internal/syncmodel 0.145s`。

### 周边包回归与 vet

```sh
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go test ./internal/syncmodel -count=1
GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
.cache/toolchains/go1.26.0/bin/go vet ./internal/syncmodel
```

完整包回归实际退出 **0**：`ok yunqiao/internal/syncmodel 0.031s`；vet 实际退出 **0** 且无输出。

覆盖包括：三类 wire 的全字段 roundtrip、非时间字段相等、非 UTC/monotonic `ObservedAt` 的 instant `Equal` 和无秘密/运行态字段；raw RFC3339 的大小写、分隔符、日期/时钟、zone 小时/分钟、小数语法及合法 offset/leap-day 矩阵；逐字段 digest 突变、golden domain/version、字段边界歧义；独立 `3/7/8` counters 与 `MaxInt64`；numeric IPv4/IPv6、IPv4/IPv6 loopback、global unicast；非法、非规范、zone、link-local、mapped、unspecified、multicast、broadcast IP；所有 binding IDs、ports、TTL 边界和 `GrantRemainingMillis=MaxInt64` 的 min 转换；provider/visitor recipient 分离；所有 required key 缺失/null；顶层和 nested binding 的 unknown、大小写别名、duplicate；全字段错类型、非整数/溢出整数、64 KiB 边界和 trailing JSON；Revocation empty LeaseID 与 ACK 拒绝空 LeaseID；visitor/HadGate=false ACK；以及 String、`%#v` 和所有公开错误的 identity/target 哨兵脱敏。

## 8. 未覆盖与非能力声明

| 项目 | 状态 |
|---|---|
| 许可、认证、网络、真实 frp/frps、数据面 | **not_run；本任务没有实现** |
| manager 的 ACK 信任、时间窗、pending 清理、`notifySync` | **not_run；本任务没有实现** |
| terminal latch、单调比较、重启 fence、生产状态恢复 | **not_run；本文仅冻结边界** |
| T4/T5 生产接线、RuntimePermit、permit/readiness | **not_run；本任务没有实现** |
| 整仓库测试、race、真机、公网、浏览器、撤销 SLA | **not_run** |
| listener、`httptest` server、socket | **未使用；全部测试只在内存中构造字节与值** |
| 安装、下载、依赖新增、push | **未执行** |
| 本地 commit | **开发子代理未执行；主代理独立复验后限定提交** |

## 9. 主代理独立复验

主代理读回协议生产实现，复核完整 13 字段摘要、TTL 先整数取 min、strict-key/null/duplicate 扫描与 raw RFC3339 检查，并修正文档 ACK 字段数量为 8。独立只读审查代理已经对初版给出 link-local、非法时区分钟及时间 roundtrip 探针；第二轮修复后，主代理重新运行同一内存探针，确认 link-local 与 `+00:60` 均拒绝、mapped 仍拒绝，FixedZone 与 `time.Now()` 经 wire roundtrip 均 instant Equal。

主代理执行：

```sh
export GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off
.cache/toolchains/go1.26.0/bin/go test -json ./internal/syncmodel -count=1 -timeout=60s
.cache/toolchains/go1.26.0/bin/go vet ./internal/privateaccess ./internal/manager ./internal/syncmodel
.cache/toolchains/go1.26.0/bin/go test -json -p=1 ./... -run '^$' -count=1 -timeout=90s
.cache/toolchains/go1.26.0/bin/go vet ./...
```

四项实际退出 **0**。完整 syncmodel 包计 **23 顶层 + 483 子测试，1 package pass、0 fail、0 skip**；其中私有集合为 15+479，其余为既有公共契约回归。全仓命令只是 **15 包 compile-only pass、0 个测试执行**，不作全仓测试主体已运行的声明。原始探针不启动 Gate、进程或 socket。

复验生产源码 SHA256：`27e19be28d7092b446662763ea59d804f0bd3df42b81707da9cbe32e0374fc97`；测试源码 SHA256：`f062f115cdf3eea376e55c0f5b54df3f96d23a81c5b4f827b992c4a5d345c041`。主代理只提交本任务两份源码及本文档，不包含忽略缓存中的探针/结果。生产可信启动、签发、monotonic permit、认证传输、ACK 信任和执行撤销均仍 **not_run**。
