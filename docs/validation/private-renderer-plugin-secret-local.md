# task-15：私有 renderer / runner 插件秘密隔离本地验证

状态：**pass（仅 task-15 的生产前置配置与进程边界）**。日期：2026-12-04，Linux/amd64。本文不表示 HTTP Server Manage Plugin、latest-ledger、runtime、sync、connector、真实数据面或完整 F07/P0 已接通或验收。

## 范围与实现

只修改以下四个代码/测试文件并新增本文；没有修改 ledger、store、public renderer、public 启动流程或其他生产模块，没有依赖 `PluginCredentialRef` API 接线；子代理未自行提交。后续主代理的独立验证与限定本地集成记录见文末。

- `internal/privateaccess/frp_config.go`
  - `PrivateFRPSConfig` 新增必填 `PluginCredential PrivateSecret`，沿用 64 位 hex / 256 bit 校验。
  - token、plugin、可选 admin 的 ref 和 value 两两独立；value 按 hex 大小写等价语义判重，防止同一 32 byte 秘密以大小写别名复用。缺失、 malformed、等长非 hex、短值、同 ref、同 value、admin 复用及不安全 instance 均拒绝。
  - frps TOML 只包含环境模板：`/private-access/<安全 instance>/{{ .Envs.YUNQIAO_PRIVATE_PLUGIN }}`。插件明文只进入 `SecretJSON` 的 `YUNQIAO_PRIVATE_PLUGIN`，不会进入 Preview、String/GoString、JSON、argv 或错误文本。
  - `PrivateClientConfig` 未新增 plugin 字段；client TOML/SecretJSON 不含服务器插件秘密。client 既有 token/credential/grant/admin 判重同样覆盖 hex 大小写别名。
- `internal/frp/rendered_process.go`
  - server SecretJSON 精确要求 TOKEN+PLUGIN，可选 ADMIN；provider/visitor 注入 PLUGIN 一律拒绝。
  - 保留 duplicate/unknown/trailing JSON/size/256 bit/value 去重检查，value 去重覆盖 hex 大小写别名；固定顺序的精确环境白名单继续输出调用者原始大小写，不做规范化改写。
  - `Start`、verify 和 `--version` 的 env/fd/exec、目录、cancel、Stop、reap 逻辑未改成继承父环境；现有生命周期保证由原测试继续覆盖。
- 两个测试文件先新增失败回归，再实现；旧服务器夹具只机械补入独立的必需 plugin secret，并相应加强精确 env/path/脱敏断言，没有删除或放宽旧安全检查。

## 公共环境与官方二进制

```sh
export GO="$PWD/.cache/toolchains/go1.26.0/bin/go"
export GOCACHE="$PWD/.cache/go-build"
export GOTOOLCHAIN=local
export GOPROXY=off
export YQ_FRP_BIN_DIR="$PWD/.cache/review/frp-official/frp_0.72.0_linux_amd64"
```

实际版本与摘要：

- Go：`go1.26.0 linux/amd64`。
- frps：`0.72.0`，SHA256 `4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89`。
- frpc：`0.72.0`，SHA256 `522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e`。

只使用既有缓存，没有下载、安装或修改官方 frp。

## 先红：实现前的实际失败

```sh
"$GO" test ./internal/privateaccess \
  -run '^TestPrivateServerPluginCredentialIsolation$' -count=1

"$GO" test ./internal/frp \
  -run '^(TestRenderedProcessStrictSecretJSON|TestRenderedProcessExactRoleSecretEnvironment|TestRenderedProcessRoleLifecycle)$' \
  -count=1
```

两条命令均 **exit 1**，测试尚未进入运行阶段。编译器分别报告 `unknown field PluginCredential` / `undefined: privatePluginEnv`，以及 `undefined: renderedPluginEnv`。这证明新回归在旧实现上失败，而不是实现后补写的恒绿断言。

## 后绿：私有 renderer 与官方 parser

```sh
"$GO" test ./internal/privateaccess \
  -run '^(TestPrivateConfigIsolationAndRedaction|TestPrivateOfficialVerify|TestPrivateServerRequiresIndependentPolicyAndAdmin|TestPrivateServerPluginCredentialIsolation|TestPrivateServerCredentialHexCaseAliases|TestPrivateClientCredentialHexCaseAliases|TestPrivateRemoteEndpointRequiresExplicitTLS|TestPrivateServerBindAddressRequiresTLSBeyondLoopback|TestPrivateOfficialVerifyTLSAndSecretIsolation)$' \
  -count=1 -timeout=60s -v
```

实际结果：**exit 0**。最终用同一选择器执行 `go test -json` 并统计 test events，得到 **72 pass = 9 顶层 + 63 子测试，0 fail、0 skip**。覆盖：

- plugin missing/ref/value/malformed/short/non-hex；
- token↔plugin、admin↔token、admin↔plugin 的等 ref/等 value；
- 精确秘密 path 模板、instance 路径穿越/模板注入拒绝；
- Preview、String、GoString、配置 JSON、rendered JSON 和错误文本的秘密扫描；
- server 无 admin 时精确 TOKEN+PLUGIN，含 admin 时精确 TOKEN+PLUGIN+ADMIN；
- client renderer 没有 plugin key；原有 TLS、loopback/remote endpoint、admin 和 public listener 拒绝断言继续通过。

同一选择器使用 `-count=5 -timeout=60s` 重跑，实际 **exit 0**：

```sh
"$GO" test ./internal/privateaccess \
  -run '^(TestPrivateConfigIsolationAndRedaction|TestPrivateOfficialVerify|TestPrivateServerRequiresIndependentPolicyAndAdmin|TestPrivateServerPluginCredentialIsolation|TestPrivateServerCredentialHexCaseAliases|TestPrivateClientCredentialHexCaseAliases|TestPrivateRemoteEndpointRequiresExplicitTLS|TestPrivateServerBindAddressRequiresTLSBeyondLoopback|TestPrivateOfficialVerifyTLSAndSecretIsolation)$' \
  -count=5 -timeout=60s
```

其中 `TestPrivateOfficialVerify` 与 `TestPrivateOfficialVerifyTLSAndSecretIsolation` 实际调用缓存官方二进制的 `--version` 和 `verify`；后者及 runner 使用 `--strict-config=true`。这些进程只解析配置，没有进入 frp main 或启动监听。

## 后绿：fake runner、目录/exec/cancel/reap 与官方 verify-only

```sh
"$GO" test ./internal/frp -run '^TestRenderedProcess' \
  -count=1 -timeout=60s -v
```

实际结果：**exit 0**；JSON test events 为 **62 pass = 11 顶层 + 51 子测试，0 fail，1 skip**。唯一 skip 是 Linux 上按设计不适用的 `TestRenderedProcessNonLinuxFailsClosed`，不是插件或官方 parser 用例。

覆盖结果：

- server 缺 plugin、空对象、malformed/short/non-string plugin、duplicate key/value、unknown key、超大 SecretJSON 均拒绝；
- provider/visitor SecretJSON 注入 plugin 均拒绝；
- provider、visitor+admin、server、server+admin 的 env key/value/顺序精确匹配；
- 父测试进程预置不同的 `YUNQIAO_PRIVATE_PLUGIN` canary 后，三种角色的 fake verify/run 子进程都未继承它；`--version` 仍为空环境；
- fake 子进程观测不到秘密进入 argv/config，角色 env 无越界；
- 原有 0700 新目录、0600 配置文件、fd-bound exec、verify 失败清理、context cancel、SIGTERM→SIGKILL、同步 Wait/reap、重复 Start/Stop、exit 0 不重启和目录替换防护测试全部通过。

排除上述 non-Linux 用例后，11 个适用顶层测试连续执行五轮：

```sh
"$GO" test ./internal/frp \
  -run '^(TestRenderedProcessLifecycleAndSecretBoundary|TestRenderedProcessStrictSecretJSON|TestRenderedProcessExactRoleSecretEnvironment|TestRenderedProcessStartFailureSuppressesSecrets|TestRenderedProcessContextCancelDuringVerify|TestRenderedProcessContextCancelReapsRunningProcess|TestRenderedProcessStopEscalatesAndWaits|TestRenderedProcessRoleLifecycle|TestRenderedProcessConcurrentStartStopAndExitZero|TestRenderedProcessDirectoryOwnershipAndReplacement|TestRenderedProcessOfficialVerifyOnly)$' \
  -count=5 -timeout=60s
```

实际结果：**exit 0**。`TestRenderedProcessOfficialVerifyOnly` 只直接调用 runner 的版本、配置写入和 verify helper，明确不进入 `Start` 的真实 main 分支。

## 独立审查补充：hex 大小写别名先红后绿

主代理 diff 审查发现：64 位 hex 的大小写不同字符串可解码为同一 32 byte 秘密，旧的字符串相等判重会错误接受。补测后、修复前实际执行：

```sh
"$GO" test ./internal/privateaccess \
  -run '^(TestPrivateServerCredentialHexCaseAliases|TestPrivateClientCredentialHexCaseAliases)$' \
  -count=1 -v

"$GO" test ./internal/frp \
  -run '^(TestRenderedProcessStrictSecretJSON|TestRenderedProcessExactRoleSecretEnvironment)$' \
  -count=1 -v
```

两条命令均 **exit 1**。实际失败为：server 的 token/plugin、admin/plugin、admin/token 共 3 个别名子用例被接受；client 的三类核心凭据及 admin 组合共 6 个别名子用例被接受；runner 的 provider、visitor、server token/plugin、server admin/plugin 共 4 个别名子用例被接受。与此同时，独立且不同的大写 token/plugin/credential 正对照通过，证明红测不是把 uppercase 一概当成非法。

修复仅在既有授权源码中把 server/client value 判重和 runner `seenValues` 判重改为 `strings.EqualFold`。合法值已限定为 64 位 hex，因此这与解码后比较同一 32 byte 值等价；ref 仍按原语义精确比较。没有 lower/upper 规范化或改写输出值。

修复后同一命令均 **exit 0**：上述 13 个别名子用例全部拒绝；server/client SecretJSON 与 runner env 中的独立大写值逐字保留。扩展后的完整结果为 renderer **72 pass、0 skip**，runner **62 pass、1 个 non-Linux skip**；两组适用测试 `-count=5` 均 **exit 0**，官方 parser 与 fake runner 的验证层级不变。

## 静态检查

```sh
"$GO" vet ./internal/privateaccess ./internal/frp

git diff --check -- \
  internal/privateaccess/frp_config.go \
  internal/privateaccess/frp_config_test.go \
  internal/frp/rendered_process.go \
  internal/frp/rendered_process_test.go \
  docs/validation/private-renderer-plugin-secret-local.md
```

两条命令均 **exit 0**。最终 scoped diff 审查未发现 ledger/store/public code 改动，也未发现 client plugin 字段。

## 验证层级与未执行项

| 层级 | 状态 | 实际证据与边界 |
|---|---|---|
| 私有 renderer 纯函数/脱敏 | **pass** | 上述 72 个 test pass events；包含 hex 大小写别名独立性、原值保留与 client 不含 plugin |
| fake subprocess runner | **pass** | 精确角色 env、父环境不继承、argv/config 无秘密、目录/exec/cancel/reap 回归通过；不是官方 frp main |
| 官方 v0.72.0 parser | **pass** | 私有 renderer 和 runner verify-only 中的 frps/frpc `--version`、`verify` 均成功；只证明固定版本接受配置及环境模板 |
| 官方真实 main / socket / HTTP 回调 / STCP 数据面 | **not_run** | 本任务未启动真实 frp main、插件 HTTP 服务或任何 socket，未宣称 connected、授权执行或数据面可用 |
| browser / race / 真机 / 公网 | **not_run** | 不属于本次授权验证；没有以 parser 或 fake runner 替代 |

既存 [private-plugin-auth-v072](private-plugin-auth-v072.md) 仅作为“固定版本官方 frp 能展开该 path env”的只读实验依据，本任务没有重跑或冒领其中真实 main 结果。

## 主代理最终独立复验（2026-12-04）

结论：**VERIFIED WITH CAVEATS**，仅针对本次四个代码文件及本文。主代理已检查最终 606 行代码差异：测试改变是补入必需插件秘密、增加拒绝/脱敏/精确环境断言及 hex 别名矩阵；未发现删除或放宽旧检查。源码只增加服务器插件秘密和语义判重，没有修改 public 路径、ledger 或生命周期执行逻辑。

1. 主工作树 runner 独立执行 `go test -json -p=1 ./internal/frp -run '^TestRenderedProcess' -count=1 -timeout=60s`：**11 顶层 + 51 子测试 = 62 pass events；55 leaf pass；1 package pass；0 fail；1 skip**。唯一 skip 为 `TestRenderedProcessNonLinuxFailsClosed`。随后该包 `go vet` 退出 0。
2. 主工作树 renderer 首次复验因 task-17 先红测试先于接口文件落盘而编译失败：`AuthorizationLoaderFunc`、`AuthorizationSnapshot`、`ErrAuthorizationUnavailable` 未定义。原失败证据保留在 `.cache/review/renderer-plugin-secret-independent.json`，未覆写为绿色；当时没有执行测试用例。后续 task-18 同包先红开发仍在进行，因此没有移走、隐藏或修改其他代理测试。
3. 为复核实际将提交的独立补丁，用 `git archive` 提取已提交基线 `7987a228a9d4d79e20bb0d69b75642c1536742d4` 的 `go.mod`、`go.sum` 与 `internal/`，仅覆盖本次四个代码文件，在 ignored 临时验证树运行第 51–104 行同组选择器。renderer：**9 顶层 + 63 子测试 = 72 pass events；65 leaf pass；1 package pass；0 fail/skip**。runner 再次得到第 1 项相同统计。两包 `go vet` 退出 0；两个适用选择器各自 `-count=5` 退出 0。此隔离复验只证明基线加本补丁，不冒充 task-17/task-18 的联合验收。
4. 工具环境实际回读为 `go1.26.0 linux/amd64`，两官方二进制 `--version` 均为 `0.72.0`，SHA256 与上文一致。隔离复验 JSON 为 `.cache/review/renderer-plugin-secret-isolated-independent.json` 和 `.cache/review/runner-plugin-secret-isolated-independent.json`；缓存文件不进入提交。
5. 首次创建隔离树时，本机 Python 的 `TarFile.extractall` 不支持 `filter` 参数，准备阶段退出 1，尚未执行 Go 测试。重试保留归档成员逐一的路径边界及普通文件/目录检查后成功；该准备失败不计入测试通过。

主代理未亲自复现子代理历史的先红快照，因此第 38–49、106–124 行的先红属于子代理交接记录；上述最终绿色、五轮复跑、摘要及差异审查是主代理亲自执行的证据。真实 STCP、HTTP 插件组合、跨进程租约和设备验收仍按下表之外的原边界标记为 `not_run`。

## 并行工作区说明

一次 privateaccess JSON 计数复跑曾 **exit 1**，输出为 `internal/privateaccess/private_instance_test.go:12:2: "reflect" imported and not used`。这是 task-16 两次原子 edit 之间的短暂中间态；对应代理和主代理确认后，当时同一命令恢复为 **61 pass、0 fail、0 skip**，vet 也重新退出 0。随后独立审查补充 hex 大小写别名矩阵，扩展后的最终结果为上述 **72 pass**。task-15 未修改该越界文件，此中间失败不计为绿色结果，也不掩盖其发生。
