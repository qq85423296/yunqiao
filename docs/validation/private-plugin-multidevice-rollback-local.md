# schema6 多设备迁移中途失败整体回滚：本地 focused 验证

日期：2026-12-04。基线：`95d3473 feat: persist isolated private plugin credentials with fail-closed migration`。

状态：**本地 VERIFIED WITH CAVEATS**。task-16 只补测试与本文，不修改生产代码；主代理已独立复验，证据见第 7 节；提交以本地 Git 记录为准。

## 1. 覆盖结论

新增测试直接证明：schema5→6 按 `device_id` 处理多个 active 实例时，排序靠前的 `legacy-active` 已执行真实 instance fence 后，排序靠后的 `legacy-z-invalid` 才因关联 grant/service/endpoint revision 被拒而返回 `ErrLedgerConflict`。外层迁移随后回滚首设备已经执行的所有写入、事务内故障注入、触发器探针以及后续 DDL，最终数据库精确恢复为故障注入前的快照。

这不是“所有实例在启动前预检直接拒绝”的替代用例。目标关联 revision 在全局 instance 预检和首设备 fence 前均为 `INTEGER 1`；只有首设备的窄条件 `AFTER UPDATE OF revoked` 触发器实际执行后，才在同一事务内把后设备目标 revision 改为 MaxInt64 或 REAL。

**现生产实现无需修复即通过新增覆盖；没有人为制造生产代码红。** 本任务是补直接证据，不是缺陷修复。既有断言未删除或放宽。

## 2. Fixture 与执行顺序证据

测试复用既有 `makeLegacyV5InstanceFixture`，再加入第二个 active instance 及其 provider endpoint、service、grant。原 fixture 的 terminal instance 也保留并纳入快照。

- active 顺序经原始 SQL 断言为 `legacy-active`、`legacy-z-invalid`；terminal 行不在 active 循环中。
- 两个 active instance 的 generation/epoch、endpoint/tombstone 状态均通过迁移级预检；两个设备的关联 revision 初始都为 `INTEGER 1`。
- 触发器只在 `legacy-active` 从 active 变为 revoked，且 generation、revocation_epoch 都恰好加一时执行；它同时要求后设备目标行仍 active、revision 仍为 `INTEGER 1`，且 probe 表为空。
- 触发器先写 `legacy_v5_multidevice_probe`，再在**同一迁移事务内**把后设备指定 revision 动态改为 `9223372036854775807` 或 `1.5`。这些不是打开数据库前已经存在的坏数据。
- `OpenLedgerWithClock` 必须返回可由 `errors.Is` 匹配的 `ErrLedgerConflict`。此 fixture 中首设备和全局预检均无冲突来源，目标值又只能由首设备 fence 触发器植入，因此该错误与触发器共同构成“首设备已 fence、后设备进入 `revokeDeviceInTransaction` 并被拒”的因果证据。

六个故障子例的实际触发位置：

| 子例 | 动态污染对象 | 后设备拒绝位置 |
|---|---|---|
| grant revision max / real | `access_grants(later-grant).revision` | grant counter 检查，第一项关联检查 |
| endpoint revision max / real | `legacy-z-invalid` provider endpoint revision | grant 检查通过后的 endpoint counter 检查 |
| service revision max / real | `private_services(later-service).revision` | grant、endpoint 检查通过后的 service counter 检查 |

instance generation/epoch 没有被污染，所以不会由迁移前的 instance counter 预检提前失败。

## 3. 回滚与成功对照断言

每个故障子例在打开迁移前、失败回滚后都用原始 SQL 取完整快照并 `reflect.DeepEqual` 比较，包含：

- schema 版本、plugin 列数，以及 `sqlite_master` 中所有非内部对象的类型、名称和 SQL；
- 全部 instance、endpoint、tombstone、grant、service 行；
- operation、evidence、lease 行；
- 原始 SQL 公共 sentinel：`devices`、`relay_allocations`、`audit`；
- 触发器 probe 行。

最终结果必须保持 schema **5**、`plugin_credential_ref` 列数 **0**，所有行与 SQLite 对象定义精确等于污染前快照，probe 行数为 **0**。单独的零计数不能证明执行顺序；这里由“只能被首设备 fence 武装的 `ErrLedgerConflict`”证明触发器曾经执行，再由零 probe 和全快照相等证明该执行痕迹也整体回滚。

另有未安装故障触发器的成功对照 `TestLedgerV5MultiDeviceMigrationWithoutFaultFencesEveryDevice`：

- 正常升到 schema6，plugin 列数为 1；
- 首设备 instance generation/epoch 从 `3/4` 到 `4/5`，后设备从 `5/6` 到 `6/7`，两者均 revoked，`revoked_at` 等于注入时钟；
- 两设备 provider endpoint、service revision 均为 2 且 revoked，关联 grant epoch/revision 均为 2 且 enforcement pending，tombstone 时间等于注入时钟；
- 公共 sentinel 逐项不变。

该对照独立证明相同多设备 fixture 本身可成功迁移，而不是靠无效基础数据让故障测试假绿。

## 4. 实际命令与结果

均使用项目缓存 Go 1.26.0 和 `GOCACHE=$PWD/.cache/go-build`，`-count=1` 禁止测试缓存；没有下载、安装、commit，也没有监听 socket。

既有单设备回滚基线：

```sh
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess -run '^TestLedgerV5InstanceMigrationFailureRollsBackAtomically$' -count=1 -v
```

退出码 **0**：**1 个顶层 + 5 个子用例通过**。

新增成功对照及六个中途故障子例：

```sh
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess -run '^TestLedgerV5MultiDeviceMigration' -count=1 -v
```

退出码 **0**：**2 个顶层 + 6 个子用例通过，0 失败**，即 7 个叶用例。实际输出逐个列出六个子例全部 `PASS`。

相关 SQLite focused 复验（实际以 `-json` 输出经内存 Python 计数器统计，shell 开启 `pipefail`，未写结果文件）：

```sh
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go test -json -p=1 ./internal/privateaccess \
  -run '^(TestLedgerV5MultiDeviceMigrationWithoutFaultFencesEveryDevice|TestLedgerV5MultiDeviceMigrationFailureRollsBackEarlierFence|TestLedgerV5InstanceMigrationFencesActiveAndPreservesTerminal|TestLedgerV5InstanceMigrationFailureRollsBackAtomically|TestPrivateFenceIntegerOverflowFailsClosed|TestRevokeDeviceInTxCounterExhaustionRollsBackEveryWrite|TestRevokeDeviceInTxSQLFailureRollsBackCallerTransaction)$' \
  -count=1 -timeout=120s
```

管道整体退出码 **0**；计数器实际输出：

```text
top_level_pass=7 subtest_pass=26 package_pass=1 fail_events=0
```

即 **7 个顶层 + 26 个子用例通过**（33 条测试 pass 事件、29 个叶用例），包结果为 pass。没有运行未枚举测试。

`git diff --check -- internal/privateaccess/private_instance_test.go` 退出码 **0**。

## 5. 并行编辑协调

新增测试编辑过程中曾短暂出现 `reflect` 尚未使用，以及新增成功对照误读不存在的 `LedgerGrant.RevokedAt` 字段的编译错误；两者均已修正，最终上述命令实际通过。并行 task-15 代理已被及时通知可复跑。这些是新增测试自身的编辑中间态，不是 schema6 生产缺陷，也未借编译失败宣称生产红绿证据。

未修改 task-15 的 `frp_config.go`、`frp_config_test.go`、`internal/frp/rendered_process.go` 或其测试。

## 6. 局限与文件范围

- 只运行上述无 socket focused SQLite 测试；未运行整包、race、真实 frp、renderer/runner/runtime、插件回调、浏览器、公网或真机验收。
- 公共状态断言使用生产表名的最小原始 SQL sentinel，证明本迁移路径没有写这些表；它不是完整 `persist.Store` fixture，也不替代既有公共撤销/迁移集成测试。
- 本用例专门覆盖“首设备 fence 后事务内污染后设备 counter”的中途失败；数据库打开前已有坏 counter 的拒绝路径由既有测试覆盖，不在此重复冒充。
- 未注入真实 SQLite driver 的 ambiguous-COMMIT 或进程崩溃。
- 子代理没有执行主代理复验或提交；主代理后续独立复验见第 7 节。跨包集成不在本次 focused 复验范围。

本任务写入范围仅：

- [private_instance_test.go](../../internal/privateaccess/private_instance_test.go)：成功对照、六个中途失败子例及 fixture/快照 helper。
- 本文档。

## 7. 主代理独立复验与静态对抗审查

2026-12-04，主代理实际重新执行第 4 节相同七个顶层测试的精确选择器，并设置 `GOTOOLCHAIN=local`、`GOPROXY=off`、`GOCACHE=$PWD/.cache/go-build`，使用 `-json -p=1 -count=1 -timeout=120s`，本地原始结果保存在被 Git 忽略的 `.cache/review/schema6-multidevice-independent.json`。测试命令、独立 JSON 计数及 scoped `git diff --check` 均退出 **0**：

```text
top_level_pass=7 subtest_pass=26 leaf_pass=29 package_pass=1 fail_events=0 skip_events=0
```

主代理逐段审查新增差异；另一个 `yapy/kimi-k3.1-pro` 只读审查代理复核 trigger 时序、冲突来源、完整逻辑快照和成功对照，未发现静态 blocker。该代理没有运行测试，不将其静态判断计作第二次测试复现。

语义边界：trigger 发生于首设备 instance 行 fence 更新之后、首设备 revoke 函数返回之前；后设备检查被触发则说明首设备后续 endpoint/service 写入已经完成。既有 operation/evidence/lease 表在本 fixture 中为空，因此快照相等证明没有新增记录，并非非空历史行保持的新覆盖。公共断言仍只是最小 SQL sentinel，真实 frp、数据面、race、真机和跨包集成保持 `not_run`。
