# 私有实例插件凭据与 schema6：本地 focused 验证

开发日期：2026-12-03；主代理独立复验日期：2026-12-04。状态：**VERIFIED WITH CAVEATS：本地 focused 与独立复验通过，只读安全审查无阻断项**。

本文只覆盖 task-14 的持久化前置凭据模型。没有连接真实 frp、renderer、runner、runtime、Server Manage Plugin 或公网，没有启动服务或监听 socket，没有执行下载、安装、真实进程探测或 commit。既有 UI、browser 和 `private-plugin-auth-v072` 实验文件均未修改。

## 1. 实现与迁移决策

- `PrivateRelayInstance` 新增字段 `PluginCredentialRef`，JSON tag 为 `json:"-"`。该 ref 只进入内部模型和 `private_relay_instances.plugin_credential_ref`，不进入 JSON；既有 grant HTTP DTO 和持久化 replay body 未改。
- 新实例必须同时持有有效且不同的 admission/plugin refs。创建和 grant 写入的全局占用检查覆盖 grant 的 secret/provider/visitor 及所有 instance 的 admission/plugin，查询没有 `revoked` 过滤，因此终态记录仍占用自己的 refs。
- schema6 使用事务内 `ADD COLUMN`、非空 plugin ref 的部分唯一索引和 active credential insert/update triggers。空 plugin ref 只作为 v5 legacy 终态兼容值；active 读取和 startup reconcile 都拒绝缺失、无效或相同的双 refs。
- v5 active instance **不生成或猜测新秘密**。迁移先要求 generation/epoch 为 `INTEGER` 且 `1 <= value < MaxInt64`，并要求恰好一个 active provider endpoint、无 tombstone。满足条件后，在同一 `BEGIN IMMEDIATE` 外层事务内复用 private-only `revokeDeviceInTransaction`，原子 fence instance、endpoint、tombstone 及关联 private grant/service。
- 原 endpoint/tombstone 已不一致、任一 counter 为 MaxInt64/REAL、任一关联 private counter 无法 fence，或后续 DDL 失败时，整个迁移失败并回滚；不复活 endpoint、不删除 tombstone、不把损坏数据“修复”为 active。
- 成功迁移后重开不会重复 fence。终态 legacy 可继续保留空 plugin ref，但既有 permanent-revocation trigger 禁止复活。reconcile 仍检查 instance/endpoint/tombstone 一致性。
- 迁移只调用 private ledger 函数，不调用 public `Store.RevokeDevice`，不写 public Device、relay allocation、Tunnel、ConfigEnvelope 或 audit。
- Store 创建实例时用现有 Vault 连续生成两项独立凭据；每项 secret 为 32 字节，refs 不同。失败清理、已提交/ambiguous-COMMIT 清理保护、startup referenced-set 和 orphan 删除都同时识别 admission/plugin 两列。

## 2. 针对性红证据

实现前执行：

```sh
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess -run '^(TestLedgerV5InstanceMigrationFencesActiveAndPreservesTerminal|TestLedgerV5InstanceMigrationFailureRollsBackAtomically)$' -count=1 -v
```

退出码 **1**。实际观察：成功路径仍为 `schema version=5`；当时的 4 个故障子例（MaxInt64 generation、REAL epoch、endpoint 已撤销、tombstone 已存在）都错误地打开成功，未 fail-closed。

加入双 refs、跨角色及 JSON 断言后、生产字段实现前执行：

```sh
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go test ./internal/privateaccess -run '^TestPrivateRelayInstanceConstraintsAndDeviceFence$' -count=1
```

退出码 **1**，编译器实际报告 `unknown field PluginCredentialRef` / `PluginCredentialRef undefined`。没有通过删除 legacy active 用例、跳过故障注入或放宽原检查来取得绿色结果。

## 3. 最终绿证据

最终只枚举下列安全测试名，没有运行 manager 整包端口测试或 crash helper。为可读性，下面命令中的 `FOCUSED` 与本次实际 `-run` 正则完全相同：

```sh
FOCUSED='^(TestLedgerV1MigrationPreservesRecords|TestRegistryMigrationRollbackAndRestart|TestLedgerV4MigrationRestrictsActiveGrantsWithoutInventingCredentials|TestLedgerV5MigrationFailureAndOverflowRollback|TestLedgerV5InstanceMigrationFencesActiveAndPreservesTerminal|TestLedgerV5InstanceMigrationFailureRollsBackAtomically|TestPrivateRelayInstanceConstraintsAndDeviceFence|TestGrantRequiresIndependentCredentialReferences|TestPrivateFenceIntegerOverflowFailsClosed|TestRevokeDeviceInTxCommitIsBidirectionalAndIdempotent|TestRevokeDeviceInTxCounterExhaustionRollsBackEveryWrite|TestPrivateCredentialGenerationAndMutationFailuresCleanAllRefs|TestPrivateInstanceInternalAllocationAndVaultRecovery|TestPrivateStoreV5InstanceMigrationReconcilesWithoutNewSecret|TestPrivateStoreReconcileRejectsInvalidInstanceCredentialRefs|TestPrivateStoreRejectsCorruptInstanceGenerationAndRevocationState|TestPrivateStorePreservesReferencedAndDamagedCredentials|TestPrivateGrantRandomReferenceRecovery|TestPrivateHTTPOriginalResponseSurvivesExpiryEvidenceAndRestart|TestPrivateSchema6MigrationLeavesPublicDeviceAndAllocationUntouched|TestRevokeDevicePrivateProviderAndVisitor|TestRevokeDevicePrivateFailureRollsBackEverything|TestRevokeDeviceAlreadyRevokedRepairsPrivateLedger|TestRevokeDeviceWithoutPrivateSchemaCompatibility|TestRevokeDeviceDropMarkerProtectsPrivateInstanceOnlyDatabase)$'
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go test \
  ./internal/privateaccess ./internal/manager ./internal/persist \
  -run "$FOCUSED" -count=1 -v
```

退出码 **0**，无缓存重复结果（`-count=1`）：

| 包 | 顶层测试 | 子用例 | 最终结果 |
|---|---:|---:|---|
| `internal/privateaccess` | 11 | 24 | `ok ... 2.764s` |
| `internal/manager` | 8 | 8 | `ok ... 1.246s` |
| `internal/persist` | 6 | 9 | `ok ... 0.554s` |
| 合计 | **25** | **41** | 全部通过；折合 **56 个叶用例** |

HTTP 使用 `httptest.ResponseRecorder` 和直接 `ServeHTTP`，没有 listener。persist 测试只使用 SQLite Store 和临时目录。

## 4. 关键实际观察值

- schema5 active fixture：`generation=3`、`revocation_epoch=4`。迁移后为 `4/5`，两次打开计数相同；终态 fixture 始终保持 `7/8`、`revoked_at=11`、空 plugin ref。
- 迁移后的 active legacy instance、provider endpoint 和 tombstone 均为终态，关联 private grant 为 `epoch=2/revision=2`，private service 为 `revision=2`。
- MaxInt64/REAL、endpoint/tombstone 预检冲突均保持 schema5、plugin 列数为 0，且无部分 fence。另在 private fence 完成后注入索引 DDL 冲突，仍观察到 instance/endpoint/tombstone/grant/service、ADD COLUMN 和版本号全部回滚。
- 既有 device transaction 回归的 **12 个 Max/REAL 子用例**全部通过；生产 fence 没有把 counter 写成 REAL。故障 fixture 中既有 REAL 仅用于验证拒绝与回滚，未被当作有效计数器接受。
- Store 新实例实际 Resolve 得到两个不同的 **32 字节** secret。第二次非法分配后 Vault 只剩原实例的 **2** 项；人为留下 **2** 个未提交 orphan 后重开，两项均删除，已提交 admission/plugin 均保留。
- 对已经提交并 fence 的两个 refs 分别执行 orphan cleanup，两个 secret 仍可 Resolve，覆盖 ambiguous-COMMIT 清理所依赖的保留分支。
- v5 Store fixture 降级后只保留 admission 文件；迁移打开及再次重开后 Vault 始终只有 **1** 项，instance 只 fence 一次，plugin ref 为空且不能复活。
- active 空 plugin、active 双 ref 相同、终态 instance 与 grant 跨角色 ref 冲突均被 startup reconcile 拒绝；故障前的所有被引用 Vault 文件仍存在。
- `json.Marshal` 和 `httptest` HTTP JSON body 均不含 plugin ref 值、`PluginCredentialRef` 或 `plugin_credential_ref`。既有 grant 创建/删除 replay 在 expiry、evidence 和 restart 后保持原 Body 与 ETag。
- public Store fixture 在 private schema6 迁移前后 `Device`（含 relay 状态）深度相等，public allocation 数保持 **1**，audit 数保持 **0**。既有 public/private 双向 rollback 测试也全部通过。

## 5. 文件范围

生产代码：

- [private_instance.go](../../internal/privateaccess/private_instance.go)：内部字段、双 ref 校验/扫描和跨角色占用检查。
- [store.go](../../internal/privateaccess/store.go)：schema6、legacy private-only 原子 fence、DDL/triggers。
- [private_store.go](../../internal/manager/private_store.go)：双 Vault 生成、清理保护、重开 reconcile。

测试与机械适配：

- [private_instance_test.go](../../internal/privateaccess/private_instance_test.go)
- [ledger_device_tx_test.go](../../internal/privateaccess/ledger_device_tx_test.go)
- [ledger_atomic_test.go](../../internal/privateaccess/ledger_atomic_test.go)
- [registry_test.go](../../internal/privateaccess/registry_test.go)
- [private_recovery_test.go](../../internal/manager/private_recovery_test.go)
- [private_revocation_test.go](../../internal/persist/private_revocation_test.go)

`registry.go` 无需修改；没有改动 write scope 之外的源码。

## 6. 未覆盖范围

- 未运行任何 socket、真实 frp 进程、插件回调、端口管理、runtime/runner/renderer、浏览器或公网验收。
- 当前没有生产 instance HTTP 路由；HTTP 不泄露证据是内部模型的 JSON/`ResponseRecorder` 边界，不是新增 API。既有 HTTP replay 证据针对历史 grant DTO。
- ambiguous-COMMIT 通过“已提交双 refs + 直接执行失败清理”验证保留语义；未注入 SQLite driver 的真实 COMMIT 返回错误，也未运行使用 `os/exec` 的 crash helper。
- 未运行整包测试；只运行上面明确枚举的 25 个顶层测试。
- 尚未直接注入“前一个 device 已 fence、后一个 device 的关联 counter 失败”的多设备迁移中途回滚。现有单设备 counter、晚 DDL 故障及外层同一事务提供了对应实现依据，但不冒充该场景的直接测试。

## 7. 主代理独立验收（2026-12-04）

主代理重新枚举本文同一 FOCUSED 正则，以 `go test -json -p=1`、`-count=1`、`-timeout=120s` 独立运行三个包。实际退出码 **0**，**25 个顶层 + 41 个子用例通过，失败 0，跳过 0**，即 66 条通过事件（56 个叶用例），三个包全部 pass。原始 JSON 保存在本地 `.cache/review/schema6-independent.json`，不纳入 Git。没有开启 socket、真实 frp 或外部服务。

另由显式 `yapy/kimi-k3.1-pro` 国产模型子智能体对生产与测试 diff 作只读独立审查，核对迁移顺序、跨角色含终态唯一、私有撤销事务、Vault 清理、公共状态隔离及历史响应逐字节断言，结论为 **VERIFIED WITH CAVEATS，无静态阻断项**。该审查没有重复运行 Go 测试。主代理复查生产差异并运行 `git diff --check` 通过。上节真实 ambiguous-COMMIT 注入和多设备中途回滚覆盖缺口保留，后续真实接线与生产验收仍未执行。
