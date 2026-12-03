# 私有访问 ledger v5：凭据隔离与撤销事务复核

日期：2026-12-03（Asia/Shanghai）。结论：**VERIFIED WITH CAVEATS：内部存储基础通过；生产私有访问闭环未完成**。

## 本轮边界

- grant 保留原 secret_ref，内部新增 provider_credential_ref、visitor_credential_ref；三份 Vault ref 相互不同且不得跨 grant/instance/角色复用。新增 private_relay_instances，独立 admission_credential_ref、显式 bind_port，以及单调 generation/revocation_epoch。没有自动分配、启动私有引擎或新增 instance HTTP 接口。
- v4 活跃 grant 迁移时撤销并标记 enforcement_pending，递增计数器；不为旧授权编造秘密。合法终态 legacy 记录可保留空角色 refs；RecordLease 要求完整且不同的三 refs。
- 新 HTTP grant DTO 仅延续原 credential_ref，不公开 provider/visitor 字段或值。内部 LedgerGrant、StoredResult、digest、重启恢复保留完整角色 refs；已保存响应按原 Status/ETag/Body 重放，不追溯改写历史 Body。
- 同一设备公共撤销通过调用者 SQL Tx 同时 fence 双向 grant、endpoint/service、private instance 与 tombstone；公共设备已撤销也检查私有残留，不绕过修复。Vault 生成失败和失去竞争的孤儿 ref 清理覆盖所有 grant 角色列与 instance admission；模糊提交结果不贸然删除可能已提交的引用。

## 已确认缺陷与修复

审计最初为 REFUTED：RevokeDeviceInTx 的 endpoint/service revision 在 MaxInt64 时执行加一，SQLite 转为 REAL，原实现返回 nil 并可提交。开发先保存红测 `.cache/t1-counter-precheck-red.json`，endpoint/service 两项确实失败，而非仅静态猜测。

修复在同一 SQL Tx、任何私有写入前预检六列：双向 scope 活跃 grant epoch/revision、目标设备全部活跃 endpoint/service revision、全部活跃 instance generation/revocation_epoch。必须 `typeof='integer'` 且 `1 <= value < MaxInt64`；不满足则 ErrLedgerConflict，由外层回滚公共设备、audit 与全部私有变更。预检和更新共享同一 provider/visitor targetScope。没有用截断、归零或饱和计数掩盖耗尽。

新增真实 BeginTx/sentinel/显式 Rollback 回归：六列 × MaxInt64/REAL 共 12 个异常子用例；核对 typeof/quote、其他授权及各 revoked/revoked_at、instance、tombstone、sentinel。persist 外层测试直接调用 Store.RevokeDevice，覆盖 endpoint/service 耗尽及公共设备/audit/私有快照整体不变。

## 独立验证

主代理运行最终 T1 快照与最终 gate 测试 helper：

```sh
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go test -json -p=1 \
  ./internal/privateaccess ./internal/manager ./internal/persist -count=1 -timeout=120s
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go vet \
  ./internal/privateaccess ./internal/manager ./internal/persist
```

全部退出 0；**255 pass events、0 fail、1 skip，顶层 150 pass、1 skip；三个 package 均 pass**。skip 为 Linux 上 Windows Vault 专项，非故障。包括实际执行的 manager HTTP 角色 ref 字段名及值负向断言，而非仅编译。忽略缓存证据 `.cache/review/private-t1-current-independent.json`；事件数包含子测试，不能写成 255 个独立顶层测试。

第二审计代理只读复核后结论更新为 VERIFIED WITH CAVEATS，并独立以显式文件列表执行撤销事务、persist 实际撤销路径、迁移/refs/instance/replay 指定用例，三项退出 0。这些显示 command-line-arguments，不冒充整包测试；开发方多轮 120/75/168 pass 也不计入主代理上述独立统计。

## 保留边界

异常计数器 12 项矩阵以 provider 为目标；visitor 覆盖正常双向 fence，尚无 visitor 各异常计数器的完整矩阵。原始历史响应保持不可变，意味着对历史已存 Body 没有追溯脱敏保证。内部模型通过不等于 F07 OpenAPI DTO 合规；本轮没有改写已拟定的外部契约。

私有生产 latest-ledger 插件适配、独立 server-only 回调认证、持久化优先租约、已认证 ACK、实例进程/gate 生命周期与重启恢复仍需后续接线。没有把公共 Tunnel/startDevice/ConfigEnvelope last-good 改为 STCP，也没有开启 private_preview。真实 STCP/TLS 握手、两设备/外部验收、撤销/断控时限与 race 保持 `not_run`。
