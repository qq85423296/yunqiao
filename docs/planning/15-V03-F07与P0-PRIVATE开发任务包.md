# V03-F07 与 P0-PRIVATE 开发任务包

状态：已分派 DSH 可用实现代理，协议实验、独立 gate 与持久账本正在实现和独立复核；正式 F07/P0 未验收。2026-12-03 更新。用户已明确使用 DSH 已分配的 AI，当前执行代理实际为 OpenAI，不将模型来源作为研发阻塞。

## 任务、目标与基线

- 主任务 `YQ-V03-F07-01`；拆分 `P0-PRIVATE-01`（官方版本协议实证）、`P0-PRIVATE-02`（逐授权 gate 与撤销）、`V03-F07-03`（资源授权与受控预览闭环）。
- 功能与验收：`V03-F07`、`V03-A07-P/N/B/R`、`P0-PRIVATE`；协议结果映射到后续 `V05-T01/T02`，不因此宣布 v0.5 功能完成。
- 用户场景：管理员为明确登记的实验设备创建私有应用，选定访问客户端与有效期，经真实官方 STCP 访问指定资源；到期或撤销阻断新连接并终止既有流。
- 实现基线：本地 `main`，`3b45f58`，交接开始时干净。只基于本地提交开发，不推送、不发布。
- 最近可达本地标签为 `v0.3.2`，指向 `9dfbd6e`；这是本地 Git 事实，不是本轮核实的线上发行状态。路线文档所述 `v0.2.2` 不可直接作为当前代码版本。
- 官方引擎锁定 frp `v0.72.0`，零 fork。Go 工具链 `.cache/toolchains/go1.26.0/bin/go`，本机版本 `go1.26.0 linux/amd64`。
- 同步封套现有 `syncmodel.SchemaVersion=1`，TCP 最低 Agent `0.3.0`；它不是数据库 schema 版本。数据库迁移基线应在首个提交前从实际表结构和初始化逻辑记录，不编造统一 schema 序号。

## 必读依据与复用点

先读[项目约定](../../AGENTS.md)、[产品定义](../../PRODUCT.md)、[协作职责](14-多角色协作任务说明.md)、[开发验收契约](01-开发与验收契约.md)、[路线与 P0 表](00-长期路线与执行索引.md)、[F07 规格](03-v0.3-通用访问与Windows.md)、[私有连接规格](05-v0.5-P2P私有连接.md)、[追踪表](13-覆盖与验收追踪表.md)、[本轮基线复核](../validation/v0.3-f01-f06-independent-review.md)。历史架构遇到与后续契约不同的 HTTP、SSH 或 Windows 范围时，采用后续明确阶段规格，不自行降低验收要求。

重点源码：[插件](../../internal/frp/plugin.go)、[配置生成](../../internal/frp/config.go)、[实例监督](../../internal/frp/supervisor.go)、[真实 TCP 测试](../../internal/frp/tcp_integration_linux_test.go)、[管理端配置](../../internal/manager/config_build.go)、[通道存储](../../internal/channels/store.go)、[迁移](../../internal/channels/migration.go)、[连接端 Runner](../../internal/connector/runner.go)、[同步模型](../../internal/syncmodel/types.go)。应用启动短期票据不是私有授权账本，不复用为持久 access grant。

上游材料：[STCP 示例](https://gofrp.org/zh-cn/docs/examples/stcp/)、[XTCP 示例](https://gofrp.org/zh-cn/docs/examples/xtcp/)、[visitor 配置](https://gofrp.org/zh-cn/docs/reference/visitor/)、[Server Manage Plugin](https://gofrp.org/zh-cn/docs/features/common/server-plugin/)。这些是规格给出的参考，在线文档不保证等于 v0.72.0；参数必须用固定版本 verify 与真实进程验证，源码只作研究，不 import 或修改。

## 前置事实与依赖

1. F01/F04 已有本地代码、自动化和回环证据；完整功能验收仍为 `not_run`。允许复用受测模块开展隔离实验，不把它们记成真机依赖已验收。
2. 当前正式通道类型是 HTTP/TCP；未发现 private-services/access-grants/STCP 的正式入口。禁止把现有 TCP 公网端口当私有授权实现。
3. 现有每设备实例归为 `purpose=public`；私有访问额外使用设备独占 `purpose=private-access` 实例：独立进程、配置、端口、策略和目录，复用同平台可执行文件。
4. admission token 只做私有实例入口认证。provider 与 visitor 独立 Login metadata 凭据，每 grant 独立 secretKey；visitor 不得注册代理。不能假设插件存在 NewVisitor 回调。
5. F07 产品只承诺“私有访问预览”、受控实验设备和 STCP。P0 对已建直连撤销的要求仍须执行；XTCP 实验成功不代表产品已提供自动选路/fallback。

## 允许写入范围与分工

DSH 当前已分配的实现代理负责编码、定位、测试和证据，准确注明实际模型来源；负责人负责规格澄清、独立复核、门禁和本地逻辑提交。执行者可用性已获用户澄清，不再等待额外国产模型路由。

- `P0-PRIVATE-01`：新增 `tests/privateaccess/` 隔离测试驱动和 `tests/fixtures/privateaccess/` 脱敏夹具；原始材料在项目忽略的临时测试区。证据新增 `docs/validation/p0-private-v072.md`。不先改正式资源/API/UI。
- `P0-PRIVATE-02`：新增 `internal/privateaccess/` 的 gate/lease/epoch 及测试；最小接入 `internal/connector/`、`internal/frp/` 的私有实例策略和进程生命周期，不重写公共实例逻辑。
- `V03-F07-03`：最小增量修改 `internal/privateaccess/`、`internal/manager/`、`internal/channels/`、`internal/controlplane/`、`internal/protocol/`、`internal/syncmodel/`、`internal/connector/`、`internal/frp/`；管理 UI 入口位于 `web/manager/`，连接端继续只读 `web/connector/`；新增接口规范 `docs/api/v0.3-f07.openapi.yaml`、验证报告 `docs/validation/v0.3-f07-local.md`，更新相关测试和追踪行。
- 新增最小 visitor 实验驱动允许独立测试目录；正式访问 Agent 构建入口若不可避免，先返回范围说明与独立角色依赖清单，由负责人记录增量任务，禁止把管理中心打入轻量客户端。
- 不修改其他项目、共享根规则；不做发布、真实系统服务、真实安装、公网暴露、支付/RBAC/完整 v0.5 客户端、生产 XTCP 选路或无关 UI 改版。

## 分阶段实施与提交门禁

### P0-PRIVATE-01：先查真实官方协议

先写可重复测试驱动与预期拒绝矩阵，再启动固定版本官方进程。至少两台 provider 的逻辑身份、两个 visitor 的逻辑身份、两套独立私有 frps 实例；记录 provider/device/client/grant/instance/endpoint/serverUser/serverName/epoch 路由表。单机多进程仅标为本地实验，不冒充两台真实设备。本地实验通过只允许进入下一阶段研发；P0 最终通过仍须两台真实 provider 和两个真实 visitor 的路由与拒绝证据，不能用逻辑身份或同机进程替代。

逐项验证 visitor-only 登录、Login metadata 实际可见字段、run_id 生命周期、NewProxy 载荷与真实角色关联、原生 visitor 签名、serverUser 前缀与精确代理命名。采集实际插件事件顺序，证明“哪些字段可用、哪些不出现”，不把原始含秘密载荷提交 Git。

固定版本源码研究见[协议复核](../research/frp-v072-private-protocol-review.md)：Login hook 早于原生认证及控制注册，首次 run_id 可空，不能以 hook 返回成功代表原生认证已成功；NewProxy 使用嵌套 `user.metas/user.run_id/user.user`，顶层 metas 属代理配置。无 NewVisitor 回调，NewUserConn.user 是 provider。原生 visitor 支持缺 run_id，签名不绑定 user/grant/run_id 且无时间戳新鲜度检查，故 provider user 必须非空，每个 grant 显式 `allowUsers=[专用 visitor user]`，禁止空项和 `*`；secretKey 不能替代角色/目标绑定。匿名负测必须有同帧有效 run_id 的成功正对照，目标计数按每个 recv 立即更新并在完成屏障后判定，不得用无效帧或超时漏计冒充拒绝。

矩阵必须包含：正确 STCP 随机挑战成功；错 metadata/角色、错 admission、错 secretKey、错 serverUser/serverName、跨实例、visitor NewProxy、伪造 provider 注册拒绝且目标无字节；两个并发授权不串流。策略缺失、缓存到期、插件失联必须拒绝新授权行为。

额外用 v0.72.0 verify/进程验证 XTCP 和 fallback 字段（`fallbackTo`、`fallbackTimeoutMs=3000`、`bindPort=-1`）；若环境无法形成真实直连，明确 `not_run`，不以 STCP 或配置解析替代。记录官方二进制版本/SHA256/大小、归档来源和归档校验；缺官方归档完整性证据不得伪称下载验证通过。

协议不成立时先提交失败证据与最小适配建议，再修正测试/实现并复跑；不得临时放宽为“token 正确就全部放行”。本阶段独立复核后，才将其身份/命名契约接入正式路径。

### P0-PRIVATE-02：逐授权 gate 与撤销

P0-PRIVATE-01 的本地协议契约须先经独立复核通过，再开始本阶段正式接入。此前只可推进独立于正式执行路径的 gate 测试与隔离实验；不得将未验证协议接入生产启动路径。先写 gate 的并发、半关闭和租约测试，再实现。每 grant 独立监听 gate，所有 provider STCP/XTCP 均只指向 gate；单次授权撤销不通过停整个共享设备实例实现，必须保持其他有效 grant 可用。

租约默认 30 秒、每 10 秒续期；本地有效期用单调时间，持久化时间不能直接成为重启后放行依据。accept/revoke 在同步边界内验证 epoch、目标和租约，撤销同时关闭 listener 与所有已接受 socket。管理端先持久化撤销/新 epoch，再投递；迟到 ACK、旧租约、重复命令不得复活授权。

在线真实持续流先传输 60 秒，撤销后 ≤5 秒目标停止收字节；控制面断开但数据路径持续时，从最后一次有效续租算起 ≤35 秒停止。记录请求、最后续租、实际断流、源端 ACK 的单调耗时与剩余连接。必须分别测 STCP 中继与实际建立的 XTCP 直连。只停止 frps 或 visitor 不能证明已有 XTCP 源端断流。

设备撤销关闭所有 gate、停止 public/private 专属实例并禁止重启；恢复、重启及旧备份不得降低 epoch。缺可信外部撤销记录时进入受限恢复，数据面默认禁用。报告区分已复现、失败、未运行。

### V03-F07-03：预览资源与授权闭环

只有已复核的协议与 gate 契约可以进入正式启动路径。前置实验未完成时，可推进模型/API 的测试与草稿，执行能力必须 fail closed，不能显示 connected。

- 创建私有应用、选择明确登记的实验客户端、设置有效期、只读连接指导、撤销入口；显示“私有访问预览”。
- `access_mode=public/private_preview`；产品状态 `draft/authorized/connecting/connected/expired/revoked`。执行单独记录 `revoking/revoked/enforcement_pending`，不得把请求写库成功当撤销完成。只有执行证据或有界租约到期证据可完成收敛。
- 新增 `private_services(id,device_id,target_ip,target_port,state)` 与 `access_grants(id,service_id,client_id,expires_at,epoch,state)`，同时满足 owner/版本/凭据引用/审计和会话执行关联；必要关联子表按跨阶段契约增量定义，避免把私钥写进通用 JSON。
- 拟新增 `/api/v1/private-services`、`/api/v1/access-grants` 的资源创建/列表/读取/修改/删除及授权撤销契约；实现前写清方法、版本条件、错误码与脱敏响应。撤销行为遵循持续会话终止契约。DELETE grant 按撤销并退役处理：先事务持久化撤销和新 epoch，再执行断流/确认，保留 grant 标识、执行记录和审计；删除 service 先级联撤销所有关联 grant。未有执行证据前返回待执行状态，不能通过物理删除绕开 gate 与租约收敛；重复 DELETE 保持幂等。
- capability `private_preview` 明确由已登记客户端/源端报告并经管理端校验；不以客户端上报替代拥有权授权。v0.3 owner 可以是单管理员，但所有入口都走相同资源授权检查，签发者不超出自身权限。
- grant、client、device、instance、session、epoch、target 与 revision 绑定；provider observed_healthy 后才能启动 visitor。`connected` 要有当前会话真实探测和资源归属证据。
- 控制凭据、public 数据 token、私有 admission、provider/visitor metadata 凭据和逐 grant secretKey 分离。安全存储或独立 0600 文件；列表/审计/预览只含秘密引用；URL、错误、日志、诊断包不泄密。
- actor/接口/目标域的 `Idempotency-Key`，请求摘要与结果持久化 24 小时，同键同载荷返回原对象，同键异载荷 409；与 `operation_id` 语义一致。事务内版本检查或 `If-Match`，冲突 409/412。列表默认 50、上限 200、稳定排序并按权限过滤。
- 未知协议拒绝；旧客户端无能力时保留最后良好 public 配置，不下发无法识别的私有配置。
- 数据库顺序事务迁移，记录实际版本基线与迁移序列；旧 HTTP/TCP ID、设备绑定、域名、enabled 和应用关系保持。测试旧库、失败回滚、重复执行、重启、并发启动。升级保留 grant ID 与 epoch，预览授权进入正式版本需再次确认。

## 测试、证据与返回格式

| 范围 | 必测结果 | 对应验收 |
|---|---|---|
| 正常 | 两 provider/两 visitor 精确路由、双向字节、provider readiness、端点回环绑定 | P0、A07-P |
| 负向 | 未授权/错密钥/过期/跨实例/visitor 注册均拒绝，目标无流量，列表无秘密 | P0、A07-N |
| 边界 | 到期边界、旧 epoch、秘密轮换、能力不足、半关闭、端口冲突与资源回收 | A07-N/B |
| 并发 | accept/revoke、续租/revoke、重复请求、版本冲突；其他 grant 不受单授权撤销影响 | A07-B |
| 恢复 | 两端重启、仅控制断网、时钟跳变、旧备份、迁移故障；无有效租约不放行 | P0、A07-B |
| 真环境 | 两台授权真实设备，真实 Linux provider + Windows visitor；官方 STCP 持续流与断流；P0 真实 XTCP 已建直连撤销单列 | A07-P/R、P0 |

本机测试前查 37000–37999 端口，优先 37000，独立临时目录、不杀占用者；浏览器与 frp 监听测试错峰。所有本地监听优先回环。Windows/fnOS 真机、系统服务和公网测试需具体设备/网络及另行授权；未提供时继续其他已授权工作并列出未运行项，不伪造通过。

每个逻辑提交前执行受影响测试与 HTTP/TCP 回归、最终 diff/秘密检查；适用时全量 Go、vet、109 项浏览器夹具、真实官方 frp、Windows 跨编译与包源静态检查。race 在缺 gcc/CGO 时标未执行。浏览器夹具不替代正式 Go 后端端到端验证。

每阶段输出：提交 hash、文件列表、测试命令/退出码、环境/平台、原始输出路径、版本/哈希、脱敏请求与插件事件、资源/实例/代理/grant/epoch/revision/字节证据、故障时间线、失败/跳过/未执行项、下一步。原始秘密文件不提交；脱敏证据持久化到各阶段验证报告，测试退出后清理进程与端口。

追踪表只更新对应证据说明；`V03-F07` 在 P/N/B/R 全部达到规格前维持 `not_run`。P0/T 门禁逐项判定，不因 F07 本地 STCP 成功打勾 XTCP 或真机结果。

## 分派状态与待提供资源

2026-12-03 用户明确“dsh 已经分配了可以使用的 ai啊”，按此使用现有 `openai/gpt-6.1-sol` 执行与独立复核，身份如实记录。已分派：`private-protocol-review`（固定版本源码研究）、`private-protocol-impl`（隔离真实协议实验）、`private-gate-impl`（独立 gate）、`private-ledger-impl`（持久账本）、`private-independent-review`（独立实验/gate 复核）。各代理写入范围隔离，集成与提交由负责人完成。

协议实验初次交付 20 项本地检查；独立复核发现目标计数器漏计部分读取后超时的数据，已退回修复并要求重跑，修复前不通过协议门禁。gate 本地真实 socket 测试独立重复 20 轮通过，race 因缺 C 编译器未运行；账本已补充同事务幂等，仍待独立复核。均不代表 F07/P0 最终验收。

真机资源另列：Linux provider、Windows amd64 visitor（F05 真机还需 Windows 11/Server 2022）、fnOS 回归设备、第二 provider/visitor、可验证实际 XTCP 直连及仅控制链路中断的网络。现阶段不要求先授权所有资源才能开始本地协议实验。

## 2026-12-03 14:02 +08:00 独立复核与生产接线门禁追加

本节只追加当前状态，保留上文历史分派、模型和测试数字。本节当前路由标称 `yapy/kimi-k3.1-pro`，路由标称不证明底层模型身份；不得据此改写历史执行者记录。

### 主代理本轮独立证据摘要

- runtime 显式文件定向测试：17 个顶层测试 × 20 轮 = **340 pass**，0 fail/skip，exit 0。
- `internal/privateaccess` 整包：**98 pass、1 skip、0 fail**，exit 0；skip 为 Linux 上的 `TestVaultWindowsFailsClosed`。
- `internal/manager` 整包：**70 pass、0 skip、0 fail**，exit 0。
- `internal/persist` 最终整包：`go test -json ./internal/persist -count=5`，**55 pass（25 顶层 + 30 子测试）、0 fail/skip**，exit 0；覆盖 drop-marker 缺失但活授权/endpoint 残留时整事务回滚。
- 全仓库最终串行测试：`go test -json -p 1 ./... -count=1 -timeout=180s`，**369 个 test pass events、2 个 test skip、0 fail**，exit 0；包级为 **15 pass + 5 个 `[no test files]` skip**。两个 test skip 是 `TestOfficialFRPIntegration` 与 `TestVaultWindowsFailsClosed`。全仓库运行时，official frp 归档缺失于默认路径 `/tmp/yunqiao-frp-v0.72.0/frp_linux_amd64.tar.gz`，因此前者跳过；这不是测试失败，也不是当时已完成真实 frp 集成。
- official frp skip 的补充复查：主代理使用项目现有 dist 中的 `.api` 归档，按已知 SHA256 校验后提取至 `.cache`，显式设置 `YUNQIAO_FRP_ARCHIVE` 和 `YUNQIAO_FRP_DIR` 单独重跑 `TestOfficialFRPIntegration`，得 **11 pass、0 skip、0 fail，exit 0**。这仅证明现有 Linux 同机官方 frp integration 测试通过，**不代表私有 F07/P0 生产接线、双真机、Windows 或外网正式闭环通过**；全仓库原始结果仍保留上述 2 个 skip，不改写为全仓库无 skip。
- persist 的旧版 **50 pass 是修复前旧快照，不能代表新 drop-marker 修复**，本轮只采用上述最终 55 pass。
- 随后 `go vet ./internal/privateaccess ./internal/manager ./internal/persist` 与 `git diff --check` 组合命令 exit 0；该记录先于本次文档追加。
- 原始事件分别位于 `.cache/review/{runtime-independent,privateaccess-independent,manager-independent,persist-final-independent,all-go-independent,official-frp-independent}.json`；缓存只作本地核对，**不提交**。详细口径见[本地实现与门禁记录](../validation/v0.3-f07-local.md)。

上述为模块级结果，不是 F07/P0 完成证明。本轮浏览器、真机、外网、Windows 实际平台和 race 全部 `not_run`；历史 browser 109/109 不是本轮新跑证据。完整 `V03-F07`、`P0-PRIVATE` 仍为 `not_run`。

### 当前实现边界与尚未开放的能力

本轮模块改动覆盖：事务内持久化并重放原始响应、注入 clock、vault 崩溃孤儿对账、设备撤销下 provider/visitor 双向同事务 tombstone 与故障回滚、Runtime 初始/轮换 `Start` 失败的归属与终止 fence，以及 manager 测试使用 37xxx 端口。它们不构成生产数据面闭环。

私有授权 API 的 **PATCH 和签名快照分页当前为 501（未实现）**。生产 engine、独立 sync、trusted policy adapter、connector 执行链路均未接通；不得宣告 `private_preview` capability 或正式验收通过。

### 后续精确依赖图：T1 → T2 → T3 → T4 → T5

**以下为 2026-12-03 记录时的待实现依赖图，不代表最新模块进度；最新状态见文末追加。** 每项完成并留下独立证据后才能进入依赖它的下一步：

| 阶段 | 必须完成的生产接线 | 通过前禁止的推断 |
|---|---|---|
| **T1 凭据与实例** | schema 新增 provider/visitor 独立凭据 refs；`private_relay_instances` 使用独立端口并持久化 generation；完成实例/generation/vault 对账，异常 fail closed | 不能把现有实验登记、秘密引用或公共实例当成已接线的私有实例 |
| **T2 renderer 与执行器** | private renderer 配置 TLS endpoint；秘密通过独立 env 交给私有进程执行器；不复用 public Applier | 不能把官方配置 verify 或 renderer 纯函数测试当成真实私有进程已启动 |
| **T3 trusted adapter / private frps** | 每次加载最新 policy；native 认证完成后才将 RunID 绑定 adapter/private frps，维持身份、目标、grant、epoch 绑定 | pre-native Login 成功不等于 native 认证成功，不等于授权已执行 |
| **T4 sync 与租约** | 独立 sync DTO；30 秒租约、10 秒续租；先 `RecordLease` 再执行；ACK 必须认证并接通 `notifySync` | 不能把数据库 lease deadline、未认证 ACK 或旧同步封套当成源端已执行/已断流 |
| **T5 connector 与能力** | provider 逐 grant gate/frpc；visitor 独立 frpc；本地 durable tombstone；重启 inert；全部完成后才宣告 `private_preview` capability | 不能仅停公共实例、仅写撤销状态或仅让进程在线就声称私有预览可用/撤销完成 |

下一轮仍须分别记录 Go 模块测试、真实官方 frp、浏览器、真机、外网、Windows 与 race；缺失一项就保持对应 `not_run`，不得以本轮 pass 计数抵扣。经主代理独立复核后按功能边界创建本地提交；不推送、不发布，真实系统安装、服务操作和公网暴露仍须另行取得用户确认。

## 2026-12-04 模块提交与下一阶段门禁追加

保留上述历史记录，不将模块完成改写为生产接线验收。按用户后续要求，新建开发子代理显式选择 `yapy/kimi-k3.1-pro`；现有相同国产路由代理继续工作，主代理负责分解、独立检查、复验和限定本地提交。路由标签不作为底层模型身份的独立证明。

| 阶段 | 已独立验证的模块 | 当前缺口 |
|---|---|---|
| T1 | schema6 独立 server plugin ref、全局角色 ref 隔离、遗留活动实例 fail-closed 迁移、多设备迁移回滚 | manager 私有实例生产生命周期仍未接通 |
| T2 | 私有 renderer 的 server/client 环境隔离、独立 plugin secret、进程执行器；本地提交 `c4ba3da` | renderer/runner 单元测试及官方配置验证不是可信实例启动接线 |
| T3 | 单 readTx 加载 durable policy/五角色秘密：`ec51a96`；fresh load→plugin auth→RuntimePermit→Policy 的逐操作适配器与永久 RunID conflict fence：`9d4b517` | 生产 RuntimePermit、manager 私有 frps handler/listener 和旧控制真正关闭仍未接线；Login 不是 native auth/connected |
| T4A | 独立完整绑定/lease/revocation/ACK wire、严格 JSON、摘要、raw RFC3339/IP 验证：`849dd8f` | DTO 不签发许可、不认证传输、不接受执行 ACK 为可信事实 |
| T4B | task-20 已独立复验并限定提交 `690be2a`：同一 readTx 返回完整 wire binding 与授权快照，包含 ServiceRevision/真实 VisitorDeviceID；严格 wire target 转换不改变旧 loader | 仅 durable loader；尚无签发、可信启动、permit 或生产认证传输 |
| T4C | 已完成只读设计复核：可信 current frps Start + 实际 process-local issuance/monotonic deadline | 待开发、待生产接线，不得以设计或 fake permit 声称实现 |
| T5 | 既有 inert Gate、协调器、持久账本模块保留 | connector 独立私有进程、持久 terminal fence、认证 revoke/ACK、实际数据流截止尚未串联 |

### 本轮独立复验口径

- 授权加载器冻结树：15 顶层 + 165 子测试、2 packages pass、0 fail/skip；最初漏 `web/` 的 setup failure 保留，补依赖后的成功另存。见[授权加载器记录](../validation/private-authorization-loader-local.md)。
- 适配器冻结树包含原始 alias probe 和新增旧绑定 teardown probe：16 顶层 + 101 子测试、0 fail/skip。记录原先误接受大小写 secret aliases，以及误对 incoming 而非 old binding 发 teardown 的 RED/GREEN，不隐去初版错误。见[插件适配器记录](../validation/private-plugin-adapter-local.md)。
- syncmodel 完整包：23 顶层 + 483 子测试、0 fail/skip；私有集合为 15+479。新增拒绝 `±00:60`、逗号小数及 link-local；非 UTC/monotonic 时间只保证 instant Equal。见[私有协议记录](../validation/private-wire-contract-local.md)。
- T4B 与旧 T17 联合：主代理单轮 27 顶层 + 273 子测试、五轮 135+1365，均 0 fail/skip；单轮 T4B 子集为 12+108。另通过 wire 定向回归、三包及全仓 vet。第二国产代理只读审查未见生产阻断项。第五 resolver 屏障未记录逐查询事务身份，结论结合源码同 Tx 审查，不能称为对所有拆事务假实现的完备检验。见[完整绑定加载器独立复验](../validation/private-lease-authorization-local.md#7-主代理独立复验与第二审查)。
- 全仓 `go test -json -p=1 ./... -run '^$' -count=1 -timeout=90s`：15 包 compile-only pass、0 测试执行、0 fail；`go vet ./...` 退出 0。T4B 提交前再次独立执行通过；这不是最新全仓测试主体的执行结果。

### T4C 开发约束

1. expected instance/device/generation/revocationEpoch 必须源自 manager 账本与自身启动协调器，而非 provider 请求或 snapshot 自证；发布启动记录必须同实际 `RenderedProcessRunner.Start` 成功返回绑定，停机、自然退出和新 boot 都撤销旧许可。
2. 配置指纹必须覆盖实际 TOML **及有效 token/plugin/admin 环境值**，并分别绑定预期 Vault refs；只哈希 env 模板 TOML或只比 refs 无法证明实际进程配置一致。秘密与其环境不得写日志。
3. 只有可信启动与当前进程实际成功 issuance 同时存在才可 permit。provider 已认证 + `RecordLease` 自身仍不足；数据库 lease deadline、snapshot、进程 Running 各自都不是授权证据。
4. loader readTx 完成释放后才进入 ledger/runtime；registry 锁内不得调用 SQL/ledger/Vault。对启动/签发竞争采用先捕获 boot、锁外持久化、回锁重新核对 boot 的方式，错配 fail closed。
5. GrantID 作为不可逆 terminal latch 的键，保留完整绑定。到期、撤销、绑定冲突、实例停止/重启后，新 LeaseID、更高 epoch、wall 回拨均不得复活原 GrantID；恢复需新 GrantID 及完整新授权链。重启不从 durable lease 恢复许可。
6. wire 对 mapped IP 比现有 Gate 更严格，T4B 明确拒绝，不能静默 Unmap 或放宽。ACK 结构验证不清 pending，只有可信源端 owned-Gate 关闭、Done、零活动连接及认证完整匹配后才可作为执行证据。
7. `LeaseIssuance` 若新增，必须是字段非导出的 opaque process-local 值，并由当前 Ledger 验证实例身份、当前成功签发 serial、grant/device/epoch 和实际内存双 deadline；可构造的 exported tuple/deadline 不是 provenance。普通复制旧值、同 tuple/同 deadline 重签、不同 Ledger 实例、重启恢复均须拒绝；序号耗尽 fail closed。该 API 尚未实现。
8. monotonic deadline 直接保留 `time.Time` 内存值，不经 UTC/UnixNano/JSON 往返重建；生产 `time.Now` 与仅 wall 的 fake clock 分别记录。正常同绑定续租的发布/Permit 并发必须区分“旧签发证据被合法新签发取代”与真正 binding/boot 冲突，避免每次续租都误触永久 terminal；但旧证据也绝不能覆盖新 serial。Close 后旧 Ledger 证据失效及所有撤销路径的内存失效需明确测试，不能只验证静态 tuple。

本轮没有 push/发布、安装、服务修改或公网暴露。真实官方 frp 私有完整接线、跨设备 Linux/fnOS/Windows、30 秒租约/10 秒续租、撤销≤5秒/控制链路丢失≤35秒、XTCP、race 均仍 `not_run`；完整 `V03-F07` 与 `P0-PRIVATE` 保持未验收。
