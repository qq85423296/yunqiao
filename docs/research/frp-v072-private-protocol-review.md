# frp v0.72.0 私有协议独立静态审查

审查身份：DSH 分配的 OpenAI 研究代理（gpt-6.1-sol），独立只读研究；只新增本报告，不实施业务代码、不提交 Git。审查对象固定为官方 `v0.72.0` 标签和本地既有实现。本文是源码证据，不是真实进程验收报告；**P0-PRIVATE 与 F07 不得据此标记通过**。

## 结论与需先修订的契约

零 Fork 路线可以继续，但现有公共 HTTP/TCP 插件不能直接充当私有 provider/visitor 授权器。进入正式契约前，至少明确以下事项：

1. 首次 `Login` 插件收到的 `run_id` 可以为空。插件调用发生在 frps 生成 RunID、校验原生认证以及完成 Login 之前。因此“Login 事件立即绑定最终 run_id 并证明会话建立”不成立。应区分 metadata 凭据验证、待确认会话与后续已见会话；不可把收到 Login 当作成功连接 ACK。
2. `NewProxy.content.user` 是嵌套对象 `{user, metas, run_id}`，其 metas 来自控制连接 Login；`content.metas` 是代理自己的 metadata，不能替代已认证 Login metadata。provider 必须验证嵌套身份、role、实例、设备、epoch、会话凭据与代理白名单；visitor 的任何 `NewProxy` 都拒绝。
3. 官方没有 `NewVisitor` Server Manage Plugin 操作。`NewVisitorConn` 是消息类型，不能当插件回调。STCP 的 `NewUserConn.user` 是 provider 身份，不能用它识别 visitor。
4. 每个 grant 的 provider 代理必须设置显式 `allowUsers = [该 grant 的非空 visitor user]`，禁止 `*` 和空串；同时保持 provider user 非空、与 visitor user 分离。官方保留不带 run_id 的访客入口，该入口的 visitorUser 为空；不能把“visitor 一定先通过 Login”作为无条件服务器保证。
5. `serverUser` 是定位 provider 命名空间，不是 visitor 身份，也不是授权凭据；`serverName` 是该命名空间内的原始代理名。生成配置必须显式指定 provider 的 `serverUser`，防止默认落到 visitor 自己的 user。
6. `fallbackTimeoutMs = 3000` 是项目显式配置值；上游默认是 1000。`fallbackTo` 指向本地 visitor 名称，`bindPort = -1` 可用于只接收转交的 STCP visitor。源码支持不等于已验证真实 XTCP 打洞或跨设备回退。
7. 插件新请求拒绝、删代理、关闭监听器、停止 frps 都不能作为“所有既有 STCP/XTCP 目标流已按时切断”的充分证据。grant 专属源端 gate 必须跟踪并关闭已接收 socket，租约必须由源端单调时钟执行；真实 XTCP 已建立直连必须单独验收。

## 证据获取与边界

已阅读仓库 [AGENTS.md](../../AGENTS.md)、[开发任务包](../planning/15-V03-F07与P0-PRIVATE开发任务包.md)，以及下述本地配置、插件与监督器关键路径。遵循官方二进制、配置、插件和进程集成；没有修改或 import 上游内部包。

官方源码通过 GitHub Contents API 按 `ref=v0.72.0` 读取 JSON 并解码 base64，报告引用相同标签的网页路径。直接 raw 下载多次连接重置，改走 API 后成功。读取外部源码未执行外部代码。标签引用可能被仓库维护者移动；本报告不替代发行压缩包 SHA256、大小、来源及内部二进制版本验证，也没有把源码 blob SHA 当作二进制 SHA256。

没有运行 frps/frpc、Go 测试、系统安装、端口服务或真实网络实验；没有生成进程回调、字节数或撤销耗时证据。其他并行代理产生的验证文件和源码不构成本报告已独立验证的内容。

## STCP 的真实登录与访问链

### 正常官方客户端路径

[client/visitor/visitor.go:169 起](https://github.com/fatedier/frp/blob/v0.72.0/client/visitor/visitor.go#L169) 的 `dialRawVisitorConn` 获取当前控制连接的 RunID，构造 `NewVisitorConn`，字段包括 `run_id`、目标 `proxy_name`、timestamp、sign_key、加密与压缩开关。该路径发送当前客户端会话的 RunID，并非每次目标 TCP 连接重新发送 Login。

[server/service.go:535–585](https://github.com/fatedier/frp/blob/v0.72.0/server/service.go#L535) 对 Login 调用插件，成功后才进入 `RegisterControl`。[RegisterControl:868–895](https://github.com/fatedier/frp/blob/v0.72.0/server/service.go#L868) 在 RunID 为空时生成，再验证 RunID 和原生认证。成功 LoginResp 才携带最终 RunID。插件可能看到后来因原生认证失败而没有完成的 Login。

[RegisterVisitorConn:974–1000](https://github.com/fatedier/frp/blob/v0.72.0/server/service.go#L974) 对非空 RunID 查找可接纳的 control，并使用其 user；协议版本也须匹配。**相同函数保留 RunID 为空的旧版本兼容分支，直接以空 user 准入下一层**。因此插件 Login metadata 不是所有原生 visitor 消息的必经点。完整防线需要非空、隔离的 user、显式 allowUsers、独立 secretKey、独立实例及源端 gate。

### 签名与消息字段

[消息定义](https://github.com/fatedier/frp/blob/v0.72.0/pkg/msg/msg.go#L163) 中 `NewVisitorConn` 只有 `run_id`、`proxy_name`、`sign_key`、`timestamp`、`use_encryption`、`use_compression`；没有 grant ID 或 Login metadata。请求类型字节为 `v`，响应 `NewVisitorConnResp` 类型字节为 `3`，响应字段为 `proxy_name` 与 `error`，见[消息类型表](https://github.com/fatedier/frp/blob/v0.72.0/pkg/msg/msg.go#L31)。

[util.GetAuthKey:50–55](https://github.com/fatedier/frp/blob/v0.72.0/pkg/util/util/util.go#L50) 算法是 `hexLower(MD5(secretKey || decimal(timestamp)))`，并非 HMAC，不把 user、grant、proxy_name 或 RunID 纳入该摘要。[server/visitor/visitor.go:66–108](https://github.com/fatedier/frp/blob/v0.72.0/server/visitor/visitor.go#L66) 使用目标监听器的 secretKey 校验摘要，再精确检查 allowUsers 或通配符。在这个准入函数中没有 timestamp 新鲜度检查；不能称它为短期、一次性或抗重放凭据。项目应依赖独立高熵 grant secret、会话/用户隔离、租约与撤销门控，不改变上游协议算法。

原生 v1 JSON 帧由 [frp 的 ctl.go](https://github.com/fatedier/frp/blob/v0.72.0/pkg/msg/ctl.go) 委托给 [go.mod 锁定的 golib v0.8.2](https://github.com/fatedier/frp/blob/v0.72.0/go.mod#L8)。[golib pack.go:50–65](https://github.com/fatedier/golib/blob/v0.8.2/msg/json/pack.go#L50) 为：1 字节消息类型 + 8 字节大端有符号 int64 JSON 字节长度 + JSON 内容；[process.go](https://github.com/fatedier/golib/blob/v0.8.2/msg/json/process.go#L30) 拒绝负长度，默认最大 10240 字节。这只描述消息层；TLS、tcpMux、wire v2 等外层包装须与服务端匹配。任何手工无 RunID 负测都必须用同包装的有效 RunID 正对照，否则连接失败不能证明策略生效。

### 命名空间与 allowUsers

[naming/names.go:25–32](https://github.com/fatedier/frp/blob/v0.72.0/pkg/naming/names.go#L25) 的 `BuildTargetServerProxyName(localUser, serverUser, serverName)`：serverUser 非空时返回 `serverUser + "." + serverName`；否则使用 localUser 前缀。user 为空则不加前缀。不要对 serverName 手工重复拼 provider 前缀。

[server/proxy/proxy.go:201–214](https://github.com/fatedier/frp/blob/v0.72.0/server/proxy/proxy.go#L201) 在 allowUsers 省略时默认为 provider 自己的 user。provider/visitor 分离时，仅有相同 secretKey 仍会因不同 user 被拒绝。反过来，空 provider user 配合默认 allowUsers 会允许匿名 user；`allowUsers=["*"]` 则放开该检查。生产配置应禁止这两种状态；`NewProxy` 插件也应验证提交的 `sk` 和 `allow_users` 符合 grant 策略，不能只校验名字和类型。字段转换见 [STCPProxyConfig](https://github.com/fatedier/frp/blob/v0.72.0/pkg/config/v1/proxy.go#L444)。

`serverUser`/`serverName` 只是目标索引：错误值通常找不到代理，但若恰好命中另一代理，安全性依赖该目标的 secretKey/allowUsers/gate。因此跨实例与跨 grant 的错误命名用例必须实际证明目标零字节。

## Server Manage Plugin 的能力与 run_id 限制

[插件操作常量](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/plugin.go#L21) 只有 Login、NewProxy、CloseProxy、Ping、NewWorkConn、NewUserConn；[Manager](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/manager.go) 也没有 NewVisitor 注册链。

| 操作 | 官方身份结构 | 可作何用及限制 |
|---|---|---|
| Login | 顶层 `user:string`、`metas:map[string]string`、`run_id`；嵌入 msg.Login，另有 client_address | 验证角色凭据与实例策略；首次 RunID 可空，且在原生认证前调用；不是成功登录 ACK |
| NewProxy | 嵌套 `user:{user,metas,run_id}` + msg.NewProxy | 绑定已见 provider 身份、epoch 与会话，校验精确代理与 grant；拒绝 visitor 角色 |
| Ping | 嵌套 UserInfo + msg.Ping | 观察已运行 control 的身份与 RunID；其时间与成功 Login 之间仍不能凭空假设严格同步 |
| NewWorkConn | 嵌套 UserInfo + msg.NewWorkConn | user 信息取自选中的 control；没有目标代理标识，不应假装是每代理 gate |
| NewUserConn | `user:UserInfo`、proxy_name、proxy_type、remote_addr | user 是代理 provider 的身份；可按代理拒绝新目标连接，不能读取 visitor Login metadata |
| CloseProxy | 嵌套 UserInfo + proxy_name | 关闭通知、清理线索；不是撤销既有数据流的可靠 ACK |

结构证据：[types.go:34–70](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/types.go#L34)。NewProxy 的 UserInfo 来自 [control.loginUserInfo](https://github.com/fatedier/frp/blob/v0.72.0/server/control.go#L667)，其 metas 从 LoginMsg 复制，见[调用路径](https://github.com/fatedier/frp/blob/v0.72.0/server/control.go#L744)。STCP 共用的 [NewUserConn 调用](https://github.com/fatedier/frp/blob/v0.72.0/server/proxy/proxy.go#L272) 明确使用 `pxy.GetUserInfo()`。

建议契约不要要求不可观测的“Login 自动回填最终 run_id”：可用插件受支持的内容改写能力分配服务端生成、经格式校验的会话 ID，或在后续可信事件中完成绑定；这两条都只是待独立验证的适配方案。不能把任意客户端自报非空 RunID 当授权凭据；重连、同 RunID 替换、失败 Login 的待确认记录和插件重启后的缓存必须设计失效语义。对 visitor-only 会话尤其不能依赖本不应发生的 NewProxy 才完成授权。

插件不可用时配置为拒绝新操作可形成入口保护，但这不会自动关闭已经建立的数据流。CloseProxy 还是异步通知，见 [control.go:675–688](https://github.com/fatedier/frp/blob/v0.72.0/server/control.go#L675)。

## XTCP fallback 与撤销

[VisitorBaseConfig](https://github.com/fatedier/frp/blob/v0.72.0/pkg/config/v1/visitor.go#L29) 说明 BindPort 小于零时不绑定外部端口，只接受其他 visitor 转交，SUDP 不支持此用法。[visitor 校验](https://github.com/fatedier/frp/blob/v0.72.0/pkg/config/v1/validation/visitor.go#L47) 拒绝 0；[STCP Run](https://github.com/fatedier/frp/blob/v0.72.0/client/visitor/stcp.go) 仅在 BindPort > 0 时创建普通监听器，并运行内部监听器。

[XTCP 配置与 Complete](https://github.com/fatedier/frp/blob/v0.72.0/pkg/config/v1/visitor.go#L143) 含 fallbackTo、fallbackTimeoutMs；默认后者 1000ms。[XTCP handleConn:139–198](https://github.com/fatedier/frp/blob/v0.72.0/client/visitor/xtcp.go#L139) 在配置 fallbackTo 时以该超时等待 openTunnel，失败后调用 TransferConn 指定本地 visitor。成功建立后进入 Join；代码不表示已建立连接运行中失败后自动无损切换。3000ms 是等待打洞隧道打开的配置超时，不是端到端固定回退完成 SLA。

[STCP Close](https://github.com/fatedier/frp/blob/v0.72.0/server/proxy/stcp.go#L43) 关闭 BaseProxy 及 visitor listener；[BaseProxy.Close](https://github.com/fatedier/frp/blob/v0.72.0/server/proxy/proxy.go#L137) 遍历监听器关闭。仅凭这些语句不能证明 accepted socket 都已关闭。XTCP 数据可走 provider/visitor 直连，停止协调 frps 更不能证明直连数据终止。

必须保留任务包的 grant 专属源端 gate：每条流都经过对应 gate；撤销/租约到期同时关闭 listener 和 accepted sockets；persist revoke/新 epoch 后执行关闭，旧 ACK/续租/命令不能复活。30s 租约、10s 续租、撤销 ≤5s、最后有效续租后断控 ≤35s 均是待真实实验验证的项目要求，本文没有测得这些值。两个 grant 同时连同一 target 时，撤销一个不能依赖停止共享 frpc/frps，必须证明另一个继续运行。

## 与本地既有实现的差距

- [plugin.go:251 起](../../internal/frp/plugin.go#L251) 解析顶层 RunID/Metas；[officialPluginUser:428](../../internal/frp/plugin.go#L428) 接受字符串或嵌套对象，但仅取 user 字符串，忽略嵌套 Login metas/run_id。[authorize:355](../../internal/frp/plugin.go#L355) 按 active policy、设备 user/epoch 与公共代理授权，Login/Ping 用户匹配即放行；没有 provider/visitor role 与会话绑定。已有字段解析不能算协议接入已完成。
- [plugin.go:205 起](../../internal/frp/plugin.go#L205) 既有 policy 仅支持 http/tcp；[配置生成:263](../../internal/frp/config.go#L263) 设 DeviceUser，代理生成仍走公共 HTTP/TCP。不能把新增 stcp 字符串等同于完成 grant 的 secretKey、allowUsers、命名空间、gate 和独立进程隔离。
- [config.go:151 起](../../internal/frp/config.go#L151) 的插件 ops 六项与官方一致，没有 NewVisitor；现有列表本身不能提供缺失的 visitor 回调。
- [plugin_test.go:12 起](../../internal/frp/plugin_test.go#L12) 使用合成内容；即使已有嵌套 user 测试，也不等于验证 Login metadata、最终 RunID、真实 callback 顺序或实际目标零字节。
- [supervisor.go:365 起](../../internal/frp/supervisor.go#L365) 的 SetLifecycle/Revoke 为实例标记撤销、推进 epoch 并 Stop，适合作为设备实例停机基础；它不是逐 grant 已建立 STCP/XTCP 数据流终止的验收证据。

这些结论针对审查时已有公共实现；不评价其他代理正在新增的私有实现，也不修改它们。

## P0 真实验收应补入的用例与记录

以下全部为 **not_run（本审查未执行）**，不能用静态阅读或模拟替代：

| 验证项 | 必须观察的结果 |
|---|---|
| 两 provider / 两 visitor / 两专属 private-access 实例 | 独立配置、进程、端口、策略目录；记录实例、设备、grant、client、epoch 与 endpoint 映射 |
| 首次 Login、重连、失败原生 token、同 RunID 替换 | 脱敏原始回调顺序；区分插件看见 Login 与真实 LoginResp 成功；最终 RunID 与后续 UserInfo 一致 |
| 无 RunID 原生 NewVisitorConn | 有效帧正对照；grant allowUsers 非空专属访客时匿名失败、目标零字节 |
| 正确 admission token + 错/缺 metadata；角色伪装 | 独立角色凭据仍阻止授权；visitor 不能注册任何代理 |
| 错 secretKey / serverUser / serverName / 跨实例 / 跨 grant | 随机 challenge 的目标接收字节数为零；不能只看客户端错误文本 |
| NewProxy 修改 sk/allow_users；代理顶层 metas 冒充 Login metas | 插件验证精确 grant 策略并拒绝越权字段 |
| 缺失/过期策略、插件不可达 | 新授权拒绝；既有流由源端 gate 租约截止，无控制面续租不延长 |
| STCP 已建立 60s 后撤销与断控 | 对应 grant 流分别 ≤5s、≤35s 截止；另一 grant 持续成功 |
| 实际 XTCP 直连建立 60s 后撤销与断控 | 与 STCP 分开记录；无可证实直连则 not_run，不能称通过 |
| XTCP 失败转交 STCP visitor | 显式 3000ms、目标 fallbackTo、STCP bindPort=-1；测实际时序与目标数据，区别成功直连 |
| device revoke 与重启恢复 | 公共/私有进程与 gate 停止、禁止拉起、旧 epoch/ACK/续租不复活；可信撤销记录缺失时受限恢复 |

每次真实实验须保留官方版本、二进制 SHA256/大小/来源、命令与退出码、脱敏配置与插件事件、目标收发字节、单调时间线和 skip/not_run 原因。同机多身份只能作为本机协议实验，不能替代 Linux/fnOS、Windows amd64 visitor、第二设备与实际打洞网络的验收。
