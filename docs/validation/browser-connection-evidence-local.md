# 本地浏览器与连接状态独立复验

日期：2026-12-03。结论：**VERIFIED WITH CAVEATS**，仅限下述隔离测试；真实公网转发、双设备与系统安装验收仍为 `not_run`。

## 修复依据

上一轮 production 浏览器 27 条断言通过，但人工查看连接端截图时发现：管理端使用 `-skip-engine-start`，连接端仍显示 frp“已连接”。代码把 `engineState == running` 直接赋给 `frpConnected`，因此旧绿色报告不能证明连接状态正确。

修复后 `/api/status` 与 `/api/health` 均输出 `frpConnectionState: unverified`、`frpConnected: false`；进程仍可为 `running`，管理连接仍可为 `online`。当前没有独立、经认证的 frp 控制连接证据；该布尔值为 false 也不表示已经证实断开。

连接端 UI 显式连接枚举优先于 legacy 布尔值。`unverified`、空值、未知枚举显示“未验证”；仅新字段缺失时兼容旧布尔值。公开状态说明见 [开发说明](../development.md)。

## 独立复现结果

| 层次 | 实际执行 | 结果 |
|---|---|---|
| Go 连接端整包 | `go test -json -p=1 ./internal/connector -count=1 -timeout=120s` | 56 个 Test pass 事件，0 fail、0 skip |
| 新回归重复执行 | `go test -json ./internal/connector -run '^TestAgentRunningEngineDoesNotProveFRPConnection$' -count=10 -timeout=30s` | 10 pass；status/health 均为 unverified，进程 running、管理 online 保持独立 |
| Go 静态检查 | `go vet ./internal/connector` | exit 0 |
| Node fixture/CDP | `node tests/browser-ui.mjs` | 119/119；基线 109 条保留，增加 3 条草稿保护与 7 条枚举/legacy 组合 |
| Go/SQLite 正式后端/CDP | `node tests/browser-production.mjs` | 29/29；增加真实 API 状态断言和 DOM“未验证”断言 |
| 文本与 JS 检查 | `git diff --check`、相关 JS 文件的 `node --check` | exit 0 |

工具链：项目缓存 Go 1.26.0，Node v24.22.3，既有 Chromium。执行时设置 `GOCACHE="$PWD/.cache/go-build"`；production 另设置 `GO_BIN="$PWD/.cache/toolchains/go1.26.0/bin/go"`。没有安装新工具。

fixture 只验证静态资源、交互及模拟 HTTP 契约，不是真实 Go/frp 证据。production 使用真实 Go 后端、SQLite、接入材料和连接端进程，但 `-skip-engine-start` 关闭管理端 frps 启动；连接端 frpc 进程可能运行，故仅证明状态分离与 UI/HTTP 行为，不证明 frp 已连接或代理可达。

新增 fixture 矩阵：显式 unverified/未知/空字符串配 legacy true 均显示“未验证”；显式 connected 配 false 显示“已连接”；显式 disconnected 配 true 显示“未连接”；新字段缺失时 true/false 分别显示“已连接”/“未连接”。这些是合成输入，不是实际 frp 连接事实。

## 端口与清理

- fixture：HTTP `127.0.0.1:37000`，Chrome CDP `127.0.0.1:37002`；两者均预检并在结束后确认释放。
- production：管理端 `127.0.0.1:37300`，连接端 `127.0.0.1:37301`，CDP `127.0.0.1:37000`；还预检并检查释放共 21 个固定保留端口。
- 两轮 `cleanupErrors=[]`。跟踪的子进程已 TERM/KILL 后同步等待，Chrome profile 与本轮后端临时目录已清理；现有服务未终止。
- 上述 URL 是已结束测试的记录，不是当前常驻预览地址。

## 人工检查与证据保留

主代理读取了修复前误报截图并保留副本，也读取了修复后 390px 连接端截图：管理在线、frp 未验证、引擎运行中三栏分别显示。另读取正式后端监控截图，未提供的统计显示“未提供”，外部探测失败保持失败，没有替换成成功。没有声称对全部 fixture 截图完成逐张视觉验收。

本地原始报告和截图保留在 `.cache/review/`、`.cache/browser-production/` 与本轮 fixture evidence 目录，均不纳入 Git。可提交证据为测试源码、本记录及以下源码 SHA256：

| 文件 | SHA256 |
|---|---|
| [agent.go](../../internal/connector/agent.go) | `afc5c491e5c37bb7e4fc1dad36556ea87defe93634238caf2ceffa01ca080d46` |
| [agent_test.go](../../internal/connector/agent_test.go) | `23178b3ce64e84e4c84add8fe3e3cfac5aaebf8ec9ccaf2f15dc369c7ad32ea3` |
| [连接端 UI](../../web/connector/app.js) | `64ca295b8967daf8af4fcc62bed86458c9d84c6f33483d8509e4d055fc68afb0` |
| [fixture 浏览器测试](../../tests/browser-ui.mjs) | `956ce663a5df253e62b3904a3bcd6bb8e3205cff968dbc4b71ab72ecbd7ed0a4` |
| [正式后端浏览器测试](../../tests/browser-production.mjs) | `52d04baa0452733f25e7dac885c6b8f38c1678780bad1a8d3699c55014a97691` |
| [进程清理辅助](../../tests/browser-process-helper.mjs) | `1309107f3dfbd05b26d673a92599c870cf0305098321f4b2773f0469b43b1c12` |

## 同批交互修复与范围

管理端通道表单在 Escape/遮罩点击时保留正在编辑的草稿，其他弹窗沿用关闭行为。浏览器回归保留精确五项导航及顺序检查，没有用放宽数量条件掩盖历史失败。

只读独立代码复核未发现弱化旧断言或阻断提交的问题；另记录两项后续加固：production 新增 DOM 断言目前仅检查引擎显示非空而非精确映射，正常截图与 Go 回归补充了本轮观察，但不是完整枚举覆盖；production 在最外层 try 前创建临时目录，极早期 evidence 目录创建异常可能遗留该目录，本轮正常及断言失败路径的 finally 清理证据不覆盖这种初始化失败。

Race 检测仍为 `not_run`（环境缺少 C 编译器）；Windows、真实 fnOS 安装、外部客户端、真实 STCP 数据流与撤销时限均未由本轮验证。
