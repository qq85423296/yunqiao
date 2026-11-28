# frp 源码规模与深度重构评估

**评估日期：2026-11-25**
**评估对象：fatedier/frp v0.72.0**
**源码提交：bafec21abce5f91ae4a05b4bd19c55543c263128**

## 一、结论

**可以 Fork 和深度重构，但不建议云桥 M1 这样做，更不建议从零重写协议兼容替代品。**

推荐路线：

> **管理中心、设备模型、接入码、同步协议、审计、诊断和 UI 全部自研；frp 先通过官方二进制 + 进程管理 + Server Manage Plugins 作为可替换的数据面引擎。**

这样不是把产品做成 Frpc 皮肤，也不是被 frp 源码绑定，而是把易变的网络内核与产品控制面隔离。未来确有自有协议需求时，再替换引擎。

## 二、源码到底有多少

以下数字来自实际浅克隆 v0.72.0 并对 `git ls-files` 中的文件统计，不是凭仓库大小估算。

| 范围 | 文件数 | 原始行数 | 说明 |
|---|---:|---:|---|
| 全部 Go 文件 | 383 | 64,921 | 包含测试与测试支持代码 |
| 排除 `_test.go` | 284 | 46,218 | 仍包含 `test/` 下的 12,632 行 e2e 支持代码 |
| 核心 Go 子集 | 215 | 33,586 | 再排除 `test/` 目录；是近似核心规模，不是上游官方指标 |
| Go 测试文件 | 99 | 18,703 | 仅 `_test.go`，不含 `test/` 下支持代码 |
| Vue 文件 | 47 | 9,725 | 官方 frpc/frps 管理界面等 |
| TypeScript 文件 | 45 | 2,709 | 与 Vue 合计 12,434 行 |

其他实测：

- 557 个 tracked files。
- 89 个生产/测试支持 Go package 目录。
- `go.mod` 为 Go **1.26.0**。
- 35 个直接 Go 模块依赖，29 个间接依赖。

主要 Go 模块规模：

| 模块 | 原始行数（排除 `_test.go`） |
|---|---:|
| `pkg/` | 20,581 |
| `server/` | 6,320 |
| `client/` | 5,684 |
| `test/` 支持代码 | 12,632 |
| `pkg/config/` | 6,692 |
| `pkg/util/` | 4,238 |
| `pkg/plugin/` | 2,068 |
| `pkg/nathole/` | 1,570 |
| `server/proxy/` | 1,552 |
| `client/proxy/` | 1,443 |

结论：它不是几百万行的超大型项目，但也绝不是几百行的小脚本。真正困难的不是逐行读懂，而是维持**代理协议、连接生命周期、NAT 打洞、TLS、配置兼容、数据竞争和跨平台行为**的长期正确性。

完整数据与统计方法见 [frp-v0.72.0-source-metrics.json](../../data/frp-v0.72.0-source-metrics.json)。

## 三、许可证是否允许重构和商用

仓库使用 **Apache-2.0**。许可证允许使用、修改、再分发和商用，但需遵守条件，包括：

- 给接收者许可证副本；
- 修改文件需要显著标注已修改；
- 保留版权、专利、商标和归属声明；
- 存在 NOTICE 时按要求保留；
- 专利许可和诉讼终止条款需要遵守；
- 不获得使用其商标/产品名称暗示官方背书的权利。

因此法律上 Fork 可行，但不能把“开源”理解为“不需要保留归属或许可证”。正式分发前仍需做依赖与许可证清单。

来源：[官方 LICENSE](https://github.com/fatedier/frp/blob/v0.72.0/LICENSE)、[官方仓库](https://github.com/fatedier/frp)。

## 四、四种工程路线

| 路线 | 控制力 | 升级与维护成本 | 适用情况 | 建议 |
|---|---|---|---|---|
| **官方二进制 + 自研控制面** | 产品层完整控制 | 低，官方升级后做契约测试 | M1、自托管、多设备管理 | **首选** |
| **官方二进制 + Server Plugin** | 可控制登录、代理、连接等扩展点 | 低至中，需插件契约测试 | 设备认证、端口校验、配额、审计 | **首选补充** |
| **Fork / vendor 源码后重构** | 可改内部协议和生命周期 | 高，需要持续跟上游、跑完整回归 | 有官方插件无法实现的硬需求 | 后置，优先小 Fork |
| **从零自研 frp 替代协议** | 完全自有 | 最高，需要重新证明网络安全和兼容性 | 明确需要不兼容的自有协议且团队有长期投入 | M1 不做 |

## 五、为什么“直接 import 源码”不是更好办法

官方 `pkg/sdk/client` 主要是 Admin API 客户端，提供状态、reload、stop、读取/写入配置等能力，并不是稳定的完整隧道 SDK。

虽然源码存在 `client.NewService`，可以程序内嵌入，但它会牵出：

- `ClientCommonConfig`
- `ConfigSourceAggregator`
- `msg.ClientSpec`
- Connector
- 认证、代理、visitor 和生命周期内部模型

这意味着直接嵌入会把云桥绑定到 frp 的内部模型与版本变更上。进程边界虽然多一个进程，却比内部 Go API 边界更稳定、更容易升级和回滚。

官方 `pkg/sdk/client` 在 v0.72.0 还硬编码 Admin API 为 `http://`，因此生产封装需要自己处理 Admin TLS 和证书验证，不能直接把 SDK 行为当作完整安全方案。

## 六、官方插件能替代多少重构

官方 [Server Manage Plugins](https://github.com/fatedier/frp/blob/v0.72.0/doc/server_plugin.md) 使用 JSON over HTTP，可以拦截：

- `Login`
- `NewProxy`
- `CloseProxy`
- `Ping`
- `NewWorkConn`
- `NewUserConn`

外部服务可以允许、拒绝或修改受支持操作的内容。这足以承载很多云桥需求：

- 按设备身份校验登录和代理。
- 校验端口、域名、协议和配额。
- 记录审计、设备和代理事件。
- 修正或规范化代理参数。
- 为后续共享 frps 实例提供每设备授权层。

但插件不是万能的：

- `CloseProxy` 是关闭事件通知，不是“远程立即关闭某代理”的通用命令通道。
- 已有控制连接和工作连接的主动撤销仍需进程/节点侧生命周期管理。
- 插件可用性、超时和错误语义需要契约测试。
- 插件不能替代 TLS、密钥管理和网络安全设计。

因此很多产品差异不需要修改 frp 源码，先实现插件与进程管理即可。

## 七、云桥应该如何做到“不过度依赖 frp”

不要把“不直接依赖”理解成 M1 必须重写。正确做法是让**引擎可替换**：

```text
云桥管理中心
  ├── 设备与通道模型（自研）
  ├── 接入与凭据（自研）
  ├── 配置版本与同步（自研）
  ├── 诊断任务与审计（自研）
  └── TunnelEngine 接口
        ├── FrpEngine（首个实现）
        │     ├── frpc/frps 官方二进制
        │     ├── 进程生命周期
        │     ├── 配置生成与校验
        │     ├── Admin API
        │     └── Server Manage Plugin
        └── 未来其他引擎（按需）
```

`TunnelEngine` 至少需要抽象：

- 能力声明：协议、平台、热重载、指标、每设备隔离。
- 配置校验、生成、备份与版本。
- 启动、停止、reload、状态读取。
- 通道注册与撤销。
- 运行指标与诊断证据。
- 版本和 SHA256 校验。

这样产品核心与 UI 不需要随未来引擎替换而重写。

## 八、什么时候才值得 Fork

只有出现以下硬需求，才进入小 Fork 评估：

1. 官方插件和 Admin API 都无法实现的**协议级行为**。
2. 必须改变连接生命周期、代理注册或传输实现。
3. 必须支持一个上游不接受且无法通过插件扩展的关键能力。
4. 已有充分测试证明该需求是用户核心需求，而不是技术偏好。

即使 Fork，也建议：

- 固定上游版本与提交；
- 维护最小 patch 集，不做大面积重写；
- 保留 Apache-2.0 与归属声明；
- 建立上游同步、契约测试、e2e 和安全回归；
- 能上游贡献的通用修复优先回到上游。

### 静态源码复核发现的工程边界

这些是零 Fork 路线也必须显式处理的事项：

1. **插件 HTTP 没有硬超时。** v0.72.0 的插件客户端未设置 `Timeout`，且部分操作位于同步消息分发路径。插件应同机部署，使用本地策略缓存和短 deadline，不能同步跨地域查库。源码：[plugin/http.go](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/http.go)、[msg/handler.go](https://github.com/fatedier/frp/blob/v0.72.0/pkg/msg/handler.go)。
2. **CloseProxy 不能当可靠账本。** 它是异步事件且错误被忽略，旧关闭事件还可能晚于新代理创建。管理中心必须以持久化期望状态和周期全量对账为准。源码：[server/control.go](https://github.com/fatedier/frp/blob/v0.72.0/server/control.go)。
3. **没有通用的在线会话踢除 API。** 删除代理统计不等于断开当前数据流。要获得硬实时 kill，需要 Fork 或采用可独立停止的每设备实例。源码：[server/http/controller.go](https://github.com/fatedier/frp/blob/v0.72.0/server/http/controller.go)。
4. **不要默认依赖 Ping。** TCP 复用开启时应用心跳的默认行为需要单独核对和配置，不能直接把 Ping 当设备租约。源码：[pkg/config/v1/client.go](https://github.com/fatedier/frp/blob/v0.72.0/pkg/config/v1/client.go)。
5. **mTLS 证书 CN 不会自动成为插件里的设备身份。** 设备授权仍需每设备身份与凭据绑定，不能把“证书由 CA 签发”当作 clientID 证明。源码：[plugin/server/types.go](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/types.go)。
6. **TLS 默认值必须显式生成。** frpc 未配置 CA/system CA 时不能假设已验证服务端证书；插件 HTTPS 也应显式 `tlsVerify=true`，并用源码契约测试验证。源码：[pkg/transport/tls.go](https://github.com/fatedier/frp/blob/v0.72.0/pkg/transport/tls.go)、[plugin/http.go](https://github.com/fatedier/frp/blob/v0.72.0/pkg/plugin/server/http.go)。

因此，“零 Fork”仍需要完整的进程管理、配置对账、撤销验证和契约测试，不能只接几个插件事件就宣布完成。

## 九、什么时候才需要完全自研

只有当你明确需要以下目标之一，才值得立项：

- 完全不兼容 frp 的自有协议；
- 全新的 NAT/传输/身份模型，无法通过 frp 扩展；
- 需要完全控制实现细节并有长期网络安全维护团队；
- frp 的许可证、供应链或架构与实际业务出现不可调和冲突。

否则从零重写只是把预算从“设备管理、诊断和可用性”转移到“重复实现已有网络内核”。

## 十、建议决策

### M1

- 保留官方 frp 作为首个数据面引擎。
- 云桥控制面、UI、同步、诊断和审计完全自研。
- 使用进程管理和官方 Server Plugin 实现产品差异。
- 固定版本、校验官方 SHA256、建立契约测试。
- 现在就定义 `TunnelEngine` 接口，避免未来被绑定。
- 不做深度 Fork，不做从零重写。

### 后续触发条件

当插件无法满足核心需求时，先做最小 Fork；只有当业务明确要求不兼容协议时，才评估自研引擎。

这比直接深度重构更稳，也不会影响云桥的产品独立性。
