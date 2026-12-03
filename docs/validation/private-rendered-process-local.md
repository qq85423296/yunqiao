# 私有 frp 渲染结果执行器：本地独立复核

日期：2026-12-03（Asia/Shanghai）。状态：**基础执行器 VERIFIED WITH CAVEATS；生产私有访问集成 `not_run`**。

## 实现边界

新增 `internal/frp/rendered_process.go`，独立于公共 frp applier/supervisor；尚未接入 manager/connector 的正式私有同步或实例生命周期。它接收可信调用者提供的已渲染配置与 SecretJSON，不是任意用户配置的语义安全校验器。

- Linux 专项实现；provider/visitor 固定 `frpc`，server 固定 `frps`，执行版本要求 `0.72.0`。版本检查不是二进制真实性认证；官方归档及成员 SHA256 证据另见[协议实验](p0-private-v072.md)。
- 新建独占 0700 工作目录，以 `os.Root` 固定目录；配置文件为 0600，不接管已有目录或符号链接祖先，不使用递归删除调用者目录。
- 校验、启动均通过 `/proc/self/fd/3` 读取配置。子进程环境从空集合构造，仅传固定角色白名单的 256-bit hex 凭据；拒绝重复键、重复秘密、未知键和角色混用。配置和 argv 不包含输入秘密明文，子进程输出不向错误透传。
- 单个 runner 保留一个进程句柄；并发 Start 不能替换旧句柄，正常退出不自动重启。Stop 使用 TERM→超时 KILL，并等待唯一 Wait 完成；已发送 KILL 后等待内核回收没有独立总时限。取消 context 走关闭流程；清理失败不得被当作已完成回收。
- 本轮发现测试替身先发布 ready、后安装 SIGTERM 处理的准备竞态，已改为先安装 `signal.Ignore`/`signal.Notify`，再发布 ready；没有新增 sleep 掩盖竞态。

当前 server SecretJSON 尚无独立 server-only 插件回调凭据。生产 T3 回调接线之前必须补齐该边界；不得复用已交给客户端的 admission/provider/visitor/grant 凭据，也不得把 loopback 静态 path 当成 frps 身份认证。

## 主代理独立复验

在上述 ready 屏障修订后的最终执行器快照运行：

```sh
GOCACHE="$PWD/.cache/go-build" \
YQ_FRP_BIN_DIR="$PWD/.cache/review/frp-official/frp_0.72.0_linux_amd64" \
.cache/toolchains/go1.26.0/bin/go test -json ./internal/frp \
  -run '^TestRenderedProcess' -count=5 -timeout=90s
GOCACHE="$PWD/.cache/go-build" .cache/toolchains/go1.26.0/bin/go vet ./internal/frp
```

两项退出 0。JSON 逐事件核对：**195 pass、0 fail、5 skip；顶层 50 pass、5 skip**。skip 全部为 Linux 上的 `TestRenderedProcessNonLinuxFailsClosed`；不称为 Windows 运行验收。每轮 server/provider/visitor 三项官方 verify，五轮共 **15 次 parser verify**。本地忽略缓存原始证据：`.cache/review/rendered-process-ready-independent.json`。

复验覆盖精确 argv/env/配置 FD、权限、构造拒绝、秘密错误脱敏、verify 失败/取消、TERM→KILL、运行取消、角色隔离、并发 Start/Stop、exit 0 不重启、目录移动/替换后的固定句柄与清理。主代理另外完成 Windows amd64 `go test -c`；仅编译成功，不代表 Windows 执行支持。开发代理的 20 轮重复及 50 轮定向结果是额外证据，不计入上述独立统计。

## 明确未验证

官方测试只调用 `--version` 与 `verify`，没有进入官方引擎 main 分支或启动 listener。尚未证明 renderer→runner→官方引擎连通、TLS 握手、真实 STCP 会话、端到端撤销时限、断控时限、异机/fnOS/Windows、XTCP 或物理验收。没有进行 kill 失败/删除失败的完整故障注入；race 因缺少 C 编译器保持 `not_run`。重复测试和交叉编译均不替代这些验收。
