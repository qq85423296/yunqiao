# 独立自动更新 Supervisor：本地实现与验证

日期：2026-12-04

范围：`internal/updatesupervisor/**`、`cmd/yunqiao-supervisor/**`、本文档。未修改 core、buildinfo、packaging、其他文档，未提交 commit。

## 结论

已实现 Linux 独立常驻 supervisor。它使用冻结的 `autoupdate.Client.Discover/Download`、`Candidate.RawManifest/Signature` 和安全解包接口，默认源由 core 固定为 **Gitee 优先、GitHub 后备**；下载镜像回退也全部留在 core。supervisor 不自行拼更新 URL、不获取新公钥、不实现 key rotation。

本地使用签名 tar 包和 Go helper 进程完成真实 `exec`、私有 Unix socket、健康握手、停止/重启和原子切换测试。没有访问真实 Release，没有安装、停止或迁移机器上的真实服务。

## 配置与命令

```text
yunqiao-supervisor init -config CONFIG -manifest FILE -signature FILE -package FILE
yunqiao-supervisor run -config CONFIG
```

- `CONFIG` 必须是绝对路径、无 symlink、supervisor 用户拥有的 0600/0400 普通文件。root 部署还要求 config、顶层 Root、顶层 DataDir 的每个现存父目录均为 root-owned、非 symlink 且非组/其他可写；init 对新建父链在创建前后各检查一次。sticky `/tmp` 不作为 root 生产父链，标准 `/etc`、`/opt`、`/var/lib` 可通过。非 root 同 UID 模式不启用这项 root 祖先限制。
- JSON 使用 `root`、`role`、`data_dir`、`public_key`、`check_interval`、`health_timeout`、`stop_timeout`、`child_uid`、`child_gid`、`args`。
- 三个时间字段是 Go duration 字符串，不是数字秒：默认分别为 `6h`、`30s`、`15s`；自动检查间隔最小 `60s`。
- `public_key` 是独立受信的 32 字节 Ed25519 公钥，经 canonical `base64.RawStdEncoding` 编码：标准 `+/` 字母表、无 `=`、43 字符。拒绝 padded、非 canonical 或错误长度。
- `role` 仅 `manager` / `connector`；当前 Linux 架构仅 `amd64` / `arm64`。
- root 运行要求 `child_uid > 0`、`child_gid > 0`；非 root 运行只允许当前 UID/GID。root 安装 unit 的最小 capability 集为 `CAP_CHOWN CAP_DAC_OVERRIDE CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_PTRACE`：CHOWN 用于 DataDir/runDir ownership，SETUID/SETGID 用于 Credential 降权，DAC_OVERRIDE 用于穿越 child-owned 0700 runDir 并连接 0600 socket，SYS_PTRACE 用于不同 UID child 的严格 `/proc/<pid>/exe` 核对，KILL 用于向不同 UID child/private PGID 发停止信号。child exec 不设置 ambient capabilities，不继承 supervisor capabilities。
- `args` 是不经 shell 的 argv，只允许 `{release}` 和 `{data}` 占位符，必须显式传递 `{data}`，不能用 `/bin/yunqiao-*` 参数替换固定主程序。`{release}` 是当前待启动版本的绝对 release 根，`{data}` 是完全外置的数据目录。
- 非 Linux 构建保留相同 API/CLI，并返回 `updatesupervisor requires linux` / unsupported；不假装支持 fnOS FPK。

`init` 允许 Root 不存在、为空，或只预置 `libexec/yunqiao-supervisor`。已有 `current`、`state.json`、`journal.json`、`releases`、`.staging`、`lock` 或未知 Root 项时拒绝覆盖。它不会停止旧服务、不会迁移旧数据。清单和 raw binary64 detached signature 是 tar 外部资产；验签后才写入 release， tar 内注入这两项会被 core 拒绝。

## 布局与信任边界

```text
Root/                         0755，supervisor/root 所有，child 不可写
  libexec/yunqiao-supervisor  独立受信安装入口（可选 init 预置）
  releases/                   0755
    <version>-<manifestSHA前16>/  0555
      bin/yunqiao-{role}      0555，ELF 机器、身份、SHA256 已验证
      bin/frps 或 frpc         0555，精确角色路径及 ELF 机器已验证
      yunqiao-version         0444，内容必须等于签名 tag
      update-manifest.json    0444，精确签名原文
      update-manifest.sig     0444，raw binary64
  current                     仅相对 releases/<合法ID> symlink
  state.json                  0600，严格 JSON、原子 rename + fsync
  journal.json                0600，staged(A,B)，原子 rename + fsync
  lock                        0600，flock LOCK_EX|LOCK_NB
  .staging/                   0711，不可写/不可列目录，只允许已知路径穿越
DataDir/                      0700，child UID/GID 所有，与 Root 互不嵌套
  run/                        0700，child UID/GID 所有
    l-<随机>/                  0700，child UID/GID 所有，每次启动新建
      health.sock             0600，child UID/GID 所有，仅 Unix socket
```

DataDir 内需要 root 权限的 run 生命周期操作全部通过 `os.OpenRoot(DataDir)` 持有的 anchor 执行：相对 `run/<id>` 调用 Mkdir、Lchown、Chmod、Lstat、RemoveAll，禁止父组件或最终 symlink 解析逃出 DataDir。bootstrap 也通过 `openDataAnchorWithoutRun` + `ensureAnchoredRunBase` 创建并验证 run base，不再对 `DataDir/run` 使用字符串 MkdirAll/Lstat/Chown/Chmod；已有 run symlink 在任何 Chown/Chmod 前拒绝。health socket identity 也通过同一 anchor 核对；字符串路径只用于 child env 和 Unix connect。即使 child 将 `run` rename 并替换为指向外部的 symlink，创建和清理也会失败，外部目录不会被 chown/chmod/remove。

staging 的 candidate 临时父目录也是 0711，candidate root 在 `--version` 预检前恢复 0555，所以 root supervisor 降权后的 child 可以穿越并执行，但不能写入。标准 Linux 跨父目录 rename 还需更新源目录 `..`，因此预检/fsync 后仅在 rename 前把源目录临时恢复为 0700；rename 成功后立即 final chmod 0555，再 fsync final 和 releases，最后才允许外层切换 current。rename 或任何 post-rename 步骤失败都会删除未提交 final、fsync releases 并保留原 error，旧 current/A 和 DataDir 不变。release 内文件只读；缓存复用仍重新验签、检查 owner/mode、ELF、`yunqiao-version`、`--version`，并对照持久化 app/engine SHA256。非 root 同 UID 模式无法形成与 root→不同 UID 相同的操作系统隔离，生产应使用独立非特权 child 身份。

配置、Root、程序、DataDir 的现有路径组件均拒绝 symlink。`state.json`、journal、release metadata 使用严格 JSON、普通文件、owner 和精确 mode 检查。公钥只来自独立配置，绝不从远端获取。

## 启动与健康契约

- 固定执行当前待启动 release 内的绝对 `bin/yunqiao-{role}`，`cmd.Dir=release`，不使用包内 start/install 脚本。
- 候选和已安装版本的 `--version` 都以相同 ChildUID/GID 执行；stdout 限 64 KiB、stderr 限 16 KiB，有超时且只输出一个严格 Info JSON。预检不继承业务秘密或无关环境。
- 业务 child 使用新私有 PGID、`Pdeathsig=SIGKILL`、Credential 降权；非 root 同 UID/GID 时不设置 Credential，避免无谓的 `setgroups` 失败。
- 每次启动产生新的 32 字节随机数（64 hex launch ID）和新 runDir，注入 `YUNQIAO_UPDATE_HEALTH_SOCKET`、`YUNQIAO_UPDATE_LAUNCH_ID`。
- 唯一健康探测是 Unix HTTP `GET /health`，请求头 `X-Yunqiao-Launch-ID`；禁止 redirect，不连接业务公网健康端口。ListenUnix 暴露路径到 app chmod 0600 之间存在初始化窗口：socket owner/mode/type 尚未满足时不发送请求、继续 poll；持续非法到 health timeout 才失败并返回最后错误，绝不 dial 未通过 identity 检查的 socket。
- 响应是匿名嵌入 Info 的扁平 snake_case JSON，加 `launch_id`、`ready:true`。逐字段比较 app、role、version、commit、release_seq、OS、arch、data_schema，并再次确认 child 仍 live、`/proc/<pid>/exe` 精确等于待启动 release binary。
- 连续 3 次健康成功才提交。测试将 poll 间隔注入为 2ms，不改变生产健康语义。
- manager schema 固定 `manager-m1-http-tcp-private-ledger-6`；connector 固定 `connector-local-state-syncmodel-1-credential-1`。schema 不同或 `rollback_safe=false` 会输出可见 `INCOMPATIBLE UPDATE` 告警，A 保持在线。
- 已安装 manifest 使用签名有效期内的验证时间复核，广告过期本身不会停止现有服务；新远端候选仍按当前时间拒绝过期。

## 自动更新、停止与恢复

1. A 健康后立即 `Discover`，之后由 ticker 驱动；每次检查/下载有 context 超时。网络错误、`ErrNoUpdate`、签名/manifest/preflight 错误不停止 A。
2. 先验证 raw manifest/signature/digest/asset，再检查持久 seen tag→digest、`release_seq` 高水位、failed digest、semver、schema 和 rollback safety。`seq < highest` 拒绝；`seq == highest` 仅在 digest 完全等于 highest digest 时允许继续后续门禁，同 seq 不同 digest 拒绝；同 tag 不同 digest 也拒绝。
3. 高水位、highest digest、seen 和 failed digest 落 0600 state；失败预检、不兼容候选和回滚后也不会因重启或旧 current 而降低高水位。Download 临时网络/context/5xx/全部镜像 hash 或 size 失败属于 retryable：持久保留 highwater/seen 防替换，但不写 failed digest，同 seq、同 digest 可在下一 tick 或 supervisor 重启后重试。`context.Canceled/DeadlineExceeded` 以及 ENOSPC、EDQUOT、EIO、EMFILE、ENFILE、EROFS 等本地环境/I/O 错误同样保持 retryable，包括 `--version` 首次 deadline 后下一 tick 成功；只有已证明的候选内容无效或 B launch/health 失败才永久 suppress 该 digest。
4. 下载、SHA256/size、safeExtract、版本文件、ELF、app `--version`、fsync 全部在 A 在线时完成。core 的 Download 自动处理已验签 mirrors，supervisor 只调用一次；typed prepare error 区分 retryable 下载阶段与 permanent 解包/预检阶段。
5. 持久 staged(A,B) journal 后才停止 A。B 启动期间 current 仍指向 A；B 健康后以临时相对 symlink rename + directory fsync 提交 current，再持久 current=B、previous=A 和高水位。旧 A release 保留。
6. B 失败时停止 B、记录 failed digest，用新 launch/runDir 重新启动 A。A 也失败则返回 `recovery_required`，不无限切换。提交中途失败保留可恢复 journal/current 事实。
7. 崩溃恢复只信 current：未提交且 current=A 时直接启动 A，绝不执行 staged B；current=B 时重新验证 B，健康则补交 state，失败则回 A。高水位不随 current 回退。
8. DataDir 从不解包、不覆盖、不恢复旧数据库。回滚只选择旧二进制，因此候选运行期间新增的撤销/ledger 数据不会丢失。

停止只持有一个 `exec.Cmd` 和一个 Wait goroutine：先 SIGTERM **自己的 child**，等待 stop timeout；超时后对私有 PGID 和 owned `os.Process` 发 Kill，再等待 Wait 确证。为同时避免数字 PGID 的 PID 复用 race 和 frp 后代孤儿，唯一 Wait goroutine 先执行 Linux `waitid(P_PID,pid,WEXITED|WNOWAIT)`（锁外阻塞、EINTR 重试），随后在同一 mutex 内完成私有组清理、唯一的 `cmd.Wait` 和 `waitReturned`。所有 numeric KillGroup、own Process Signal/Kill 与 `/proc/exe` 检查共用该 mutex；数字 PGID 只在 leader 尚未 reap 时使用，因此此时 PID/PGID 不能复用。正常 TERM 退出和意外崩溃也会在 reap 前清理 fake frp/真实后代所属私有组。`waitid` 或组清理异常会显式进入 recovery，禁止退回无同步的数字组信号。任何错误路径都保留 child ownership 直到 Wait，cleanup 失败不会遗忘 child 后直接启动另一个版本。

## 自动化测试

测试先写后实现。helper 被复制进签名 tar 作为 role binary 和 frps/frpc，真实实现 `--version` 与 Unix `/health`；不使用 TCP 或随机端口。Client、clock、tick 均注入，自动循环测试不等待真实 60s/6h。为覆盖 `./...` 并发编译负载，仅测试 helper 使用 10s 健康预算、30s 条件等待和 20s 停止等待；生产默认 30s health/15s stop 及全部身份断言不变。等待 update checks 时会优先读取并报告真实 Run error，不再把启动失败隐藏成等待超时。外部 decoy/fake frp 使用 300s fixture，并由测试通过 owned `os.Process` 或 PGID+exe 核对后的精确 PID 清理，不依赖 30s 自然退出。

覆盖：

- canonical key、严格配置、duration、UID/GID、symlink、Root/DataDir 嵌套及参数占位符；
- 签名/manifest/`--version` preflight 失败不停止 A，网络错误不停止 A；
- 双实例 flock、停止不影响 decoy 进程、runDir/socket owner/mode 和清理；
- 注入 tick 驱动真实自动更新，GitHub candidate/source 路径，成功 B 提交及重启高水位；
- Download 临时失败后 A PID/状态不变，下一 tick 同 seq 同 digest 成功；完全重启后同 digest 也会重试；同 seq 不同 digest 和旧 seq 仍拒绝；context/本地 I/O 错误表测及首次 `--version` deadline、第二 tick 同包成功；
- 确定性延迟 socket chmod 150ms 后健康成功，最终 socket 仍为 child-owned 0600；持续非法 socket 不会被 dial；
- DataDir anchor 下将 `run` 替换为外部绝对 symlink，Mkdir/Lchown/Chmod/RemoveAll 被拒绝，外部 decoy owner/mode/content 不变；实际 Init 拒绝 run base symlink 且不发布 current，bootstrap anchor 打开后父组件替换及已有 leaf symlink 也均确定性拒绝；
- 非 root 测试 Root 直接位于标准 Linux `/tmp`，覆盖 rename 更新 `..` 所需的 old-directory owner write；rename、post-rename chmod、final fsync、releases fsync 故障均不遗留 final，旧 current/A/DataDir 不变；成功发布 final 0555 且 manifest/signature/app/engine hash 不变；
- fake app 实际启动同 PGID 的 fake frp `sleep` 后代，正常 SIGTERM 和主动崩溃均清理后代，外部 decoy 均存活；预先 ready 的 Done 中 cleanup error 不被幂等停止吞掉，clean Done 仍返回 nil 且不重复发信号；
- 假健康身份回滚、新 launch 启动 A、preflight 失败 A PID 不变；
- schema/rollback safety 可见告警且不下载、不停止 A；
- 同 tag 不同 digest、低 seq 重放、已安装 manifest 过期仍可运行；
- journal current=A、current=B 健康、current=B 假身份三个崩溃点；
- 更新和重启前后外置 DataDir 中模拟“新撤销 + ledger”文件逐字节不变；
- root 环境运行时，测试读取 `/proc/<child>/status` 验证真实降权；健康成功覆盖 DAC_OVERRIDE/SYS_PTRACE 访问路径，SIGTERM/Kill+Wait 覆盖 KILL 路径，init ownership/Credential 覆盖 CHOWN/SETUID/SETGID 路径。当前非 root 环境不冒充完成这些 root 专项。

最终本地命令（`TMPDIR` 放在 workspace 是为了满足当前文件 sandbox 的跨目录 rename 规则）：

```bash
mkdir -p "$PWD/.cache/tmp"
TMPDIR="$PWD/.cache/tmp" GOCACHE="$PWD/.cache/go-build" \
  GOTOOLCHAIN=local GOPROXY=off \
  "$PWD/.cache/toolchains/go1.26.0/bin/go" \
  test -p=1 -count=1 ./internal/updatesupervisor ./cmd/yunqiao-supervisor

GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
  "$PWD/.cache/toolchains/go1.26.0/bin/go" \
  test -count=1 ./internal/autoupdate

GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off \
  "$PWD/.cache/toolchains/go1.26.0/bin/go" \
  vet ./internal/updatesupervisor ./cmd/yunqiao-supervisor

# 以下两个 target 均通过 build，非 Linux 返回明确 unsupported。
GOOS=windows GOARCH=amd64 go build ./internal/updatesupervisor ./cmd/yunqiao-supervisor
GOOS=darwin  GOARCH=arm64 go build ./internal/updatesupervisor ./cmd/yunqiao-supervisor
```

结果：2026-12-05 标准 Linux `/tmp` 非 root 发布在旧代码上 RED（0555 源目录 rename EACCES，原文见 `.cache/review/publish-rename-linux/red-test.log`），最小修复后同测试 GREEN；rename、post-rename chmod/final fsync/releases fsync fault 均清理 final 且保留旧 current/A/DataDir。最终完整 `go test -p=1 -count=1 ./internal/updatesupervisor ./cmd/yunqiao-supervisor` PASS（86.457s）；标准发布、post-rename fault 和真实 A→B 成功路径 `-count=3` PASS（11.181s）；vet PASS。其余 bootstrap anchor、健康、PGID 等既有测试均在完整回归中继续通过。

## 明确未运行 / 限制

- **外部真实 Gitee/GitHub 下载升级：not_run。** 本任务未访问真实 Release，以上不是公网升级验收证据。
- **真实 manager/connector + 官方 frp 全链路更新：not_run。** helper 只模拟冻结的 buildinfo/health contract 和 ELF 文件；core 与 release 资产契约另行验收。
- **真实系统安装、停止旧服务、迁移数据：not_run。** `init` 是显式新布局工具，本文不授权也不执行这些操作。
- **当前环境 root→非 root 实机降权：not_run。** 当前 UID 982，不能 setuid；代码和测试包含 root 条件路径，仍需有 root 的隔离 Linux 验证，尤其六项 capability 最小集下的 DAC_OVERRIDE/SYS_PTRACE health 与 `/proc` 访问、KILL 停止、0711/0555 staging 穿越。
- **Go race detector：not_run。** 首次 `-race` 报告需要 CGO；设置 `CGO_ENABLED=1` 后确认环境没有 GCC，无法构建 race runtime。普通 uncached tests 与 vet 已通过，不能把本记录写成 race PASS。
- key rotation 不在本次范围；旧 release 保留策略/垃圾回收不在本次最小实现中。
