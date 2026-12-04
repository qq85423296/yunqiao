# Linux 签名自动更新：初始化、运行与迁移

本文描述 `yunqiao-supervisor` 的显式本地初始化和独立 systemd 运行方式。它适用于 **Linux amd64/arm64 的 manager 与 connector**。fnOS 当前没有这条签名自动更新路径，不能把社区 FPK、普通 tar.gz 或手工覆盖安装宣称为 fnOS 自动更新支持。

> 当前交付只提供安装接入、模板和离线 dry-run 测试。除非某个具体 Release 已经完成签名并在 Gitee、GitHub 两端回读核对，否则不得宣称“线上已自动更新”。本文中的地址、公钥、UID/GID 和路径均为部署示例，不是已发布凭据或可用线上版本。

## 1. 信任边界

自动更新信任由管理员预先核对的 **32 字节 Ed25519 公钥**建立，而不是由 HTTPS、Release 页面、SHA256SUMS 或下载脚本单独建立。

- 公钥文件是标准 base64 的 raw/unpadded 形式：43 个字符，不带 `=`。解码后必须恰好 32 字节。
- 公钥必须来自已审计源码、项目既有信任发布渠道或独立带外核对。不得使用候选 Release 同时提供的“新公钥”替换旧信任。
- `update-manifest.json` 的原始字节由 `update-manifest.sig` 中的 64 字节 detached Ed25519 签名保护。签名文件不是 base64 文本。
- 签名清单固定应用、角色、Linux 架构、版本和资产名，并绑定资产大小与 SHA256。普通 SHA256SUMS 可辅助发现损坏，但不能代替签名。
- 更新客户端只使用固定的 Gitee 源和 GitHub 备用源，不接受清单中任意下载 URL，也不使用第三方代理镜像作为信任根。
- 每个候选版本先在 staging 验证、解包，再停止旧业务进程；健康失败会启动旧二进制。**数据库和外部数据不会随二进制回滚。**
- 只有候选资产的 `data_schema` 与当前版本完全相同，并且签名字段 `rollback_safe=true`，才允许自动安装。任一条件不满足都需要人工变更窗口，不能靠强制参数绕过。

首次初始化与后续更新共享签名验证边界。`scripts/setup-autoupdate.sh` 本身不解析 tar、不提取业务文件，也不执行包内 supervisor；它把管理员提供的四个本地文件交给独立受信的 supervisor `init`。

## 2. 准备受信工具和本地材料

### 2.1 独立构建或认证 supervisor

从已审计、版本固定的源码检出构建，输出到 **Root 外**的本地受信路径。例如 amd64 主机：

```sh
cd /path/to/reviewed/yunqiao-source
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -o /home/admin/yunqiao-tools/yunqiao-supervisor \
  ./cmd/yunqiao-supervisor
```

arm64 使用 `GOARCH=arm64`。构建机器、目标机器和资产架构必须一致；不要把本机 amd64 工具复制到 arm64 主机。也可以采用另外认证过的分发二进制，但认证过程必须独立于待验证 tar.gz。

禁止先从未知 tar.gz 抽出 `bin/yunqiao-supervisor`，再用它验证同一个包。那是循环信任，不是签名启动信任。

### 2.2 下载同一 Release 的文件

管理员显式下载并核对同一版本标签下的：

- `yunqiao-{role}-linux-{arch}.tar.gz`；
- `update-manifest.json`；
- `update-manifest.sig`；
- 已独立核对的公钥文件。

所有输入都必须是 clean absolute path（不含 `.`、`..` 或末尾斜杠），且完整路径不得含 symlink 组件。root 执行 init 时，manifest 与 signature 还必须由 root 拥有；如果先由普通用户下载，应在核验后把这两个文件准备到 root-owned 的本地目录，再进入 root 初始化。setup 会在写入前检查这些条件。

Gitee 发布地址为 `zhpjuyun/yunqiao`，GitHub 为 `qq85423296/yunqiao`。正式发布要求两端相同提交、相同版本、六个平台资产、SHA256SUMS 以及相同字节的签名清单和签名。任一端缺失或同版本字节冲突时暂停部署。

Linux tar.gz 仍只有一个顶层目录 `yunqiao-{role}-linux-{arch}/`，其中包含角色业务二进制、对应官方 frp 二进制以及 `bin/yunqiao-supervisor`。包内出现 supervisor 不构成首次信任依据；setup 只从 `--supervisor` 指定的独立受信输入复制稳定二进制。

可用以下本地命令计算公钥指纹，与带外记录逐字比较；它不会验证某个 Release：

```sh
python3 - /home/admin/yunqiao-tools/release-public-key.txt <<'PY'
import base64, hashlib, pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="ascii").strip()
key = base64.b64decode(text + "=", validate=True)
assert len(text) == 43 and len(key) == 32
print(hashlib.sha256(key).hexdigest())
PY
```

## 3. 新安装布局

示例 manager 布局：

| 用途 | 示例 |
| --- | --- |
| 稳定程序根 `Root` | `/opt/yunqiao-manager-autoupdate` |
| 稳定 supervisor | `Root/libexec/yunqiao-supervisor` |
| 不可变版本目录 | `Root/releases/<version>-<manifest-sha256前16位>` |
| 当前版本 | `Root/current`，指向 releases 内版本的相对符号链接 |
| 本地状态 | 由受信 `init` 在 Root 内写入 |
| 配置 | `/etc/yunqiao-manager/supervisor.json`，root-owned `0600` |
| 业务数据 `DataDir` | `/var/lib/yunqiao-manager-autoupdate` |
| 业务秘密环境 | `/etc/yunqiao-manager/manager.env`，root-owned `0600` |

connector 将名称中的 `manager` 换成 `connector`。`Root` 与 `DataDir` 必须互不嵌套；尤其不要再把数据放在 `Root/current/data` 或任一 release 内。配置也必须在 Root、DataDir 外，防止业务子进程替换更新信任配置。

先人工准备现有父目录。以 root 部署 manager 为例，以下只创建配置父目录；Root 和 DataDir 的最后一级由 setup 按新布局创建：

```sh
install -d -m 0700 /etc/yunqiao-manager
```

如果 `Root` 已存在，它只能是由 root（root 部署）或当前用户（非 root 部署）拥有的空目录，或只含空 `libexec/`。已有 `state.json`、journal、`current`、`releases`、staging、旧二进制或其他文件都会被拒绝。setup 不覆盖已有 Config，也不自动清理失败后留下的布局；失败后先保存证据，再选择新路径重试。

准备专用非登录业务账号，记录其实际 UID/GID。setup 不调用 `useradd`，也不会用 sudo 提权：

- root 运行 supervisor 时，`child_uid`、`child_gid` 都必须大于 0；
- 非 root 运行时，只能使用当前用户自己的 UID/GID；
- DataDir 不存在时，setup 只创建空目录；root 部署会把这一新目录交给指定 UID/GID；
- 已有 DataDir 不会被移动、递归 chown、清空或覆盖，所有权必须先由管理员审计。

## 4. 检查旧服务并显式初始化

新服务名是 `yunqiao-manager-autoupdate.service` 或 `yunqiao-connector-autoupdate.service`，与旧 `yunqiao-{role}.service` 完全分开。旧模板和旧安装路径不会被新 setup 修改。

setup 会执行只读检查：

```sh
systemctl is-active yunqiao-manager.service
```

旧服务为 active 或过渡状态时初始化失败，绝不会自动 stop/disable。无法确定状态也失败。这个检查不能发现所有手工前台进程，因此管理员仍须按第 7 节审计旧实例；不得用进程名或端口全局清理代替所有权核验。

在已审计的 root shell 中运行本地脚本（示例路径必须替换）：

```sh
scripts/setup-autoupdate.sh \
  --role manager \
  --package /root/yunqiao-bootstrap/yunqiao-manager-linux-amd64.tar.gz \
  --manifest /root/yunqiao-bootstrap/update-manifest.json \
  --signature /root/yunqiao-bootstrap/update-manifest.sig \
  --public-key-file /home/admin/yunqiao-tools/release-public-key.txt \
  --supervisor /home/admin/yunqiao-tools/yunqiao-supervisor \
  --root /opt/yunqiao-manager-autoupdate \
  --data-dir /var/lib/yunqiao-manager-autoupdate \
  --config /etc/yunqiao-manager/supervisor.json \
  --uid 995 \
  --gid 995
```

connector 使用相应角色、包名、路径和 UID/GID。所有路径都必须为绝对路径；Shell 参数始终引用，空格和引号不会被当作代码执行。脚本依赖 `python3` 做严格 base64 解码、路径检查、JSON escaping 和 `O_EXCL` 禁止覆盖。

固定 init 接口为：

```text
yunqiao-supervisor init -config CONFIG -manifest FILE -signature FILE -package FILE
```

setup 先复制受信 supervisor 到 `Root/libexec/yunqiao-supervisor`，再由该稳定二进制执行 init。init 验签并验证包后才允许解包，并可用验证后的角色二进制执行 `--version` 预检；它不启动业务监听，不检查业务参数是否足够，也不停止旧服务。

**init 成功不等于业务已可用。** setup 只初始化并打印手工运行命令，不执行 `systemctl enable/start`，也不提供隐式 `--run`。

## 5. 首次 run 前补齐业务参数

setup 生成的 JSON 固定包含：

- `root`、`role`、`data_dir`；
- `public_key`；
- `check_interval: "6h"`、`health_timeout: "30s"`、`stop_timeout: "15s"`；
- `child_uid`、`child_gid`；
- 字符串数组 `args`。

`args` 只包含业务主程序参数，不含可执行文件，也不经过 shell。唯一支持的模板是 `{release}`（当前版本绝对目录）和 `{data}`（外置 DataDir 绝对目录）。不能利用参数改写为 `/bin/yunqiao-{role}`、旧 `start.sh` 或包内安装脚本。

manager 初始 args 只固定数据和引擎路径：

```json
[
  "-db-path", "{data}/manager.db",
  "-frps-binary", "{release}/bin/frps",
  "-work-dir", "{data}/work"
]
```

管理员必须在首次 run 前按实际生产环境补齐至少 `-addr`、`-public-url`、`-relay-addr`、插件/端口池及 TLS 参数。例如把以下**非秘密参数**加入同一数组，示例值不可原样当作生产配置：

```json
[
  "-addr", "127.0.0.1:37000",
  "-public-url", "https://yunqiao.example.com",
  "-relay-addr", "yunqiao.example.com",
  "-db-path", "{data}/manager.db",
  "-frps-binary", "{release}/bin/frps",
  "-work-dir", "{data}/work",
  "-plugin-addr", "127.0.0.1:37010",
  "-tls-cert-file", "/etc/yunqiao-manager/tls/server.crt",
  "-tls-key-file", "/etc/yunqiao-manager/tls/server.key",
  "-tls-server-name", "yunqiao.example.com"
]
```

`YUNQIAO_ADMIN_TOKEN` 与 `YUNQIAO_DB_SECRET` 放在 root-owned `0600` 的 `/etc/yunqiao-manager/manager.env`，不要写入 args、命令行、日志或本文示例。TLS 私钥不要复制进 env；由管理员以 root:child `0640` 或等效 ACL 只授予 child 读取。child 降权后不继承 `CAP_DAC_OVERRIDE`，不能假设业务还能读取 root-only 私钥。

connector 初始 args 为：

```json
[
  "-data-dir", "{data}",
  "-platform", "linux",
  "-frpc-binary", "{release}/bin/frpc"
]
```

可按本机配置加入 `-addr`。接入秘密继续使用 `/etc/yunqiao-connector/connector.env` 的 `YUNQIAO_ENROLLMENT_SECRET`，不要追加 `-enrollment-secret`。URL、enrollment ID、attempt ID 等非秘密参数如需固定，可在 args 中显式配置。

配置仍是 `0600`；编辑后由 supervisor 的严格 JSON 加载再次检查字段、时长、路径和模板。保留一个非零退出、健康失败或配置错误的恢复窗口，不要把 init 的 `--version` 预检冒充业务健康验收。

## 6. 安装独立 systemd 单元

模板源文件：

- `packaging/autoupdate/yunqiao-manager-autoupdate.service`；
- `packaging/autoupdate/yunqiao-connector-autoupdate.service`。

发布包内对应路径是 `systemd/yunqiao-{role}-autoupdate.service`。旧 `packaging/linux/**` 单元未改成自动更新服务。

复制模板后必须替换以下占位符：

| 占位符 | 内容 |
| --- | --- |
| `@ROOT@` | 与 Config 相同的 Root 绝对路径 |
| `@DATA_DIR@` | 与 Config 相同的外置 DataDir 绝对路径 |
| `@CONFIG@` | supervisor JSON 的绝对路径 |

模板已在这些值两侧放置 systemd 双引号。替换值中的反斜杠、双引号需按 systemd 规则转义，字面 `%` 需写成 `%%`；不要保留任何 `@ROOT@`、`@DATA_DIR@`、`@CONFIG@`。为避免多种命令行语法差异，生产路径应使用无控制字符、无换行的简单绝对路径。由于模板启用 `ProtectHome=true`，Root 和 DataDir 不得位于 `/home`、`/root` 或 `/run/user`；`/root/yunqiao-bootstrap` 只供单元外的人工 init 读取，服务运行不依赖它。

模板的关键边界：

- root 运行 supervisor，再由它降至 Config 指定的非 root child；
- `CapabilityBoundingSet` 仅保留 `CAP_CHOWN CAP_DAC_OVERRIDE CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_PTRACE`，不授予网络管理、挂载或 `CAP_SYS_ADMIN`；
- `CAP_DAC_OVERRIDE` 只供 root supervisor 穿越 child-owned `0700` 的私有 runDir 并连接 child-owned `0600` health socket，不用于读取业务数据库；
- `CAP_SYS_PTRACE` 只用于 `/proc/<pid>/exe` 的 `readlink` 身份核验。该操作执行 `PTRACE_MODE_READ_FSCREDS`，root 与降权 child UID 不同且无此能力时会失败；本方案保留严格 `/proc` 核对，不以进程名代替；
- `CAP_KILL` 只用于向已核验的 child 及其私有 PGID 发送 SIGTERM/SIGKILL；不同 UID 的 kill/pidfd 信号路径均需此能力，不得改成全局进程名或端口清理；
- `CAP_CHOWN` 与 `CAP_SETGID/CAP_SETUID` 分别用于建立 child 私有目录和 exec 降权；
- `AmbientCapabilities` 为空，业务 exec 通过 `Credential` 降至 child UID/GID，不继承 supervisor 的 permitted/effective capabilities；
- `ProtectSystem=strict` 与 `ReadWritePaths=Root DataDir` 同时存在，Root 不会因 strict 变成只读；
- `ProtectHome=true`、`PrivateTmp=true`、`NoNewPrivileges=true` 和其余限制保持开启；
- `WorkingDirectory` 固定为 Root；
- `KillMode=control-group` 清理孤儿进程，supervisor 自己持有业务 `exec` 句柄并精确停止，不使用全局进程名或端口匹配；
- `Restart=on-failure` 只重启新命名的 supervisor 单元。

检查渲染结果后，才由管理员单独安装、reload、enable/start：

```sh
install -m 0644 /path/to/rendered/yunqiao-manager-autoupdate.service \
  /etc/systemd/system/yunqiao-manager-autoupdate.service
systemctl daemon-reload
systemctl enable --now yunqiao-manager-autoupdate.service
systemctl status yunqiao-manager-autoupdate.service
```

这些命令是人工部署步骤，不是 setup 或测试执行的动作。不得同时启动旧单元与新 autoupdate 单元；不要向新模板加入会自动停止旧单元的 `Conflicts=` 来代替人工迁移确认。

前台调试也必须显式执行，且先证明旧实例已停止：

```text
Root/libexec/yunqiao-supervisor run -config CONFIG
```

## 7. 从旧安装迁移

迁移不是 setup 的隐含副作用。旧用户应按顺序执行：

1. **审计真实路径。** 从旧单元、启动脚本、PID 文件和实际参数确认二进制、`-db-path`、`-work-dir`、TLS、env 与 DataDir。快速启动脚本通常使用包内 `data/manager.db` 和 `data/quickstart-secrets.env`，旧 systemd 安装可能使用 `/var/lib/yunqiao-manager`；不得按示例猜路径。
2. **备份并验证恢复。** 在一致性与停机策略明确后备份数据库、连接端状态、凭据、env、TLS 和必要配置。记录真实 `data_schema`；只有兼容且 rollback-safe 的升级才可自动进行。
3. **单独确认停止所有者。** 由旧服务所有者通过其自己的 systemd 单元或经身份核验的安装脚本停止。不要使用全局 `pkill`、`pgrep` 加 `kill`、`fuser -k` 或“端口已响应即启动成功”的判断。若需禁用旧单元防止下次开机并行，也在同一人工变更确认中完成。
4. **确认完全停止。** 检查旧单元状态、旧安装自有的 PID/进程身份和实际端口。新旧业务不得并行写同一数据库。
5. **显式复制到外置 DataDir。** 由管理员选择新目录并人工复制，不让 setup 自动 move。保留旧数据只读备份，核对文件清单、大小/哈希、数据库备份和权限后，再设置新目录顶层及必要内容的专用 UID/GID。不要递归 chown 未审计的目录。
6. **使用全新 Root 初始化。** 按第 4 节执行；Config 指向新文件，args 指向新 DataDir 与 `{release}` 引擎路径。setup 不会把旧包目录变成 releases，也不会接管旧服务。
7. **先审核再启动。** 渲染新单元，复核业务参数和秘密环境，人工启动新单元并观察业务健康。只有验证完成后才按备份策略处理旧文件；本流程不自动删除旧数据。

若业务参数、数据库格式或健康检查不兼容，保持新服务停止，按已验证备份和人工恢复方案处理。二进制回滚不会撤销新数据库迁移，因此“能启动旧二进制”不等于“旧数据可安全使用”。

## 8. 发布完成后的自动检查与限界

在一个带有效签名、未过期且双源一致的 Release 正式发布后，运行中的 supervisor 按 `check_interval` 自动检查固定 Gitee（优先）与 GitHub（备用）。后续流程是签名清单校验、版本高水位/冲突检查、签名大小与 SHA256 下载校验、严格 tar 解包、staging 预检、切换与健康握手。

健康握手使用独立 Unix socket、每次启动随机 launch ID 和业务版本信息，不把“端口有人响应”当作新版本健康。健康失败时恢复旧业务二进制并保留需要人工处理的状态，不回滚数据库。flock 保证单个 supervisor owner，systemd 与前台 run 也不能同时持有同一 Root。

以下仍需独立验收，不能由 dry-run 或模板检查推断：

- 真实 Linux systemd 安装、启动、停止、重启与孤儿清理；
- 真实 Gitee/GitHub 签名 Release、断网/源冲突/下载中断及恢复；
- manager/connector 的真实版本升级、健康失败回滚和数据库兼容；
- 非 root 部署、不同 UID/GID、SELinux/AppArmor 与具体发行版策略；
- root supervisor 访问 child-owned health socket、读取不同 UID child 的 `/proc/<pid>/exe`、精确发送 SIGTERM/SIGKILL 所需的 `CAP_DAC_OVERRIDE/CAP_SYS_PTRACE/CAP_KILL` 组合；当前982环境未执行 root 专项，supervisor 条件集成测试另行记录；
- fnOS 原生签名包与升级（当前不支持）。

`tests/autoupdate_install.py` 只使用临时目录、假 systemctl 和记录参数的假 supervisor，证明 Shell quoting、固定 CLI、Config 禁止覆盖、旧 active 服务拒绝和模板静态约束。假 supervisor **不验证真实签名，也不证明真实安装或业务可用**。
