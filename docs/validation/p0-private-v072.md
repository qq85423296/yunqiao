# P0-PRIVATE-01：frp v0.72.0 本地隔离协议实验

执行日期：2026-12-03。实现与独立复核代理均为 DSH 分配的 OpenAI 模型。本报告只覆盖独立本地实验，不改正式业务代码。修复后已获独立复测 `VERIFIED WITH CAVEATS`，由 lead 集成本地研发证据；不等于 P0 最终验收。

## 结论与边界

Linux/amd64，同机两逻辑 provider、两逻辑 visitor、两独立 frps 进程，监听全部绑定 127.0.0.1，端口仅从 37400–37599 逐个检查选择。没有操作 37001。20 项预期契约通过，包括两路 STCP 随机挑战、并发隔离与拒绝矩阵。完整脱敏结果及逐事件顺序见 [result-v072.json](../../tests/fixtures/privateaccess/result-v072.json)。

这允许继续本地研发，不是 P0 最终通过：未使用两台真实 provider 和两个真实 visitor；没有真实 XTCP 直连，没有撤销已建 XTCP 流、真实控制链路中断或真机安装证据。XTCP direct 明确为 `not_run`；fallback 仅固定版本解析验证。epoch/revision 在路由表中是实验标签，未实现生产授权账本或 gate。

## 可重复执行

仅 Python 3 标准库，零外部源码、零 frp 内部包：

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/privateaccess -v
```

默认只读使用 `/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64/` 中已有二进制，可通过 `YQ_FRP_BIN_DIR` 指定同哈希目录。版本或哈希不符即停止。没有下载任何包。每次运行覆盖脱敏夹具；失败仍执行 finally 回收并写脱敏现场。

先创建 [test_protocol.py](../../tests/privateaccess/test_protocol.py) 并执行：退出码 1，因驱动不存在得到 `ModuleNotFoundError: experiment`。随后实现 [experiment.py](../../tests/privateaccess/experiment.py)。修正计数与完成屏障后最终上述命令退出码 0，`Ran 5 tests in 34.625s ... OK`：一个契约测试逐项检查完整 20 项矩阵，另四个独立回归覆盖部分字节 recv 超时、真实连接 RST、注入 BrokenPipeError 的发送失败与目标完成屏障。缺项与失败均使测试失败。

所有启动配置先执行同一固定版的 `frpc verify -c <临时配置>` 或 `frps verify -c <临时配置>`，退出码均为 0。额外执行包含 XTCP `fallbackTo="stcp"`、`fallbackTimeoutMs=3000` 和 STCP `bindPort=-1` 的 `frpc verify`，退出码 0；未启动该 XTCP 配置，不能据此声称直连或 fallback 生效。

## 二进制事实与来源限制

| 二进制 | --version | 字节 | SHA256 |
| --- | --- | ---: | --- |
| frpc | 0.72.0 | 17461410 | 522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e |
| frps | 0.72.0 | 21319842 | 4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89 |

来源为用户指定的已有官方版本目录。已核验本地 [发行归档](../../dist/frp_0.72.0_linux_amd64.tar.gz.api)：大小 14564595 字节，SHA256 `daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804`；与独立回读的 [GitHub Release API](https://api.github.com/repos/fatedier/frp/releases/tags/v0.72.0) 的 linux/amd64 资产 metadata 一致。归档内 frpc/frps SHA256 与实际运行二进制完全相同；驱动每次重验归档、成员哈希和运行版本。`archive_integrity=verified_sha256_and_members`。没有额外验证发行签名。

## 预期矩阵与真实字节

| 项目 | 本地观测 |
| --- | --- |
| stcp_a / stcp_b | 每路随机挑战 128 字节；返回必须为对应目标标签及完整原字节；目标分别增加 128 字节 |
| concurrent_isolation | 两路并发挑战均为各自精确回显；不会把错误目标返回当作成功 |
| raw_visitor_positive | Python 原生 Login o/1 获 run_id，v/3 正确 run_id + 签名，完整回显随机 128 字节；证明后续负测帧格式有效 |
| anonymous_visitor | 直接发 v 帧、省略 run_id、不执行该连接的 Login，签名仍正确；收到类型 3 的 error 响应，目标增加 0 字节 |
| wrong_secret | 正确 Login、错误每 grant secretKey；目标增加 0 字节 |
| wrong_server_user / wrong_server_name | 正确入口凭据、错误路由；目标增加 0 字节 |
| cross_instance | visitor-a 向实例 b 请求 provider-a.grant-a；目标增加 0 字节 |
| cross_visitor | 已正确登录的 visitor-b 用正确 secret 请求实例 a 的 grant-a；allowUsers 拒绝，目标增加 0 字节 |
| wrong_metadata / wrong_role | 插件 Login 拒绝；frpc 退出 1，目标增加 0 字节 |
| wrong_admission | 错入口 token；frpc 退出 1，目标增加 0 字节；Login 事件可能先于引擎 token 校验，不能仅看插件 allowed |
| visitor_new_proxy | visitor-a 身份尝试注册 STCP；插件 NewProxy 明确拒绝，目标增加 0 字节 |
| forged_provider | provider-a 提交 provider-a.grant-b，违反其允许的 provider-a.grant-a；插件拒绝，两路目标增加 0 字节；未直接提交 provider-b.grant-b |
| policy_missing / policy_expired | 实验内存策略缺失或单调时钟 expires 已过；新 Login 被拒绝，frpc 退出 1；不是正式策略存储验收 |
| plugin_offline | 停止本实验插件 HTTP 服务后新 Login 失败；frpc 退出 1 |
| run_id_lifecycle | provider-a 重启后，从 NewProxy.user.run_id 观察到新的非空 run_id；原值仅留内存，不写夹具 |
| verify_xtcp_fallback | 固定版解析退出 0；真实 XTCP direct 为 not_run |

路由表完整字段 provider/device/client/grant/instance/endpoint/serverUser/serverName/epoch/revision/目标和 visitor 监听端口见夹具。provider 使用非空 `user=provider-a/b`，精确代理名为 `provider-a.grant-a` / `provider-b.grant-b`，每个代理显式 `allowUsers=["visitor-a"]` 或 `["visitor-b"]`；没有 `*` 或空用户。每身份独立随机 metadata credential，入口 admission token 与 grant secretKey 分开生成。

计数在每次 recv 返回非空 chunk 后立即在锁内累加；后续 recv 超时、连接重置或 sendall 失败均不丢已收字节，finally 清除活动 handler。负测在停止相关 frpc（或收到原生明确拒绝）后，等待活动 handler 为零、连接数及两路计数连续稳定 2.2 秒，再读取两路实际 delta；最长等待 6 秒，屏障不收敛即失败。该屏障是本地有界观测，不声称证明任意延迟网络下永久零字节。夹具同时保留 target_bytes、target_deltas 和屏障条件，不再硬编码零字节。最终累计 a=384、b=256。超时回归保持写端开启并等待目标 2 秒 recv timeout 后的 EOF；不把错误路径当作成功回显。

## 协议观察、失败发现与最小适配

1. 首次 Login 实际字段包含 `arch/client_address/client_spec/hostname/metas/os/pool_count/privilege_key/timestamp/user/version`，未出现 run_id。metadata 可见 `credential/identity/role`，user 为字符串。最初按 Login 建立 run_id 映射导致 NewProxy 关联失败，退出 1；已修为在 NewProxy.user 中再次核验 metadata credential、role、user 和精确代理名。
2. NewProxy 实际顶层字段为 `allow_users/proxy_name/proxy_type/sk/user`（已按当前夹具字段名列表回读校正），嵌套 user 的字段为 `metas/run_id/user`；run_id 非空。顶层 sk 只记录字段名，不保留值。先看到 provider Login，再看到其 NewProxy；不同进程间顺序不固定，不能硬编码 a 在 b 前。
3. visitor-only frpc 可正确 Login，不触发 NewProxy。注册代理的 visitor 则触发 NewProxy 并遭拒绝。插件配置仅订阅 Login/NewProxy，本报告不声称抓取其他所有可用事件；也没有观察或实现 NewVisitor 回调。
4. provider 和 visitor 使用不同 user 时，仅提供正确 secretKey 尚不足以成功：首次 STCP 挑战返回失败、目标 0 字节；显式加每 grant 对应 visitor 的 allowUsers 后两路成功。错 secret 与跨 visitor 是不同负测；错 secret 是原生签名检查的行为证据，不保留签名秘密或签名值。
5. 独立静态复核指出原生 RegisterVisitorConn 可绕开 Login；已用纯 Python 原生帧补实测。请求/响应类型为 `o/1`（Login）与 `v/3`（NewVisitorConn），采用一字节类型 + 8 字节有符号大端长度 + JSON；接收长度必须大于 0 且不超过 10240；签名为小写十六进制 `MD5(secretKey + 十进制 timestamp)`。先取得正确 visitor-a run_id 后，同一帧编码成功回显随机 128 字节；再独立连接、省略 run_id、保留正确签名和路由名，得到原生 error 响应且目标 0 字节。provider user 非空、allowUsers 专属 visitor 是这里成立的必要配置，metadata Login 不是完整 visitor 授权边界。静态来源：[v0.72.0 消息定义](https://github.com/fatedier/frp/blob/v0.72.0/pkg/msg/msg.go#L163)、[签名算法](https://github.com/fatedier/frp/blob/v0.72.0/pkg/util/util/util.go#L50)；线格式也由[锁定 golib v0.8.2 的封包实现](https://github.com/fatedier/golib/blob/v0.8.2/msg/json/pack.go#L50)静态确认，并由正对照实测验证。
6. 为直接测试原生帧，实例与官方 frpc 均显式 `transport.tcpMux=false`；原生 Python 连接为回环明文 TCP，官方 frpc 保持默认传输 TLS。没有声称已覆盖 tcpMux=true 下的原生帧、TLS 强制或所有传输组合。

## 脱敏与回收

秘密只由 `secrets.token_hex(32)` 随机生成，原始插件 JSON 仅在内存处理。临时配置写入独立 0700 TemporaryDirectory，配置 0600，测试退出自动删除；frp 输出送 DEVNULL，避免秘密错误进入日志。Git 夹具仅保留允许字段、逻辑标签、字段名、字节数、布尔结果、退出码、回收 PID/状态和回环端口，不含 credential、admission、secretKey、sk、privilege_key 或 run_id 值。

每次运行 finally 先 terminate，超时才 kill 本驱动创建的子进程，并 wait 回收；之后关闭本实验 Python 服务。夹具记录 `all_processes_reaped=true`，`all_ports_released=true`，每个 PID 的最终退出码与所有使用端口。端口通过重新 bind 验证可用（不是只声称调用了 terminate）。没有杀占用者，也没有持久系统服务。此次未启动后台 job。

## 修复后独立复测

独立复核使用相同模块名导入驱动，将 OUT 指向 `.cache/judge-private-protocol-final.json`，保持正式夹具不变；五个测试退出 0（34.659s），20 项矩阵及四条回归通过。复核前后正式夹具 SHA256 均为 `4c7fd87e50e8401032887dc4821d170ac33fca9fdddd320f1073287ba706fbcb`；独立结果为 `350c52c2d39ef94c979752e3d1f8d5e962ab5494f4bc951d9c2c94f1b6806b3e`，结构差异仅采样时间及 20 个 PID，checks、events、bytes、归档/二进制指纹、verify、退出码和端口一致。额外以 PID 存活检查及 13 个使用端口重新 bind 确认回收。开始时 37400–37599 全部可 bind，未抢占其他服务。

本地有界稳定屏障与原生帧正/负对照修复可接受。独立复核读取当前完整测试契约和修复代码，没有获得 writer 修改前的完整快照，因此不声称做过不存在的历史逐行比对。此前漏计导致的严格零字节结论已驳回，本节结果取代旧夹具，未证明任意网络无限延迟下永久零字节。

## lead 当前工作树独立复验（2026-12-03）

本次使用已有归档中核验过的官方二进制，执行：

```sh
YQ_FRP_BIN_DIR="$PWD/.cache/review/frp-official/frp_0.72.0_linux_amd64" \
TMPDIR="$PWD/.cache/review" PYTHONDONTWRITEBYTECODE=1 \
python3 -m unittest discover -s tests/privateaccess -p test_protocol.py -v
```

退出码 0，`Ran 5 tests in 35.434s ... OK`；20 项矩阵全部通过，20 次配置 verify 全部退出 0。脚本按设计覆盖正式脱敏夹具：本次采样时间 `2026-12-03T06:21:54Z`，SHA256 `25f2d53e73f9c8a3f322c73e3757614d90ca440a570d4d897a32ffd738226ad5`，取代上节所述历史夹具文件；历史指纹仅记录此前复验，不再代表当前文件。当前夹具记录 20 个自有进程均已回收、13 个回环端口重新 bind 验证释放，端口为 37400–37412。独立结构扫描未发现 credential、admission、secretKey、sk、privilege_key、run_id、token、sign_key 作为值字段，仍只保留必要字段名与逻辑标签。

本轮通过受管理后台测试 job 执行并已收取退出码，与此前“未启动后台 job”的历史执行不同。测试日志留在本地缓存，不进入发布包。该复验覆盖独立实验，不覆盖正式产品 TLS 握手、生产同步、授权 gate 撤销或异机验收；`xtcp_direct` 仍为 `not_run`。

## 仍未运行 / 不作完成声明

- 两台真实 provider、两个真实 visitor、Windows/fnOS 与公网/异机环境。
- 实际 XTCP 直连、自动选路、fallback 运行效果、XTCP 已建流断流与网络故障实验。
- 正式 gate、租约续期、撤销、API/UI/资源授权账本、生产缓存失效。
除上述未运行项外，当前本地矩阵与四条独立回归无遗留失败。
