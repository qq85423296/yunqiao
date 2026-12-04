# 官方 frp v0.72.0 插件 server-only 秘密路径实验

状态：**pass（仅本实验范围）**。采样时间：`2026-12-03T09:50:07.611780Z`，Linux/x86_64。实验只使用回环地址，没有公网连接，没有修改生产 ledger、renderer、runner 或插件实现。

## 结论

使用缓存的官方 `frps` / `frpc` v0.72.0 实际主程序（不是仅 `verify`）观察到：

1. frps 配置 `httpPlugins.path` 中的 `{{ .Envs.YUNQIAO_PRIVATE_PLUGIN }}` 被展开，真实 Login HTTP 回调到达插件时，路径与管理端持有的独立随机秘密路径精确匹配。
2. 在官方进程启动前，直接向插件请求缺少秘密的路径和错误秘密路径，均返回 HTTP **403**；正确路径不是仅靠静态路由猜测得到。
3. 插件秘密为独立 256 bit 随机值，与 admission token 不同，只进入 frps 环境。frpc 环境没有该键或值；frps/frpc 配置和 argv 不含明文秘密，进程 stdout/stderr 均丢弃。
4. 证据只记录 Login 的 op、字段名对应 JSON 类型和 `expected_path_match=true`。没有保存原始 URL、查询串、body、credential、admission、插件秘密、grant secret 或 RunID 值。

这证明固定版本官方二进制的**实际回调路径展开与路由匹配**。Login 插件调用仍发生在 native admission 校验前，本实验不称客户端 connected，不声称认证了 RunID，也不证明代理注册或数据面可用。

## 可复现命令

仅在获得 `37050–37069` 独占窗口后执行真实实验。驱动先逐一检查全部 20 个端口；任何冲突直接输出 `status=not_run`，不会启动服务或终止已有进程。

```sh
# 默认无 socket 的单元测试
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s tests/privateaccess -p 'test_plugin_auth_path_experiment.py' -v

# 实际官方 main 实验
PYTHONDONTWRITEBYTECODE=1 \
YQ_FRP_BIN_DIR="$PWD/.cache/review/frp-official/frp_0.72.0_linux_amd64" \
python3 tests/privateaccess/plugin_auth_path_experiment.py \
  --output tests/fixtures/privateaccess/plugin-auth-v072.json
```

真实实验退出码：`pass=0`、`fail=1`、`not_run=2`。本次两条命令均退出 0；单元测试 **7/7 通过**，真实实验 fixture 为 `status=pass`。早期二进制故障注入回归确认：即使此前已有绿色检查，内存结果和落盘 JSON 都保持 `status=fail`，不能伪通过。

实现入口：[plugin_auth_path_experiment.py](../../tests/privateaccess/plugin_auth_path_experiment.py)；测试：[test_plugin_auth_path_experiment.py](../../tests/privateaccess/test_plugin_auth_path_experiment.py)；脱敏结果：[plugin-auth-v072.json](../../tests/fixtures/privateaccess/plugin-auth-v072.json)。

## 官方二进制事实

| 二进制 | `--version` | 字节 | SHA256 |
|---|---:|---:|---|
| frpc | 0.72.0 | 17461410 | `522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e` |
| frps | 0.72.0 | 21319842 | `4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89` |

驱动同时要求版本和 SHA256 与既有已核验归档成员一致，否则失败；本次没有重新下载或重新声明发行签名验证。两份配置在启动前均执行官方 `verify --strict-config=true`，退出码均为 0，但最终结论来自后续实际主程序 HTTP 回调，而不是 parser 结果。

## 配置、端口和秘密边界

- 全量预检：`37050–37069` 共 20 个端口，无冲突。
- 实际监听：插件 `127.0.0.1:37050`，frps `127.0.0.1:37051`。`37052` 仅作为未连接的 STCP localPort 配置，不启动目标服务。
- frps 环境仅含 `YUNQIAO_PRIVATE_TOKEN`、`YUNQIAO_PRIVATE_PLUGIN`。
- frpc 环境仅含 `YUNQIAO_PRIVATE_TOKEN`、`YUNQIAO_PRIVATE_CREDENTIAL`、`YUNQIAO_PRIVATE_GRANT_SECRET`；没有 `YUNQIAO_PRIVATE_PLUGIN`。
- admission、credential、grant secret、插件秘密分别随机生成且互不相同；配置只含环境模板。临时目录为 0700，两份配置为 0600。
- 请求、读取、写入、官方版本/配置校验、事件等待及进程回收均有超时。错误输出不回填原始异常或官方进程输出，避免秘密进入证据。

## 实际观测与回收

| 检查 | 结果 |
|---|---|
| 缺少秘密 path 的直接 POST | HTTP 403 |
| 错误秘密 path 的直接 POST | HTTP 403 |
| 官方 frps 实际 Login 回调 | 1 次 |
| 实际回调 path 与预期秘密 path | 精确匹配，true |
| 插件 200 响应写完 | true |
| Login 记录 | 仅 op、envelope/content key 类型、path_match；无 `run_id` 键 |
| 配置与 argv 明文秘密 | 无 |
| frpc 环境中的插件秘密键/值 | 无 |
| fixture 独立字符串扫描 | 64 位十六进制值仅为两项官方二进制 SHA256 |
| frpc / frps 回收 | 均由实验 SIGTERM 后同步 wait，退出码 -15，reaped=true |
| 插件线程与端口 | 线程停止，端口释放 |
| 清理错误 / 临时目录 | 0 / 已删除 |

`processes_alive_after_callback=true` 只表示两个 OS 进程当时尚未退出，不是连接、认证或健康状态。

## 证据文件 SHA256

| 文件 | SHA256 |
|---|---|
| `plugin_auth_path_experiment.py` | `7af6491f39278200d7683f718707307131311afd83e9e9ad8a294018818534ee` |
| `test_plugin_auth_path_experiment.py` | `9010dbb52a2c48132efb6cda8c1f0154c2534a2bc3cc9cfe1ec17a86c1c6ec16` |
| `plugin-auth-v072.json` | `cde22783144d7d955dc85786b01042b8b57c6e2155a7fc2a2238e9a077229f31` |

## 主代理独立复核

主代理先审阅驱动、无 socket 测试及本记录，再独立重跑相同单元测试与官方实际 main 实验。单元测试仍为 **7/7 pass**；独立实验采样 `2026-12-03T10:00:16.404937Z`，状态 `pass`：全 20 端口无冲突，两个错误路径均 403，实际 Login 回调 1 次且秘密 path 精确匹配，两个官方配置 verify 均退出 0。frpc/frps 均退出 -15 并同步回收，插件线程停止、端口释放、临时目录删除，清理错误为 0。

独立结果另存本地 `.cache/review/private-plugin-auth-v072-independent.json`，没有覆盖上表 fixture；本地原始日志不纳入 Git。主代理重新计算了上表三项源码/fixture SHA256，全部一致；独立扫描 fixture 的全部 64 位十六进制串，只发现上述两个公开官方二进制 SHA256。本次复核不扩大实验结论，也不替代后续生产接线测试。

## 非能力声明

秘密 URL path 是 bearer capability，**不能防御 root、同一 UID 或能够读取管理端 vault/进程环境的攻击者**。本实验没有实现或验证 latest-ledger 授权、角色凭据校验、RunID 绑定、provider readiness、visitor 数据流、撤销断流、跨设备或公网可达性，也没有批准 T3 生产接线。后续仍需独立复核并由主代理决定生产扩展。
