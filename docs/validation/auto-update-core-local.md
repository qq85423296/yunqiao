# 自动更新可信核心：本地验证记录

日期：2026-12-04。范围仅限 `internal/autoupdate` 的清单、版本、源发现、下载和 Linux 解包核心。本文记录离线单元测试，不是 GitHub/Gitee 发布、真实系统安装或运行验收。

## 已实现边界

- `VerifyManifest` 对原始 JSON 执行 64 字节 detached Ed25519 验签；清单最大 128 KiB。严格拒绝未知键、重复键、大小写别名、缺字段、`null` 和尾随 JSON，并校验时间、提交、稳定版本及六个白名单资产。
- 清单包含独立单调 `release_seq`（1..MaxInt64）；资产包含必填 `data_schema` 和 `rollback_safe`。`rollback_safe=false` 可在核心解析和传递，自动安装门禁由 supervisor 执行。
- `Discover` 检查所有可达源，返回最高已验签 `release_seq`，不过滤同版或旧版。同 seq 或同 tag 的原始清单 SHA256 不同会返回 `ErrReleaseConflict`。候选保留原始 JSON、摘要和原始已验证 64 字节签名，供 supervisor 做持久高水位和同 tag 替换检查；`Mirrors` 只收集与所选原始清单 digest 完全相同的有效已验签源，保持配置优先级。
- `Check` 复用 `Discover` 后才比较当前版本；同版或较旧版本返回 `ErrNoUpdate`。最高 seq 缺当前平台资产时不会改选低 seq 资产。
- 固定 Gitee 优先、GitHub 后备源；外部 latest metadata 最大 1 MiB，仅读取 `tag_name`、`draft`、`prerelease`，资产 URL 不予信任。下载 URL 由固定源、tag 和白名单资产名重新构造。
- 下载要求精确 size 和 SHA256，使用 `O_EXCL`，失败删除自己的部分文件；远端传输、HTTP status、大小或 hash 失败后依次尝试同 digest `Mirrors`，不会拼接不同清单。目标已存在、本地创建/写入/关闭/清理失败立即返回，不盲切源。默认 HTTP 总超时 60 秒，不设置凭据或 Cookie Jar。重定向仅允许 HTTPS 且 host 为 `github.com`、`api.github.com`、`objects.githubusercontent.com`、`release-assets.githubusercontent.com` 或 `gitee.com`，端口仅默认或 443。
- Linux tar.gz 解包要求新目录，剥离唯一 `packageRoot`，输出 `destination/bin` 和 `destination/yunqiao-version`。拒绝路径穿越、反斜杠、绝对路径、第二包根、重复路径、链接、设备、特殊项、保留状态目录和 `update-manifest.json`/`update-manifest.sig` 注入。
- 解包限制为 10000 项、总文件内容 1 GiB、单项 512 MiB；校验角色二进制、对应 frp 引擎、可执行位和稳定版本文件。fnOS FPK 只识别，不在此函数解包或安装。
- 解包过程中使用临时 owner-only 权限，成功后统一为目录/可执行文件 0555、普通文件 0444；不采用归档 owner、setuid 或可写权限。staging 父目录保护和正式发布目录权限由 supervisor 管理。

## 最终离线命令

工作目录为 `云桥/`（本仓库根目录）。使用项目内 Go 1.26.0，禁止工具链自动切换和模块网络下载：

```bash
GO="$PWD/.cache/toolchains/go1.26.0/bin/go"
GOCACHE="$PWD/.cache/go-build"
export GOCACHE GOTOOLCHAIN=local GOPROXY=off

set -o pipefail
"$GO" test ./internal/autoupdate -count=1 -v \
  2>&1 | tee /tmp/yunqiao-auto-update-core-go-test.log
"$GO" test -json ./internal/autoupdate -count=1 \
  > /tmp/yunqiao-auto-update-core-go-test.json
"$GO" vet ./internal/autoupdate
```

最终结果：

| 检查 | 结果 |
|---|---|
| 普通详细测试 | exit 0 |
| JSON 测试事件 | **137 pass = 41 个顶层测试 + 96 个子测试，0 fail，0 skip** |
| 包结果 | `ok yunqiao/internal/autoupdate`，exit 0 |
| `go vet` | exit 0，无输出 |
| Go 构建缓存 | `$PWD/.cache/go-build` |
| 详细日志 | `/tmp/yunqiao-auto-update-core-go-test.log` |
| JSON 原始事件 | `/tmp/yunqiao-auto-update-core-go-test.json` |

测试使用注入 `RoundTripper`、临时目录和本地生成 tar.gz；没有 `httptest.NewServer`、随机端口或 socket 监听，没有请求真实外部数据。负例覆盖签名篡改、过期、未来发布时间、严格 JSON、release_seq/digest 冲突、防降级、源回退、错误平台、超限响应、hash 损坏、精确大小、覆盖保护、危险重定向、路径穿越、链接/设备、重复成员、元数据注入、错误角色/权限/版本和归档数量/大小限制。镜像专项覆盖主源传输错误、502、短包、超包和 hash 损坏后的同 digest 回退、双源均坏无残留、不同 digest 不入镜像，以及本地已有目标时零请求立即失败、本地创建失败时不试镜像。

## 未执行与验收边界

- 真实 GitHub/Gitee Release 元数据、签名清单和六个平台资产回读：**not_run**。
- 真实下载双端同步发布包、真实 Linux/fnOS 安装、停止、升级、回滚和公网暴露：**not_run**。
- supervisor 的持久高水位、schema 迁移、rollback_safe 自动更新门禁和进程生命周期：由对应模块单独验证，不能由本核心单元测试替代。
- race、真实系统用户/ACL 和跨设备验收：**not_run**。

本记录不修改 `go.mod`，不实现监听、安装、进程切换或提交；`/tmp` 日志与 `.cache` 缓存不是发布资产。
