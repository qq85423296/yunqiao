# 自动更新：独立集成验收

日期：2026-12-04。结论：**VERIFIED WITH CAVEATS**。本地实现与离线回归通过；尚未发布或启用生产自动更新。

## 实现与验收范围

Linux amd64/arm64 的 manager、connector 使用独立 supervisor 完成固定 Gitee/GitHub 源发现、原始字节 Ed25519 验签、六资产平台匹配、大小/SHA256 校验、隔离解包、版本预检、私有 Unix 健康握手、切换/重启和失败二进制回退。状态高水位持久化；同序列同 digest 可重试瞬时错误；不回滚数据库。schema 不一致或未明确签署 rollback_safe 的更新不自动安装。

实现由指定国产模型 `yapy/kimi-k3.1-pro` 子智能体完成；lead 独立检查代码、运行测试、核对包与签名并整理提交。其余私有租约功能与既有未提交文档不混入本次提交。

## 独立复核发现并关闭的问题

1. 已完成子进程的 Done 分支丢失 cleanup error：保留原错误，成功结束保持幂等且不额外发信号。
2. ListenUnix 与 chmod 0600 间存在竞态：未就绪时不连接，继续有限期轮询，持续非法仍失败。延迟 chmod 回归覆盖。
3. 同序列/同摘要的临时下载失败重试被高水位抑制：持久反重放与可重试状态分离；取消、预检超时、明确本地临时文件系统错误也不永久拒绝候选。
4. PID/PGID 回收窗口：waitid WNOWAIT 保持 leader PID 保留，序列化精确进程组清理与 sole Wait；不按进程名杀进程。
5. root 监督器与 child 可写 run 父目录的检查/使用窗口：首次 init 与运行期 run 生命周期操作均使用 os.OpenRoot 数据目录锚点；root 模式检查顶层路径祖先信任；初始化已有 run 符号链接、anchor 打开后的父目录替换以及运行期替换均 fail closed，外部 decoy 不被改属主、改模式或删除。
6. root 跨 UID 的身份验证/停止权限：独立 service capability 集保留 CHOWN、DAC_OVERRIDE、KILL、SETGID、SETUID、SYS_PTRACE；无 ambient capabilities。此项仅静态与离线检查，未冒称真机通过。

## 最终独立命令与结果

从仓库根目录运行，未修改现有服务：

```sh
export GOCACHE="$PWD/.cache/go-build" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export YUNQIAO_FRP_DIR="$PWD/.cache/review/frp-official/frp_0.72.0_linux_amd64"
.cache/toolchains/go1.26.0/bin/go test -p=1 -json -count=1 ./... \
  > .cache/review/auto-update-lead-final-all-v3.json
.cache/toolchains/go1.26.0/bin/go vet ./internal/autoupdate ./internal/buildinfo \
  ./internal/updatesupervisor ./cmd/yunqiao-manager ./cmd/yunqiao-connector \
  ./cmd/yunqiao-supervisor ./cmd/yunqiao-release-sign
python3 tests/autoupdate_install.py
python3 tests/package_release.py --structure-only
git diff --check
```

- 全量 Go：exit 0，**1723 个 test/subtest pass、22 个 package pass、8 个 test skip、3 个 package skip、0 fail**。计数包含子测试，不等于 1723 个独立顶层测试。输入为工作树本地提交 `2655e2301105fe205b474ece2de3212b26a2f1b3` 的代码。
- skip：engine ResetForIdentityChangeQuarantinesOldEngine；frp OfficialFRPIntegration、RenderedProcessNonLinuxFailsClosed；privateaccess PrivateOfficialVerify 的 server/provider/visitor、PrivateOfficialVerifyTLSAndSecretIsolation、VaultWindowsFailsClosed。平台/显式环境门禁仍保留。
- 上述范围 go vet：exit 0。
- lead 对首次 init/run 锚点、延迟 chmod、预检超时同摘要重试及私有 PGID/decoy 用例执行 `-count=3`：exit 0，26.137s。
- 安装 dry-run：14/14 pass，使用假 supervisor/systemctl，不代表真实安装或签名初始化成功。
- 包结构：11/11 source checks pass，structure-only 明确跳过真实构建组；真实构建另见下节。
- 上一轮全量曾因健康 socket 初始化竞态失败；保留原始日志，不把它算作通过。最终 v3 日志覆盖健康初始化、重试、运行期锚点和首次 init 锚点修复后的完整代码。
- 测试前检查 37xxx 端口，保留已有监听、不终止外部进程；TCP 相关测试之外的监督器健康测试使用私有 Unix socket。

## 最终六包与签名

隔离快照本地 commit：`eee3cc9db8288fed2475ec7024e4c70312a3970b`。测试版本 v0.0.1、release_seq=1、rollback_safe=false，**不是生产版本或生产信任密钥**。

- 子智能体完整重建：8/8 artifact checks、6 个包 SHA256、2/2 signed checks 通过；amd64 manager/connector --version 对应上述 commit/seq/schema。
- lead 独立比较 supervisor 两个目录共 23 个 Go 源文件，与最终工作树逐字节相同。
- lead 独立核对六资产大小/SHA256、SHA256SUMS、签名长度、测试版本/序列/commit/rollback_safe，并用 OpenSSL 验证：`Signature Verified Successfully`。
- 快照 dist 顶层有 9 个发布文件；另有构建中间目录 go，不属于发布资产。不把“目录全部内容”当九资产上传。
- 临时测试私钥已销毁；仅测试公钥保留。live dist 未覆盖。

可复现原始证据位于 `.cache/review/` 与隔离快照 `.cache/`，缓存与测试私钥不进入提交或发布包。详细包构建证据见 [发布验证](auto-update-release-local.md)。

## 未执行项目与部署前提

- 真实 GitHub/Gitee 签名发布与在线双端回读：not_run。
- 真实 manager/connector + frp 的签名 A→B 升级/失败回退端到端：not_run。单元 helper 与普通官方 frp 测试不能替代它。
- root→非 root 降权、完整 systemd capability 环境、fnOS 真机：not_run；当前验证账户非 root。
- race detector：not_run（当前环境无所需 CGO/GCC）。
- 生产签名私钥与信任公钥引导、现有设备安装/迁移/服务启停：not_run。

因此本次交付是已实现并完成本地验证的 opt-in 自动更新能力，不是“已有线上设备自动升级”。首次部署需管理员设置可信公钥与独立路径，明确签名初始化后再启用 supervisor；后续只有签名、schema、rollback_safe 门禁均满足的版本才自动升级。fnOS FPK 不声称具有原生自动更新能力。操作与参数见 [自动更新部署](../deployment/automatic-updates.md)。
