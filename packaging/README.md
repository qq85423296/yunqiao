# 云桥发行打包

本目录定义管理中心、连接端的 Linux 与 fnOS 分发方式。正式程序由项目根目录的 `scripts/build_release.sh` 和 `scripts/build_release.py` 构建。

## 分发原则

- 管理中心与连接端分开构建、分开分发。
- Linux 按 amd64 / arm64 分包；fnOS FPK 按 x86 / arm 分包。
- 管理中心只携带当前架构的管理后端、管理 UI、SQLite、Server Plugin 和 frps。
- 连接端只携带当前架构的轻量 Agent、只读 UI、配置缓存和 frpc，不包含 frps、管理数据库或完整管理后台。
- 每设备独立 frps 实例在 VPS 上共享同一份 frps 二进制，不复制 N 份引擎。
- 所有官方 frp 归档必须先验证 v0.72.0 锁定 SHA256，失败即停止。

## 构建

```sh
export GO_BIN=/path/to/go
export FRP_AMD64_ARCHIVE=/absolute/path/frp_0.72.0_linux_amd64.tar.gz
export FRP_ARM64_ARCHIVE=/absolute/path/frp_0.72.0_linux_arm64.tar.gz
scripts/build_release.sh
```

脚本不隐式下载归档，不使用 `curl | bash`，不自动启动系统服务。构建产物位于 `dist/`：

- `yunqiao-manager-linux-{amd64,arm64}.tar.gz`
- `yunqiao-connector-linux-{amd64,arm64}.tar.gz`
- `yunqiao-connector-fnos-{amd64,arm64}.fpk`
- `SHA256SUMS`

## 已验证结果

最近一次真实构建已完成：

- 四个角色/架构 Go 二进制构建成功。
- 四个 Linux 发行包和两个 fnOS FPK 均生成成功。
- `tests/package_release.py --artifacts-only`：**7/7 真实产物检查通过**。
- 包内 ELF 架构、角色隔离、官方归档 SHA256、文件权限、systemd 单元、FPK 内层 `app.tgz`、manifest 和脚本语法均通过检查。
- `SKIP_BUILD=1 scripts/build_release.sh`：9 项源结构与隔离钩子检查通过。
- fnOS 安装/停止/卸载钩子模拟验证了配置与凭据保留、备份和 PID 身份核验。

## fnOS 运行入口

FPK 启动脚本会：

1. 备份现有配置与数据，但不删除凭据。
2. 使用包内 `bin/frpc` 作为官方引擎。
3. 通过 `-gateway-socket` 暴露 `app.sock`，fnOS 桌面配置指向 `/app/yunqiao-connector`。
4. 不启动未配置的开发监听，不自动替换运行中的进程。

`app/ui/config` 使用 `gatewaySocket: app.sock`，连接端 Go 服务直接提供正式只读控制台，不再使用静态占位页。真实 fnOS 安装和桌面路由仍需在目标设备上验收。

## Linux 安装

tar.gz 包含对应角色的 Go 二进制、当前架构 frp、正式 Web 资源、systemd 单元和显式安装脚本。安装脚本打印人工确认步骤，不自动启动服务。systemd 单元使用独立用户、最小权限和明确的可写目录。

## 未实测边界

- 真实 fnOS 安装、桌面入口、升级、卸载与恢复。
- 真实 Linux systemd 安装启停、跨版本升级与回滚。
- 真实 frp 公网隧道和独立公网客户端验收。

这些环境验证不应由“包已生成且清单通过”推断为完成。
