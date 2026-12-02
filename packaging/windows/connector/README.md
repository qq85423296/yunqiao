# 云桥 Windows amd64 连接端打包源

本目录是 **WiX v4 安装工程源码**，不是已签名或已验证的 MSI 发布包。

## 固定边界

- 服务名：`YunqiaoConnector`
- 角色：仅连接端，包含 `yunqiao-connector.exe`、官方 `frpc.exe`、LICENSE 和 NOTICE
- 不包含管理中心、frps、SQLite 管理库、其他架构或其他角色文件
- 服务账户：LocalService
- 服务 SID：`restricted`
- 数据目录：`C:\ProgramData\Yunqiao\Connector`
- WiX SDK：`4.0.6`，通过 `YunqiaoConnector.wixproj` 的 MSBuild SDK 版本锁定
- 数据目录 ACL 目标：SYSTEM、Administrators、`NT SERVICE\YunqiaoConnector`

## 构建前提

1. 在受支持的 Windows amd64 构建机安装受支持的 .NET SDK。
2. 使用当前源码构建 `bin/yunqiao-connector.exe`，目标为 `windows/amd64`。
3. 放入官方 frp v0.72.0 的 Windows amd64 `bin/frpc.exe`。发布前必须在正式锁定表中记录官方归档 URL、SHA256、二进制哈希和签名，当前未完成该门禁。
4. 确认 `YunqiaoConnector.wxs` 通过 WiX 4.0.6 编译。当前环境没有 WiX、dotnet、PowerShell，ServiceSid 和 PermissionEx 尚未完成编译级验证。
5. 在 Windows 11 与 Server 2022 独立环境完成安装、绑定、服务重启、修复、升级和卸载测试后，才允许标记正式包。

构建入口示例（前提满足后）：

```powershell
dotnet build .\YunqiaoConnector.wixproj -c Release -p:Platform=x64
```

不要在生产主机运行来源不明或未签名的 MSI。安装、停止、升级、卸载和公网暴露必须另行取得用户确认。
