# 贡献云桥

感谢贡献代码、文档、测试和 issue。

## 开发边界

- 使用官方 frp 二进制、进程、配置、Admin API 和 Server Plugin，不 fork frp。
- 管理中心与连接端保持独立入口和独立安装包。
- 不提交真实凭据、VPS/NAS 地址、数据库、备份或云盘私有算法。
- 示例公网地址使用 `203.0.113.10`，示例局域网地址使用 `192.168.1.100`。

## 提交前

```sh
gofmt -w cmd internal
go vet ./...
go test ./...
node --check web/manager/app.js
node --check web/connector/app.js
sh -n packaging/start.sh
sh -n packaging/stop.sh
```

修改发行包时，运行 `scripts/build_release.sh` 和 `tests/package_release.py`。真实 frp、fnOS 和公网验证必须标明实际环境，不能用 fixture 或静态截图替代。

## 提交与审查

- 使用清晰的小提交，并说明行为变化、风险和验证方式。
- 新功能或 bug 修复附可重复测试。
- 不弱化鉴权、撤销、失败关闭、秘密脱敏或最后良好配置恢复。
- UI 修改需验证桌面与移动布局，并说明真实 API 与模拟测试的区别。

许可证：Apache-2.0。
