# 云桥最简单安装：一条命令 + 网页初始化

> 适用于通过 IP+端口使用云桥。当前启动脚本为显式开发 HTTP 模式，正式公网长期使用仍建议 HTTPS。

## 一键安装与更新（推荐）

在 VPS 执行一行命令即可安装最新版：

```sh
curl -fsSL https://gitee.com/zhpjuyun/yunqiao/raw/main/scripts/install-manager.sh | sudo bash
```

Gitee 国内源优先下载，自动识别 amd64/arm64，校验 SHA256 后启动。安装和更新是同一条命令：以后再次运行会自动检测新版本，显示更新日志，确认后停止旧实例并保留 `data/` 数据目录完成升级。

默认安装到 `/opt/yunqiao`，提示时直接回车确认，也可以输入自定义路径。可选参数：

```sh
YUNQIAO_INSTALL_DIR=/www/wwwroot/yunqiao  # 指定安装目录
YUNQIAO_YES=1                             # 跳过交互确认
YUNQIAO_VERSION=v0.1.5                    # 固定版本，默认取最新
```

也可以使用 GitHub 源获取同一个安装脚本：

```sh
curl -fsSL -H 'Accept: application/vnd.github.raw+json' -H 'User-Agent: yunqiao-installer' https://api.github.com/repos/qq85423296/yunqiao/contents/scripts/install-manager.sh | sudo bash
```

安装包优先从 Gitee 下载，失败时回退 GitHub。所有来源都强制校验 SHA256。

## 首次打开网页

打开 `http://服务器地址:37000`，在网页中：

1. 设置管理员密码。
2. 确认管理中心访问地址，例如 `http://203.0.113.10:37000`。
3. 点击“完成安装并登录”。

此后日常登录只使用你设置的管理员密码，不需要复制 Admin Token。密码由用户决定，非空即可，使用 SHA-256 预摘要和 bcrypt 哈希保存。

## 宝塔部署

不需要使用“添加 Go 项目”表单，也不需要逐个填写执行文件、项目名称、端口和执行命令。

1. 在宝塔“文件”中进入 `/www/wwwroot/yunqiao/`。
2. 上传并解压 `yunqiao-manager-linux-amd64.tar.gz`。
3. 打开宝塔“终端”，执行：

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./start.sh
```

后台运行：

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
nohup ./start.sh > start.log 2>&1 &
```

首次打开首页即可设置密码和管理中心地址。长期使用也可以在宝塔计划任务中添加 Shell 启动任务。

## 停止

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./stop.sh
```

停止脚本只处理当前安装目录的 PID，不会停止其他云桥实例，也不会删除设备、通道或密码数据。

## 更新

直接再次运行上面的一键安装命令，不需要手动删除旧文件。脚本会：

1. 查询最新 Release 并显示更新日志。
2. 输入 `y` 确认更新。
3. 自动停止旧实例。
4. 下载新包并校验 SHA256。
5. 保留 `data/` 数据目录，覆盖程序并启动新版本。

## 连接端

在管理中心生成一次性接入材料，到飞牛连接端粘贴，点击“一键导入并绑定”。连接端只展示管理地址、连接状态、本地目标、映射后的公网地址和状态，不编辑通道。

## 公网通道地址

`custom_domain` 支持：

- `app.example.com`
- `203.0.113.10`
- `203.0.113.10:37001`

未指定端口时使用设备 vhost 端口。也支持同一设备多个公网端口，主端口由 frps 监听，额外端口由管理中心端口路由器转发。

## 已验证范围

- Gitee 国内源下载与 SHA256 校验。
- 无参数启动、网页首次设置密码和密码登录。
- 管理中心地址持久化与重启恢复。
- 当前目录 `./stop.sh` 隔离停止。
- 官方 frpc/frps 的真实 HTTP 内容传输。

这些验证不替代生产 HTTPS 和独立公网客户端验收。
