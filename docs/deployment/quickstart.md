# 云桥最简单安装：一条命令 + 网页初始化

> 适用于先通过 IP+端口使用云桥。当前启动脚本为显式开发 HTTP 模式，正式公网长期使用仍建议 HTTPS。

## 命令部署

1. 将 `yunqiao-manager-linux-amd64.tar.gz` 上传到服务器指定目录，例如 `/www/wwwroot/yunqiao/`。
2. 解压：

```sh
cd /www/wwwroot/yunqiao
tar -xzf yunqiao-manager-linux-amd64.tar.gz
```

3. 启动，**不需要填写 IP 或密码参数**：

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./start.sh
```

脚本自动完成：

- 创建 `data/` 数据目录。
- 生成并保存管理会话秘密和数据库密钥，权限 0600。
- 自动检测服务器地址；也可以在网页安装时修改。
- 启动管理中心、Server Plugin 和官方 frps。
- 首次打开首页即可设置管理员密码和管理中心地址。

打开 `http://服务器地址:37000` 首页，在网页中：

1. 设置管理员密码。
2. 确认管理中心访问地址，例如 `http://203.0.113.10:37000`。
3. 点击“完成安装并登录”。

此后日常登录只使用你设置的管理员密码，不需要复制 Admin Token。

## 宝塔部署

不需要使用“添加 Go 项目”表单，也不需要逐个填写项目执行文件、项目名称、端口和执行命令。

1. 在宝塔“文件”中进入 `/www/wwwroot/yunqiao/`。
2. 上传 `yunqiao-manager-linux-amd64.tar.gz` 并解压。
3. 打开宝塔“终端”，执行：

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./start.sh
```

4. 浏览器打开 `http://服务器地址:37000` 首页，在网页完成密码和管理中心地址设置。

如果希望后台运行：

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
nohup ./start.sh > start.log 2>&1 &
```

长期使用也可以在宝塔计划任务中添加 Shell 启动任务，但首次安装仍先通过网页完成。

## 停止

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./stop.sh
```

停止脚本只处理当前安装目录的 PID，不会停止其他云桥实例，也不会删除设备、通道或密码数据。

## 更新

```sh
cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./stop.sh

cd /www/wwwroot/yunqiao
tar -xzf yunqiao-manager-linux-amd64.tar.gz

cd /www/wwwroot/yunqiao/yunqiao-manager-linux-amd64
./start.sh
```

不要删除 `data/`。密码、管理中心地址、设备和通道配置会保留。

## 检查

```sh
curl http://127.0.0.1:37000/api/health
```

默认端口：

- 管理中心：TCP `37000`
- frps bind：TCP `40000-40009`
- 默认 HTTP vhost：TCP `41000-41009`
- 自定义公网端口：按通道实际配置开放

如果通过宝塔反代管理中心，可以只开放宝塔入口端口；frp 数据面和通道端口仍按实际使用开放。

## 连接端

在管理中心生成接入材料后，到飞牛连接端“一键导入”。连接端允许 `http://` 和 `https://` 管理地址。

## 公网通道地址

`custom_domain` 支持：

- `app.example.com`
- `203.0.113.10`
- `203.0.113.10:37001`

未指定端口时使用设备 vhost 端口。也支持同一设备多个公网端口，主端口由 frps 监听，额外端口由管理中心端口路由器转发。

## 已验证范围

- 无参数 `./start.sh` 启动。
- 一次性网页安装、bcrypt 密码哈希和密码登录。
- 管理中心地址持久化与重启恢复。
- 当前目录 `./stop.sh` 隔离停止。
- 官方 frpc/frps 的真实 HTTP 内容传输。

这些验证不替代生产 HTTPS 和独立公网客户端验收。
