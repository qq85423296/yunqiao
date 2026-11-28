# Ubuntu 22 + 宝塔部署云桥管理中心

> **简单部署优先使用 [一条命令 + 网页初始化](quickstart.md)**：宝塔“文件”上传解压后，在“终端”执行 `./start.sh`，不需要使用“添加 Go 项目”表单，也不需要命令行填写 IP 或密码。
>
> 本文保留完整生产 HTTPS 配置，适合需要域名和证书的进阶部署。

> 适用：Linux VPS 部署管理中心，飞牛设备安装连接端。
> 当前范围：M1 HTTP 通道；不含 TCP、多节点和自动故障切换。
> 本文是部署手册，不代表已经在你的 VPS 上执行过这些命令。

## 1. 先准备

### VPS

- Ubuntu 22.04，建议 1 vCPU / 1 GB 以上。
- 一个公网 IP。
- 宝塔面板和 Nginx。
- 能使用 SSH 执行 root 命令。
- 云厂商安全组和宝塔“安全”页面都能设置端口规则。

### 域名

准备两个 DNS A 记录，指向 VPS：

```text
yunqiao.example.com   -> VPS 公网 IP
photos.example.com    -> VPS 公网 IP
```

实际使用时替换成自己的域名。`yunqiao.example.com` 用于管理中心和 frps TLS；`photos.example.com` 用于示例访问通道。

### 架构

```sh
uname -m
```

- `x86_64`：下载 `yunqiao-manager-linux-amd64.tar.gz`
- `aarch64`：下载 `yunqiao-manager-linux-arm64.tar.gz`

下载页同时核对 `SHA256SUMS`。

## 2. 安装发行包

假设压缩包已上传到 `/root`：

```sh
cd /root
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf yunqiao-manager-linux-amd64.tar.gz -C /opt
mv /opt/yunqiao-manager-linux-amd64 /opt/yunqiao-manager
chmod 0755 /opt/yunqiao-manager/bin/yunqiao-manager /opt/yunqiao-manager/bin/frps
```

如果 `/opt/yunqiao-manager` 已存在，不要直接覆盖；先备份旧版本和 `/var/lib/yunqiao-manager`。

创建独立用户和目录：

```sh
useradd --system --home /var/lib/yunqiao-manager --shell /usr/sbin/nologin yunqiao-manager || true
mkdir -p /var/lib/yunqiao-manager /etc/yunqiao-manager/tls
chown -R yunqiao-manager:yunqiao-manager /var/lib/yunqiao-manager
chmod 0700 /var/lib/yunqiao-manager /etc/yunqiao-manager/tls
chown -R root:root /opt/yunqiao-manager
```

不要同时启动宝塔的其它 frps 服务；云桥会自己创建每设备独立 frps 进程。

## 3. 在宝塔配置管理中心 HTTPS

在宝塔中：

1. 添加一个反向代理站点，域名填写 `yunqiao.example.com`。
2. 在 SSL 页面申请并启用 Let's Encrypt 证书。
3. 将反向代理目标设为：
   ```text
   http://127.0.0.1:37000
   ```

Nginx 配置中应包含：

```nginx
location / {
    proxy_pass http://127.0.0.1:37000;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 150s;
    proxy_send_timeout 150s;
    proxy_connect_timeout 10s;
    proxy_buffering off;
    client_max_body_size 2m;
}
```

不要把 `127.0.0.1:37000` 直接暴露到公网；公网只使用宝塔的 HTTPS。

## 4. 让云桥读取证书

从宝塔证书目录复制实际证书和私钥。宝塔路径因版本不同，以 SSL 页面显示的文件为准：

```sh
cp /实际路径/fullchain.pem /etc/yunqiao-manager/tls/server.crt
cp /实际路径/privkey.pem /etc/yunqiao-manager/tls/server.key
chown root:yunqiao-manager /etc/yunqiao-manager/tls/server.crt /etc/yunqiao-manager/tls/server.key
chmod 0640 /etc/yunqiao-manager/tls/server.crt /etc/yunqiao-manager/tls/server.key
```

证书必须覆盖 `-tls-server-name` 使用的域名。本文统一使用 `yunqiao.example.com`。

## 5. 创建私密环境变量

```sh
umask 077
ADMIN_TOKEN="$(openssl rand -hex 32)"
DB_SECRET="$(openssl rand -hex 32)"
cat > /etc/yunqiao-manager/manager.env <<EOF
YUNQIAO_ADMIN_TOKEN=${ADMIN_TOKEN}
YUNQIAO_DB_SECRET=${DB_SECRET}
EOF
chmod 0600 /etc/yunqiao-manager/manager.env
unset ADMIN_TOKEN DB_SECRET
```

`YUNQIAO_ADMIN_TOKEN` 用于管理后台登录和 Admin API；`YUNQIAO_DB_SECRET` 用于数据库秘密加密。两者都不能发到聊天、截图或公开日志中。

## 6. 创建完整 systemd 服务

> 包内 `scripts/run.sh` 是简版模板，不包含生产所需的 DB、frps 和 TLS 参数。生产请使用下面的完整服务配置。

```sh
cat > /etc/systemd/system/yunqiao-manager.service <<'EOF'
[Unit]
Description=Yunqiao Manager
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=yunqiao-manager
Group=yunqiao-manager
EnvironmentFile=/etc/yunqiao-manager/manager.env
WorkingDirectory=/var/lib/yunqiao-manager
ExecStart=/opt/yunqiao-manager/bin/yunqiao-manager -addr 127.0.0.1:37000 -public-url https://yunqiao.example.com -relay-addr yunqiao.example.com -db-path /var/lib/yunqiao-manager/manager.db -frps-binary /opt/yunqiao-manager/bin/frps -work-dir /var/lib/yunqiao-manager -plugin-addr 127.0.0.1:37010 -tls-cert-file /etc/yunqiao-manager/tls/server.crt -tls-key-file /etc/yunqiao-manager/tls/server.key -tls-ca-file /etc/ssl/certs/ca-certificates.crt -tls-server-name yunqiao.example.com -bind-port-start 40000 -vhost-http-port-start 41000 -admin-port-start 43000 -frpc-admin-port-start 44000 -remote-port-start 42000 -remote-port-range-size 10 -max-instances 10 -long-poll-max-seconds 30
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=/var/lib/yunqiao-manager

[Install]
WantedBy=multi-user.target
EOF
```

启动：

```sh
systemctl daemon-reload
systemctl enable --now yunqiao-manager
systemctl status yunqiao-manager --no-pager
journalctl -u yunqiao-manager -n 100 --no-pager
```

日志中不应出现管理 token、接入 secret 或设备 data token。

## 7. 防火墙和云安全组

本文示例最多支持 10 台设备。开放：

| 端口 | 用途 |
|---|---|
| TCP 80 | 宝塔 HTTP 跳转和申请证书 |
| TCP 443 | 管理中心 HTTPS、可选的通道 HTTPS |
| TCP 40000-40009 | 每台设备的 frpc → frps 数据连接 |
| TCP 41000-41009 | 仅在不使用 Nginx 通道代理时开放 HTTP vhost |

推荐生产只开放 `40000-40009`，通道再通过宝塔 Nginx 443 转发；`41000-41009` 不必暴露到公网。

不要开放：

- `37000`：管理中心仅本机使用。
- `37010`：Server Plugin 仅本机使用。
- `43000-43009`：frps Admin 仅本机使用。
- `42000-42009`：M1 不使用 TCP 通道，无需开放。

宝塔“安全”页面和云厂商安全组必须同时配置。

## 8. 验证管理中心

```sh
curl -fsS http://127.0.0.1:37000/api/health
curl -fsS https://yunqiao.example.com/api/health
```

预期角色为 `manager`，且 `engineState` 能反映 frps 引擎状态。

浏览器打开：

```text
https://yunqiao.example.com
```

使用第 5 步生成的 `YUNQIAO_ADMIN_TOKEN` 登录。

## 9. 绑定飞牛连接端

在管理中心创建一次性接入材料，然后在飞牛“云桥连接端”中填写：

```text
管理中心 HTTPS URL：https://yunqiao.example.com
enrollment_id：管理中心生成的 ID
secret：管理中心生成的一次性 secret
```

不要只填 6 位数字，不要把管理 token 当作接入 secret。

连接端只需要出站访问：

- `yunqiao.example.com:443`
- `yunqiao.example.com:40000-40009`（实际使用分配到的那一个端口）

飞牛侧无需为 frpc 开放入站端口。

## 10. 创建 HTTP 通道

在管理中心创建：

```text
名称：相册
本地 IP：127.0.0.1
本地端口：飞牛上实际服务端口
Custom Domain：photos.example.com
```

本地服务必须先能在飞牛本机访问：

```sh
curl -I http://127.0.0.1:实际端口
```

云桥分配到的设备 vhost 端口示例为 `41000`。生产推荐在宝塔为 `photos.example.com` 再建一个独立反向代理站点，目标：

```text
http://127.0.0.1:41000
```

Nginx 配置同样保留 `Host`：

```nginx
location / {
    proxy_pass http://127.0.0.1:41000;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
}
```

为 `photos.example.com` 单独申请 SSL。最终访问：

```text
https://photos.example.com
```

注意：不同设备的 vhost 端口不同；第二台设备通常是 `41001`，不要照搬 `41000`。

## 11. 常见错误

### 服务启动提示 `DBSecret must be provided`

`/etc/yunqiao-manager/manager.env` 缺少 `YUNQIAO_DB_SECRET`，或服务没有加载 `EnvironmentFile`。

### 提示 `FRPSBinary must be an absolute path`

`-frps-binary` 没有使用 `/opt/yunqiao-manager/bin/frps`，或文件没有执行权限。

### 提示证书错误

检查：

- 证书和私钥是否成对。
- 证书 SAN 是否包含 `yunqiao.example.com`。
- `yunqiao-manager` 用户是否能读取私钥。
- `-tls-ca-file` 是否指向有效 CA PEM。

### 管理后台能打开，设备无法绑定

依次检查：

1. `https://yunqiao.example.com/api/health` 是否可访问。
2. VPS 的 `40000-40009` 是否开放。
3. 飞牛出站是否能访问管理 HTTPS 和分配的 frps bind 端口。
4. 接入码是否已过期、已被使用或输入不完整。

### 通道失败但管理中心在线

管理中心在线不等于通道健康。按诊断顺序检查：

1. 飞牛本地服务是否可访问。
2. frpc 是否在线、配置是否生效。
3. frps 是否注册该 HTTP 代理。
4. 设备 vhost 端口和 Nginx 目标是否对应。
5. `photos.example.com` 的 DNS、Host 和证书是否正确。

### 修改本地端口后仍访问旧服务

当前实现对同名 HTTP 代理的本地目标变更采用失败关闭策略；请查看管理中心的实际错误和恢复状态，不要把 reload 返回成功当作已切换后端。

## 12. 升级与备份

升级前：

```sh
systemctl stop yunqiao-manager
cp -a /var/lib/yunqiao-manager /var/lib/yunqiao-manager.backup-$(date +%Y%m%d-%H%M%S)
```

然后替换 `/opt/yunqiao-manager` 中的程序，保留：

- `/var/lib/yunqiao-manager`
- `/etc/yunqiao-manager/manager.env`
- TLS 证书和私钥
- systemd 配置

确认新版本正常后再清理旧备份。
