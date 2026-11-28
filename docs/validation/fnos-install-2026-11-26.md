# 云桥连接端 fnOS 真机安装与黑屏修复记录

**日期：2026-11-26**
**最终版本：0.1.4**
**目标：当前飞牛设备，x86_64，安装卷 ID 3**

## 初始安装与问题

1. 完成 trim-cli OAuth 管理员授权；回执确认 `admin=true`、`uid=1000`。
2. 对初始 FPK 执行 dry-run：包解析成功，系统版本匹配，无额外安装向导或依赖变更。
3. 初次安装 0.1.0 后，用户报告飞牛桌面打开黑屏。
4. 排查确认：FPK 把 `app.sock` 创建在应用私有 `var` 目录，fnOS 桌面网关无法使用该路径连接后端。
5. 另发现并解决启动端口冲突：原型预览从 37001 迁到 37002，连接端保留回环 `127.0.0.1:37001`。
6. 又发现响应头 `X-Frame-Options: DENY` 与 `frame-ancestors 'none'` 禁止 fnOS 桌面 iframe 嵌入，因此黑屏实际包含两个独立根因。
7. 最后发现飞牛入口 `/app/yunqiao-connector` 下相对资源会错误解析到域名根目录，且 CSP `base-uri 'none'` 又阻止了修正用的 `<base>` 标签，导致“能打开但没有样式”。

## 修复

- FPK 升级到 0.1.4，同时处理全部根因：
  - 套接字改为 `${TRIM_APPDEST}/app.sock`，使用 fnOS 应用目标目录。
  - 静态 UI 改为 `X-Frame-Options: SAMEORIGIN` 与 `frame-ancestors 'self'`，允许飞牛桌面同源 iframe，不开放跨域嵌入。
  - HTML 增加应用级 `<base>`，静态处理器剥离 fnOS 网关前缀，CSS/JS 不再请求错误的域名根路径。
  - CSP 改为 `base-uri 'self'`，允许同源 base 标签，不再阻止资源基址修正。
- 保留 Unix Socket 权限 `0600`，不绕过包用户隔离。
- 飞牛不允许直接覆盖安装旧版，因此经用户确认后卸载旧版并安装修复版；升级/卸载钩子均保留备份。
- 新安装任务：`1795663756153847699-yunqiao-connector`。

## 最终验证

- `app status yunqiao-connector`：`status=running`、`version=0.1.4`、`isOpen=true`。
- 桌面入口已生成：`entry:1772858`，路径 `/app/yunqiao-connector`。
- 真实健康接口 `http://127.0.0.1:37001/api/health` 返回：
  ```json
  {"engineState":"not_started","frpConnected":false,"role":"connector","status":"ok"}
  ```
- 正确套接字 `/var/apps/yunqiao-connector/target/app.sock` 已存在，权限为 0600，所有者为 `yunqiao-connector`；旧 `var/app.sock` 已不存在。
- 已安装版本的响应头包含 `X-Frame-Options: SAMEORIGIN`、`frame-ancestors 'self'` 和 `base-uri 'self'`，不再阻止 fnOS 桌面 iframe 或资源基址。
- 通过 `/app/yunqiao-connector/styles.css` 与 `/app/yunqiao-connector/app.js` 实际读取到 CSS 和 JS，确认网关前缀下资源不再落到错误路径。
- 使用真实 Chromium 打开已安装连接端页面并保存截图，绑定表单和说明正常显示，不再黑屏。
- 截图证据：`.impeccable/review/fnos-installed/connector-390.png`。
- 未认证访问 fnOS 网关仍返回 `invalid token`，说明网关鉴权没有被关闭。
- 公网地址 `https://zhp123.fnos.net/app/yunqiao-connector` 实测返回 HTTP 200 + `invalid token`，不是连接拒绝；未携带用户会话时不把它当作完整页面通过证据。

## 尚未验证

- 用户在已登录的飞牛桌面浏览器中再次打开后的最终视觉确认，需要用户操作一次。
- 直接以包内身份读取 app.sock 需要系统权限；sudo 需要密码，本次未绕过该限制。
- 管理中心绑定与真实隧道尚未由用户配置。

## 当前安装包校验

`dist/yunqiao-connector-fnos-amd64.fpk` 当前 SHA256：

```text
87f0879ce7e2e48f2df0af85677f3e4dfe4c7add730a970ed418daab6bbeab4b
```

## 下一步

请重新打开飞牛桌面的“云桥连接端”。如果页面仍异常，请保留当前版本并反馈截图；若正常，即可输入管理中心 HTTPS 地址和一次性接入材料完成绑定。
