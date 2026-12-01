package manager

import (
	"os"
	"path/filepath"
)

const yunqiaoNotFoundHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>云桥 · 通道未命中</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f5f6f8;color:#16191f;font:16px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
main{width:min(580px,calc(100% - 40px));padding:32px;box-sizing:border-box;border:1px solid #e2e6ec;border-radius:14px;background:#fff;box-shadow:0 8px 24px rgba(16,24,40,.035)}
h1{margin:0 0 14px;font-size:22px}h2{margin:14px 0 10px;font-size:15px;color:#3d4653}p{margin:6px 0;color:#616b7a;font-size:14px}
ul{margin:6px 0;padding-left:20px;color:#616b7a;font-size:13px;list-style:disc}li{margin:3px 0}
strong{color:#a94a44}code{background:#f1f3f7;padding:2px 6px;border-radius:4px;font-size:13px}
</style>
</head>
<body><main><h1>云桥 · 公网入口已到达，未命中代理</h1><p>本页面由云桥公网中转站（frps）返回，说明端口和进程正常。未命中通道的可能原因：</p><ul><li><strong>连接端未连接专属 bind 端口</strong> — 这是最常见的原因。检查设备防火墙/安全组是否允许从 NAS 到云服务器的 <code>bind_port</code>。</li><li>连接端离线或尚未完成一次配置同步。</li><li>通道已在管理中心删除或停用，但旧入口仍被访问。</li><li>通道配置已下发但代理健康检查未通过。</li></ul><h2>检查步骤</h2><p>1. 打开云桥管理中心“设备管理”，确认本通道所属设备的管理状态和引擎状态。</p><p>2. 查看该设备的“专属实例 bind 端口”，确保 <strong>从 NAS 可以 telnet 到云服务器的 bind 端口</strong>。</p><p>3. 如已绑定，点击通道的“状态监测”，查看五段证据。</p><p>这不是你的本地业务页面。</p></main></body>
</html>
`

func writeYunqiaoNotFoundPage(workDir string) (string, error) {
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(workDir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(workDir, "404.html")
	if err := os.WriteFile(path, []byte(yunqiaoNotFoundHTML), 0600); err != nil {
		return "", err
	}
	return path, os.Chmod(path, 0600)
}
