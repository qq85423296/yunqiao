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
<title>云桥 · 通道未找到</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f5f4;color:#182624;font:16px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
main{width:min(520px,calc(100% - 40px));padding:36px;box-sizing:border-box;border:1px solid #dce4e0;border-radius:14px;background:#fff;box-shadow:0 12px 32px rgba(20,42,35,.08)}
h1{margin:0 0 12px;font-size:24px;color:#18354a}h2{margin:0 0 12px;font-size:19px}p{margin:8px 0;color:#5c6e68}strong{color:#236b5b}
</style>
</head>
<body><main><h1>云桥</h1><h2>当前访问通道不可用</h2><p>未命中任何云桥 HTTP 通道。</p><p>请检查公网地址和端口，或在管理中心确认通道已启用并完成同步。</p><p><strong>这不是你的本地业务页面。</strong></p></main></body>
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
