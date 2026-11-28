package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestStaticHandlerAllowsSameOriginFrames(t *testing.T) {
	files := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html><title>云桥连接端</title><script src=\"app.js\"></script></html>")},
		"app.js":     &fstest.MapFile{Data: []byte("console.log('ok')")},
		"styles.css": &fstest.MapFile{Data: []byte("body{color:#18354a}")},
	}
	handler := Handler(files)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	if got := response.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Fatalf("X-Frame-Options = %q; fnOS iframe would be blocked", got)
	}
	csp := response.Header().Get("Content-Security-Policy")
	if csp == "" || !strings.Contains(csp, "frame-ancestors 'self'") {
		t.Fatalf("CSP does not allow same-origin iframe: %q", csp)
	}
	if strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP still blocks every iframe: %q", csp)
	}
	if !strings.Contains(csp, "base-uri 'self'") || strings.Contains(csp, "base-uri 'none'") {
		t.Fatalf("CSP blocks the required same-origin base element: %q", csp)
	}
}

func TestStaticHandlerServesAssetsThroughGatewayPrefix(t *testing.T) {
	files := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html><title>云桥连接端</title></html>")},
		"styles.css": &fstest.MapFile{Data: []byte("body{color:#18354a}")},
		"app.js":     &fstest.MapFile{Data: []byte("console.log('ok')")},
	}
	handler := Handler(files)
	for _, test := range []struct{ path, contentType, body string }{
		{"/app/yunqiao-connector/styles.css", "text/css", "body{color:#18354a}"},
		{"/app/yunqiao-connector/app.js", "text/javascript", "console.log('ok')"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d", test.path, response.Code)
		}
		if contentType := response.Header().Get("Content-Type"); !strings.Contains(contentType, test.contentType) {
			t.Fatalf("%s content type = %q", test.path, contentType)
		}
		if response.Body.String() != test.body {
			t.Fatalf("%s returned %q instead of asset content", test.path, response.Body.String())
		}
	}
}
