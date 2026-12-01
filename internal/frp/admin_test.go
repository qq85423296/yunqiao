package frp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAdminClientAuthenticationStatusAndReload(t *testing.T) {
	ports := newTestPorts()
	listener, port := listenTestHTTP(t, ports)
	const username = "loopback-admin"
	const password = "loopback-password-0123456789"
	reloaded := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, secret, ok := r.BasicAuth()
		if !ok || user != username || secret != password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/version":
			_, _ = w.Write([]byte(EngineVersion + "\n"))
		case "/api/status":
			_ = json.NewEncoder(w).Encode(map[string][]ProxyStatus{"http": {{Name: "dev_a.http.web", Type: "http", Status: "running"}}})
		case "/api/proxy/http":
			_, _ = w.Write([]byte(`{"proxies":[{"name":"dev_a.http.web","type":"http","status":"running","todayTrafficIn":123456,"todayTrafficOut":654321}]}`))
		case "/api/proxy/http/dev_a.http.web":
			_ = json.NewEncoder(w).Encode(ProxyStatus{Name: "dev_a.http.web", Type: "http", Status: "running"})
		case "/api/serverinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": EngineVersion, "bind_port": 37000})
		case "/api/reload":
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			reloaded = true
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	serveTestHTTP(t, listener, handler)
	config := AdminConfig{Address: "127.0.0.1", Port: port, Username: username, Password: password, Timeout: time.Second}
	client, err := NewAdminClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Healthy(context.Background()); err != nil {
		t.Fatal(err)
	}
	status, err := client.Status(context.Background())
	if err != nil || status["http"][0].Status != "running" {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	proxies, err := client.Proxies(context.Background(), "http")
	if err != nil || len(proxies) != 1 {
		t.Fatalf("proxies=%+v err=%v", proxies, err)
	}
	if proxies[0].TodayTrafficIn != 123456 || proxies[0].TodayTrafficOut != 654321 {
		t.Fatalf("today traffic was not mapped from the official JSON fields: %+v", proxies[0])
	}
	proxy, err := client.Proxy(context.Background(), "http", "dev_a.http.web")
	if err != nil || proxy.Name != "dev_a.http.web" {
		t.Fatalf("proxy=%+v err=%v", proxy, err)
	}
	if _, err := client.ServerInfo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.ServerHealthy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.Reload(context.Background()); err != nil || !reloaded {
		t.Fatalf("reload=%v called=%t", err, reloaded)
	}
	badConfig := config
	badConfig.Password = "incorrect-password"
	badClient, err := NewAdminClient(badConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badClient.Version(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong Admin auth was not rejected: %v", err)
	}
}

func TestAdminClientHardTimeoutAndLoopbackRestriction(t *testing.T) {
	if _, err := NewAdminClient(AdminConfig{Address: "192.0.2.1", Port: 37000, Username: "a", Password: "password"}); err == nil {
		t.Fatal("non-loopback Admin address accepted")
	}
	ports := newTestPorts()
	listener, port := listenTestHTTP(t, ports)
	serveTestHTTP(t, listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
		_, _ = fmt.Fprint(w, EngineVersion)
	}))
	client, err := NewAdminClient(AdminConfig{Address: "127.0.0.1", Port: port, Username: "a", Password: "password", Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := client.Version(context.Background()); err == nil {
		t.Fatal("slow Admin response did not time out")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Admin timeout was not bounded: %s", elapsed)
	}
}
