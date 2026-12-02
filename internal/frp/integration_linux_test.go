package frp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"yunqiao/internal/tlsconfig"
)

func TestOfficialFRPIntegration(t *testing.T) {
	installation := installOfficialForTest(t)
	archivePath := os.Getenv("YUNQIAO_FRP_ARCHIVE")
	if archivePath == "" {
		archivePath = filepath.Join("/tmp/yunqiao-frp-v0.72.0", "frp_linux_"+runtime.GOARCH+".tar.gz")
	}

	t.Run("tampered archive rejected and audit is secret free", func(t *testing.T) {
		manager, err := NewBinaryManager(BinaryManagerConfig{InstallDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		tampered := filepath.Join(t.TempDir(), "tampered.tar.gz")
		source, err := os.Open(archivePath)
		if err != nil {
			t.Fatal(err)
		}
		destination, err := os.Create(tampered)
		if err != nil {
			source.Close()
			t.Fatal(err)
		}
		_, copyErr := io.Copy(destination, source)
		source.Close()
		if copyErr != nil {
			destination.Close()
			t.Fatal(copyErr)
		}
		if _, err := destination.Write([]byte("tamper")); err != nil {
			destination.Close()
			t.Fatal(err)
		}
		if err := destination.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.VerifyArchive(tampered); err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") {
			t.Fatalf("tampered archive result: %v", err)
		}
		auditJSON, err := json.Marshal(installation.Audit)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(auditJSON)), "token") || strings.Contains(strings.ToLower(string(auditJSON)), "password") {
			t.Fatalf("audit contains a secret field: %s", auditJSON)
		}
		if installation.Audit.ArchiveSHA256 != officialArchives[runtime.GOOS+"/"+runtime.GOARCH].SHA256 {
			t.Fatalf("wrong installed archive hash: %+v", installation.Audit)
		}
	})

	root := t.TempDir()
	ports := newTestPorts()
	pluginPort := ports.Port(t)
	plugin := NewServerPlugin(time.Second)
	pluginListener, err := ListenPluginLoopback(pluginPort)
	if err != nil {
		t.Fatal(err)
	}
	pluginServer := NewPluginHTTPServer(plugin)
	pluginHandler := pluginServer.Handler
	pluginServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var envelope struct {
			Version string `json:"version"`
			Op      string `json:"op"`
		}
		body, readErr := io.ReadAll(io.LimitReader(r.Body, maxPluginRequestBytes+1))
		if readErr == nil {
			_ = json.Unmarshal(body, &envelope)
			var shape struct {
				Content struct {
					User          json.RawMessage `json:"user"`
					ProxyName     json.RawMessage `json:"proxy_name"`
					ProxyType     json.RawMessage `json:"proxy_type"`
					CustomDomains json.RawMessage `json:"custom_domains"`
					RemotePort    json.RawMessage `json:"remote_port"`
					Locations     json.RawMessage `json:"locations"`
				} `json:"content"`
			}
			_ = json.Unmarshal(body, &shape)
			if envelope.Op == "NewProxy" || envelope.Op == "NewWorkConn" {
				t.Logf("official %s user JSON=%s", envelope.Op, shape.Content.User)
			}
			if envelope.Op == "NewProxy" || envelope.Op == "NewWorkConn" {
				t.Logf("official %s name=%s type=%s domains=%s remotePort=%s locations=%s", envelope.Op, shape.Content.ProxyName, shape.Content.ProxyType, shape.Content.CustomDomains, shape.Content.RemotePort, shape.Content.Locations)
			}
			t.Logf("official plugin envelope op=%q protocol=%q", envelope.Op, envelope.Version)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
		}
		recorder := httptest.NewRecorder()
		pluginHandler.ServeHTTP(recorder, r)
		for key, values := range recorder.Header() {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
		if strings.Contains(recorder.Body.String(), "\"reject\":true") {
			t.Logf("plugin rejection op=%q response=%s", envelope.Op, recorder.Body.String())
		}
	})
	go func() { _ = pluginServer.Serve(pluginListener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = pluginServer.Shutdown(ctx)
	})
	pluginAddress := fmt.Sprintf("127.0.0.1:%d", pluginPort)

	certificates, err := tlsconfig.EnsureDevelopmentCertificates(filepath.Join(root, "tls"), []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	newLocalService := func(response string) int {
		listener, port := listenTestHTTP(t, ports)
		serveTestHTTP(t, listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, response)
		}))
		return port
	}
	localA := newLocalService("device-A-v1")
	localB := newLocalService("device-B-v1")
	localAAlternate := newLocalService("device-A-v2")
	binaryListener, localBinary := listenTestHTTP(t, ports)
	serveTestHTTP(t, binaryListener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "%s\n%s\n%s\n%s\n", r.Host, r.URL.RequestURI(), r.Header.Get("Origin"), r.Header.Get("Content-Type"))
		_, _ = w.Write(body)
	}))

	rangeA := ports.Range(t, 5)
	rangeB := ports.Range(t, 5)
	configA := testFRPSConfig(t, "dev_a", "relay_a", ports.Port(t), ports.Port(t), ports.Port(t), pluginAddress, rangeA)
	configB := testFRPSConfig(t, "dev_b", "relay_b", ports.Port(t), ports.Port(t), ports.Port(t), pluginAddress, rangeB)
	for _, config := range []*FRPSConfig{&configA, &configB} {
		config.WorkDir = filepath.Join(root, config.RelayInstanceID)
		config.TLS = FRPSTLSConfig{Enabled: true, CertFile: certificates.ServerCertFile, KeyFile: certificates.ServerKeyFile}
	}
	candidateA := testCandidate("dev_a", "relay_a", configA.BindPort, ports.Port(t), rangeA)
	candidateB := testCandidate("dev_b", "relay_b", configB.BindPort, ports.Port(t), rangeB)
	candidateA.Tunnels = []HTTPTunnel{{Name: "web", LocalIP: "127.0.0.1", LocalPort: localA, CustomDomain: "a.example.test"}}
	candidateB.Tunnels = []HTTPTunnel{
		{Name: "web", LocalIP: "127.0.0.1", LocalPort: localB, CustomDomain: "b.example.test"},
		{Name: "binary", LocalIP: "127.0.0.1", LocalPort: localBinary, CustomDomain: "route-ch-binary.yunqiao.local", HostHeaderRewrite: "public.example.test:37080"},
	}
	for _, candidate := range []*FRPCCandidate{&candidateA, &candidateB} {
		candidate.TLS = FRPCTLSConfig{Enabled: true, ServerName: "localhost", CAFile: certificates.CACertFile}
	}
	policyA := integrationPolicy(candidateA, rangeA, 1)
	policyB := integrationPolicy(candidateB, rangeB, 2)
	if err := plugin.UpdatePolicy(policyA); err != nil {
		t.Fatal(err)
	}
	if err := plugin.UpdatePolicy(policyB); err != nil {
		t.Fatal(err)
	}

	supervisor, err := NewSupervisor(SupervisorConfig{FRPSBinary: installation.FRPS, StartupTimeout: 6 * time.Second, StopTimeout: 3 * time.Second, RestartBaseDelay: 100 * time.Millisecond, RestartMaxDelay: 400 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = supervisor.Close(ctx)
	}()
	if err := supervisor.Start(context.Background(), configA); err != nil {
		t.Fatalf("start real frps A: %v", err)
	}
	if err := supervisor.Start(context.Background(), configB); err != nil {
		t.Fatalf("start real frps B: %v", err)
	}
	for _, relayID := range []string{"relay_a", "relay_b"} {
		status, err := supervisor.Status(relayID)
		if err != nil || status.State != StateRunning || status.PID == 0 {
			t.Fatalf("%s initial status=%+v err=%v", relayID, status, err)
		}
	}
	assertPrivateFile(t, filepath.Join(configA.WorkDir, "frps.toml"))
	assertPrivateFile(t, filepath.Join(configA.WorkDir, "frps.secret.json"))

	newApplier := func(relayID string) *Applier {
		applier, err := NewApplier(ApplierConfig{FRPCBinary: installation.FRPC, WorkDir: filepath.Join(root, "client-"+relayID), StartupTimeout: 6 * time.Second, HealthTimeout: 4 * time.Second, StopTimeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return applier
	}
	applierA := newApplier("relay_a")
	applierB := newApplier("relay_b")
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = applierA.Close(ctx)
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = applierB.Close(ctx)
	}()

	resultA, err := applierA.Apply(context.Background(), candidateA)
	if err != nil {
		t.Fatalf("apply real frpc A: %v (result=%+v)", err, resultA)
	}
	resultB, err := applierB.Apply(context.Background(), candidateB)
	if err != nil {
		t.Fatalf("apply real frpc B: %v (result=%+v)", err, resultB)
	}
	if resultA.State != ApplyObservedHealthy || resultB.State != ApplyObservedHealthy || resultA.Mode != "restart" {
		t.Fatalf("unexpected initial Apply results: A=%+v B=%+v", resultA, resultB)
	}
	assertPrivateFile(t, filepath.Join(root, "client-relay_a", "frpc.toml"))
	assertPrivateFile(t, filepath.Join(root, "client-relay_a", "frpc.secret.json"))
	assertPrivateFile(t, filepath.Join(root, "client-relay_a", "frpc.good.json"))
	assertVhostBody(t, configA.VhostHTTPPort, "a.example.test", "device-A-v1")
	assertVhostBody(t, configB.VhostHTTPPort, "b.example.test", "device-B-v1")
	t.Run("route alias restores public Host and preserves binary POST", func(t *testing.T) {
		payload := bytes.Repeat([]byte{0, 1, 2, 3, 255}, 20608)[:103036]
		request, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/session/uploadFileBinary?session=host-restore", configB.VhostHTTPPort), bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "route-ch-binary.yunqiao.local"
		request.Header.Set("Origin", "http://public.example.test:37080")
		request.Header.Set("Content-Type", "application/octet-stream")
		response, err := vhostHTTPClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		prefix := []byte("public.example.test:37080\n/api/session/uploadFileBinary?session=host-restore\nhttp://public.example.test:37080\napplication/octet-stream\n")
		if response.StatusCode != http.StatusOK || !bytes.Equal(body, append(prefix, payload...)) {
			t.Fatalf("binary proxy response status=%d bytes=%d expected=%d", response.StatusCode, len(body), len(prefix)+len(payload))
		}
	})

	adminA, err := NewAdminClient(configA.Admin)
	if err != nil {
		t.Fatal(err)
	}
	wireProxyA := WireProxyName("dev_a", "relay_a", candidateA.RevocationEpoch, CanonicalProxyName("dev_a", "web"))
	proxyA, err := adminA.Proxy(context.Background(), "http", wireProxyA)
	if err != nil {
		t.Fatalf("real frps Admin proxy status: %v", err)
	}
	if proxyA.Name != wireProxyA {
		t.Fatalf("frps Admin returned wrong proxy: %+v", proxyA)
	}

	t.Run("proxy add and delete reload preserve frpc PID", func(t *testing.T) {
		pidBefore := applierA.runner.PID()
		originalTunnels := append([]HTTPTunnel(nil), candidateA.Tunnels...)
		candidateA.Tunnels = append(append([]HTTPTunnel(nil), candidateA.Tunnels...), HTTPTunnel{Name: "web-v2", LocalIP: "127.0.0.1", LocalPort: localAAlternate, CustomDomain: "a-v2.example.test"})
		candidateA.Revision = 2
		if err := plugin.UpdatePolicy(integrationPolicy(candidateA, rangeA, 2)); err != nil {
			t.Fatal(err)
		}
		result, err := applierA.Apply(context.Background(), candidateA)
		if err != nil {
			t.Fatal(err)
		}
		if result.Mode != "reload" || result.State != ApplyObservedHealthy || applierA.runner.PID() != pidBefore {
			t.Fatalf("add result=%+v oldPID=%d newPID=%d", result, pidBefore, applierA.runner.PID())
		}
		assertVhostBody(t, configA.VhostHTTPPort, "a.example.test", "device-A-v1")
		waitVhostBody(t, configA.VhostHTTPPort, "a-v2.example.test", "device-A-v2", 3*time.Second)
		assertVhostBody(t, configB.VhostHTTPPort, "b.example.test", "device-B-v1")

		candidateA.Tunnels = originalTunnels
		candidateA.Revision = 3
		if err := plugin.UpdatePolicy(integrationPolicy(candidateA, rangeA, 1)); err != nil {
			t.Fatal(err)
		}
		result, err = applierA.Apply(context.Background(), candidateA)
		if err != nil {
			t.Fatal(err)
		}
		if result.Mode != "reload" || applierA.runner.PID() != pidBefore {
			t.Fatalf("delete result=%+v", result)
		}
		assertVhostBody(t, configA.VhostHTTPPort, "a.example.test", "device-A-v1")
		if body, err := readVhostBody(configA.VhostHTTPPort, "a-v2.example.test"); err == nil {
			t.Fatalf("deleted proxy domain still serves %q", body)
		}
		closeSeen := false
		wireDeleted := WireProxyName("dev_a", "relay_a", candidateA.RevocationEpoch, CanonicalProxyName("dev_a", "web-v2"))
		waitFor(t, time.Second, func() bool {
			for {
				select {
				case event := <-plugin.Events():
					if event.Operation == "CloseProxy" && event.ProxyName == wireDeleted {
						closeSeen = true
					}
				default:
					return closeSeen
				}
			}
		}, "real CloseProxy event was not observed")
		policyAfterClose, _ := plugin.Policy("relay_a")
		if len(policyAfterClose.Proxies) != 1 || policyAfterClose.RevocationEpoch != 1 {
			t.Fatal("CloseProxy mutated manager policy")
		}
		assertVhostBody(t, configB.VhostHTTPPort, "b.example.test", "device-B-v1")
	})

	t.Run("same name local target edit restarts and serves new backend", func(t *testing.T) {
		pidBefore := applierA.runner.PID()
		updated := candidateA
		updated.Tunnels = append([]HTTPTunnel(nil), candidateA.Tunnels...)
		updated.Tunnels[0].LocalPort = localAAlternate
		updated.Revision = 4
		result, err := applierA.Apply(context.Background(), updated)
		if err != nil {
			t.Fatal(err)
		}
		if result.Mode != "restart" || result.State != ApplyObservedHealthy || applierA.runner.PID() == pidBefore {
			t.Fatalf("local target update did not restart into a healthy backend: %+v", result)
		}
		assertVhostBody(t, configA.VhostHTTPPort, "a.example.test", "device-A-v2")
	})

	t.Run("global Admin change restarts frpc", func(t *testing.T) {
		pidBefore := applierA.runner.PID()
		candidateA.Admin.Password = "rotated-admin-password-dev_a-987654321"
		candidateA.Revision = 5
		result, err := applierA.Apply(context.Background(), candidateA)
		if err != nil {
			t.Fatal(err)
		}
		if result.Mode != "restart" || applierA.runner.PID() == pidBefore {
			t.Fatalf("global change did not restart: %+v", result)
		}
		assertVhostBody(t, configA.VhostHTTPPort, "a.example.test", "device-A-v1")
	})

	t.Run("wrong TLS server name fails health and rolls back", func(t *testing.T) {
		bad := candidateA
		bad.TLS.ServerName = "wrong.example.test"
		bad.Revision = 6
		applierA.config.HealthTimeout = 1500 * time.Millisecond
		result, err := applierA.Apply(context.Background(), bad)
		applierA.config.HealthTimeout = 4 * time.Second
		if err == nil || result.State != ApplyRolledBack {
			t.Fatalf("wrong TLS serverName result=%+v err=%v", result, err)
		}
		assertVhostBody(t, configA.VhostHTTPPort, "a.example.test", "device-A-v1")
	})

	t.Run("unapproved proxy is rejected and last good reload restored", func(t *testing.T) {
		bad := candidateA
		bad.Tunnels = append(append([]HTTPTunnel(nil), candidateA.Tunnels...), HTTPTunnel{Name: "rogue", LocalIP: "127.0.0.1", LocalPort: localA, CustomDomain: "rogue.example.test"})
		bad.Revision = 7
		applierA.config.HealthTimeout = 1500 * time.Millisecond
		result, err := applierA.Apply(context.Background(), bad)
		applierA.config.HealthTimeout = 4 * time.Second
		if err == nil || result.State != ApplyRolledBack {
			t.Fatalf("unapproved proxy result=%+v err=%v", result, err)
		}
		assertVhostBody(t, configA.VhostHTTPPort, "a.example.test", "device-A-v1")
		assertVhostBody(t, configB.VhostHTTPPort, "b.example.test", "device-B-v1")
		foundReject := false
		for {
			select {
			case decision := <-plugin.Decisions():
				if decision.Operation == "NewProxy" && decision.ProxyName == WireProxyName("dev_a", "relay_a", bad.RevocationEpoch, CanonicalProxyName("dev_a", "rogue")) && !decision.Allowed {
					foundReject = true
				}
			default:
				if !foundReject {
					t.Fatal("real frps did not emit the expected NewProxy rejection")
				}
				return
			}
		}
	})

	t.Run("crash restarts only active instance", func(t *testing.T) {
		before, _ := supervisor.Status("relay_a")
		beforeB, _ := supervisor.Status("relay_b")
		if err := syscall.Kill(before.PID, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 8*time.Second, func() bool {
			status, _ := supervisor.Status("relay_a")
			return status.State == StateRunning && status.PID != 0 && status.PID != before.PID && status.RestartCount >= 1
		}, "active frps A was not restarted after a real crash")
		afterB, _ := supervisor.Status("relay_b")
		if afterB.PID != beforeB.PID || afterB.State != StateRunning {
			t.Fatalf("frps B changed during A crash: before=%+v after=%+v", beforeB, afterB)
		}
		assertVhostBody(t, configB.VhostHTTPPort, "b.example.test", "device-B-v1")
	})

	t.Run("occupied port fails without touching healthy peer", func(t *testing.T) {
		listener, occupied := listenTestHTTP(t, ports)
		configC := testFRPSConfig(t, "dev_c", "relay_c", occupied, ports.Port(t), ports.Port(t), pluginAddress, ports.Range(t, 5))
		configC.WorkDir = filepath.Join(root, "relay_c")
		configC.TLS = configA.TLS
		err := supervisor.Start(context.Background(), configC)
		listener.Close()
		if err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("occupied bind port start result: %v", err)
		}
		status, _ := supervisor.Status("relay_c")
		if status.State != StateFailed {
			t.Fatalf("occupied port state=%+v", status)
		}
		assertVhostBody(t, configB.VhostHTTPPort, "b.example.test", "device-B-v1")
	})

	t.Run("revocation hard disconnects A and never restarts it", func(t *testing.T) {
		if err := plugin.Revoke("relay_a", 2); err != nil {
			t.Fatal(err)
		}
		beforeB, _ := supervisor.Status("relay_b")
		if err := supervisor.Revoke(context.Background(), "relay_a", 2); err != nil {
			t.Fatalf("revoke frps A: %v", err)
		}
		client := vhostHTTPClient()
		request, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", configA.VhostHTTPPort), nil)
		request.Host = "a.example.test"
		response, err := client.Do(request)
		if err == nil {
			response.Body.Close()
			t.Fatal("A vhost remained reachable after process stop")
		}
		var networkError net.Error
		if !errors.As(err, &networkError) && !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("unexpected A stop error: %v", err)
		}
		time.Sleep(600 * time.Millisecond)
		status, _ := supervisor.Status("relay_a")
		if status.State != StateStopped || status.PID != 0 {
			t.Fatalf("revoked A restarted: %+v", status)
		}
		if err := supervisor.Start(context.Background(), configA); !errors.Is(err, ErrStartDisabled) {
			t.Fatalf("stale active config restarted revoked A: %v", err)
		}
		afterB, _ := supervisor.Status("relay_b")
		if afterB.PID != beforeB.PID || afterB.State != StateRunning {
			t.Fatalf("revoking A affected B: before=%+v after=%+v", beforeB, afterB)
		}
		assertVhostBody(t, configB.VhostHTTPPort, "b.example.test", "device-B-v1")
		oldLogin := pluginContent{User: DeviceUser("dev_a", "relay_a", 1)}
		if response := callPlugin(t, plugin, "relay_a", "Login", oldLogin); !response.Reject {
			t.Fatal("plugin accepted old epoch after revocation")
		}
	})
}

func integrationPolicy(candidate FRPCCandidate, remoteRange PortRange, quota int) Policy {
	proxies := make([]ProxyPolicy, 0, len(candidate.Tunnels))
	for _, tunnel := range candidate.Tunnels {
		proxyType := tunnel.Type
		if proxyType == "" {
			proxyType = "http"
		}
		policy := ProxyPolicy{
			Name: CanonicalProxyNameForType(candidate.DeviceID, proxyType, tunnel.Name),
			Type: proxyType, RemotePort: tunnel.RemotePort, Enabled: true,
		}
		if proxyType == "http" {
			domain, _ := normalizeDomain(tunnel.CustomDomain)
			policy.CustomDomains = []string{domain}
		}
		proxies = append(proxies, policy)
	}
	return Policy{
		DeviceID: candidate.DeviceID, RelayInstanceID: candidate.RelayInstanceID, DesiredState: "active",
		RevocationEpoch: candidate.RevocationEpoch, DataTokenFingerprint: TokenFingerprint(candidate.DataToken),
		RemotePortRange: remoteRange, MaxProxies: quota, Proxies: proxies, ExpiresAt: time.Now().Add(15 * time.Minute),
	}
}

func vhostHTTPClient() *http.Client {
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
}

func assertVhostBody(t *testing.T, port int, host, expected string) {
	t.Helper()
	body, err := readVhostBody(port, host)
	if err != nil {
		t.Fatal(err)
	}
	if body != expected {
		t.Fatalf("GET host %s body=%q expected %q", host, body, expected)
	}
}

func waitVhostBody(t *testing.T, port int, host, expected string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var body string
	var err error
	for time.Now().Before(deadline) {
		body, err = readVhostBody(port, host)
		if err == nil && body == expected {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("vhost host %s did not converge to %q within %s: last body=%q err=%v", host, expected, timeout, body, err)
}

func readVhostBody(port int, host string) (string, error) {
	request, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
	if err != nil {
		return "", err
	}
	request.Host = host
	response, err := vhostHTTPClient().Do(request)
	if err != nil {
		return "", fmt.Errorf("GET vhost port %d host %s: %w", port, host, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET host %s returned status=%d body=%q", host, response.StatusCode, body)
	}
	return string(body), nil
}

func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("%s mode=%#o expected 0600", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) == "frps.toml" || filepath.Base(path) == "frpc.toml" {
		for _, needle := range []string{"data-token-for-", "admin-password-", "rotated-admin-password-"} {
			if strings.Contains(string(data), needle) {
				t.Fatalf("managed TOML %s contains plaintext secret", path)
			}
		}
	}
}
