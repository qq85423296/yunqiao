package frp

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

func cachedOfficialForTCPTest(t *testing.T) Installation {
	t.Helper()
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("official TCP integration requires Linux amd64/arm64")
	}
	directory := os.Getenv("YUNQIAO_FRP_DIR")
	if directory == "" {
		directory = "/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_" + runtime.GOARCH
	}
	installation := Installation{FRPC: filepath.Join(directory, "frpc"), FRPS: filepath.Join(directory, "frps")}
	for _, binary := range []string{installation.FRPC, installation.FRPS} {
		metadata, err := VerifyBinary(context.Background(), binary, 5*time.Second)
		if err != nil {
			t.Fatalf("cached official TCP binary is unavailable or invalid: %s: %v", binary, err)
		}
		t.Logf("official TCP binary path=%s version=%s sha256=%s size=%d", binary, metadata.Version, metadata.SHA256, metadata.Size)
	}
	return installation
}

func TestOfficialFRPTCPIntegration(t *testing.T) {
	installation := cachedOfficialForTCPTest(t)
	ports := newTestPorts()
	plugin := NewServerPlugin(time.Second)
	pluginPort := ports.Port(t)
	pluginListener, err := ListenPluginLoopback(pluginPort)
	if err != nil {
		t.Fatal(err)
	}
	pluginServer := NewPluginHTTPServer(plugin)
	go func() { _ = pluginServer.Serve(pluginListener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = pluginServer.Shutdown(ctx)
	})

	echoListener, echoPort := listenTestHTTP(t, ports)
	var echoWG sync.WaitGroup
	echoWG.Add(1)
	go func() {
		defer echoWG.Done()
		for {
			connection, err := echoListener.Accept()
			if err != nil {
				return
			}
			echoWG.Add(1)
			go func() {
				defer echoWG.Done()
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = echoListener.Close()
		echoWG.Wait()
	})

	remoteRange := ports.Range(t, 2)
	config := testFRPSConfig(t, "dev_tcp", "relay_tcp", ports.Port(t), ports.Port(t), ports.Port(t), "127.0.0.1:"+strconv.Itoa(pluginPort), remoteRange)
	config.WorkDir = filepath.Join(t.TempDir(), "frps")
	remotePort := remoteRange.Start
	candidate := testCandidate("dev_tcp", "relay_tcp", config.BindPort, ports.Port(t), remoteRange)
	candidate.TLS = FRPCTLSConfig{}
	candidate.Tunnels = []Tunnel{{Name: "echo", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: echoPort, RemotePort: remotePort}}
	if err := plugin.UpdatePolicy(integrationPolicy(candidate, remoteRange, 1)); err != nil {
		t.Fatal(err)
	}
	supervisor, err := NewSupervisor(SupervisorConfig{FRPSBinary: installation.FRPS, StartupTimeout: 6 * time.Second, StopTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = supervisor.Close(ctx)
	}()
	if err := supervisor.Start(context.Background(), config); err != nil {
		t.Fatalf("start official frps for TCP: %v", err)
	}
	applier, err := NewApplier(ApplierConfig{FRPCBinary: installation.FRPC, WorkDir: filepath.Join(t.TempDir(), "frpc"), StartupTimeout: 6 * time.Second, HealthTimeout: 5 * time.Second, StopTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = applier.Close(ctx)
	}()
	result, err := applier.Apply(context.Background(), candidate)
	if err != nil || result.State != ApplyObservedHealthy {
		t.Fatalf("apply official TCP proxy: result=%+v err=%v", result, err)
	}
	admin, err := NewAdminClient(config.Admin)
	if err != nil {
		t.Fatal(err)
	}
	wireName := WireProxyName("dev_tcp", "relay_tcp", 1, CanonicalProxyNameForType("dev_tcp", "tcp", "echo"))
	proxy, err := admin.Proxy(context.Background(), "tcp", wireName)
	if err != nil || proxy.Name != wireName || proxy.Status != "online" {
		t.Fatalf("official frps TCP registration: proxy=%+v err=%v", proxy, err)
	}

	payload := make([]byte, 64*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	assertTCPRoundTrip(t, remotePort, payload)
	persistent, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if _, err := persistent.Write([]byte("persistent")); err != nil {
		t.Fatal(err)
	}
	initial := make([]byte, len("persistent"))
	if _, err := io.ReadFull(persistent, initial); err != nil || string(initial) != "persistent" {
		t.Fatalf("persistent TCP stream setup failed: %q %v", initial, err)
	}

	candidate.Tunnels = nil
	candidate.Revision = 2
	if err := plugin.UpdatePolicy(integrationPolicy(candidate, remoteRange, 1)); err != nil {
		t.Fatal(err)
	}
	// The manager restarts only this device's dedicated frps when a TCP proxy is
	// removed. Official frpc reload alone can leave existing visitor streams open.
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := supervisor.Stop(stopCtx, "relay_tcp"); err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := supervisor.Start(stopCtx, config); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	result, err = applier.Apply(context.Background(), candidate)
	if err != nil || result.Mode != "reload" {
		t.Fatalf("disable TCP proxy: result=%+v err=%v", result, err)
	}
	waitFor(t, 3*time.Second, func() bool {
		connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)), 150*time.Millisecond)
		if err != nil {
			return true
		}
		_ = connection.Close()
		return false
	}, "disabled TCP proxy still accepts new connections")
	_ = persistent.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := persistent.Write([]byte("x")); err == nil {
		var response [1]byte
		if _, err := persistent.Read(response[:]); err == nil {
			t.Fatal("disabled TCP proxy continued an existing echo stream")
		}
	}

	candidate.Tunnels = []Tunnel{{Name: "echo", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: echoPort, RemotePort: remotePort}}
	candidate.Revision = 3
	if err := plugin.UpdatePolicy(integrationPolicy(candidate, remoteRange, 1)); err != nil {
		t.Fatal(err)
	}
	result, err = applier.Apply(context.Background(), candidate)
	if err != nil || result.State != ApplyObservedHealthy {
		t.Fatalf("re-enable official TCP proxy: result=%+v err=%v", result, err)
	}
	assertTCPRoundTrip(t, remotePort, bytes.Repeat([]byte("restored-"), 1024))
}

func assertTCPRoundTrip(t *testing.T, port int, payload []byte) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial official TCP public listener: %v", err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write(payload); err != nil {
		t.Fatalf("write TCP payload: %v", err)
	}
	response := make([]byte, len(payload))
	if _, err := io.ReadFull(connection, response); err != nil {
		t.Fatalf("read TCP echo: %v", err)
	}
	if !bytes.Equal(response, payload) {
		t.Fatal("TCP echo payload differs from source")
	}
}
