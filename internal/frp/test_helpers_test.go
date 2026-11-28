package frp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

type testPorts struct {
	next int
	used map[int]bool
}

func newTestPorts() *testPorts { return &testPorts{next: 37000, used: make(map[int]bool)} }

func (p *testPorts) Port(tb testing.TB) int {
	tb.Helper()
	for p.next <= 37999 {
		port := p.next
		p.next++
		if p.used[port] {
			continue
		}
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			tb.Fatal(err)
		}
		p.used[port] = true
		return port
	}
	tb.Fatal("no free 37xxx test port")
	return 0
}

func (p *testPorts) Range(tb testing.TB, size int) PortRange {
	tb.Helper()
	for start := p.next; start+size-1 <= 37999; start++ {
		listeners := make([]net.Listener, 0, size)
		available := true
		alreadyUsed := false
		for port := start; port < start+size; port++ {
			if p.used[port] {
				alreadyUsed = true
				break
			}
		}
		if alreadyUsed {
			continue
		}
		for port := start; port < start+size; port++ {
			listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
			if err != nil {
				available = false
				break
			}
			listeners = append(listeners, listener)
		}
		for _, listener := range listeners {
			_ = listener.Close()
		}
		if available {
			for port := start; port < start+size; port++ {
				p.used[port] = true
			}
			if start+size > p.next {
				p.next = start + size
			}
			return PortRange{Start: start, End: start + size - 1}
		}
	}
	tb.Fatal("no free contiguous 37xxx test range")
	return PortRange{}
}

func serveTestHTTP(tb testing.TB, listener net.Listener, handler http.Handler) *http.Server {
	tb.Helper()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second}
	go func() { _ = server.Serve(listener) }()
	tb.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})
	return server
}

func listenTestHTTP(tb testing.TB, ports *testPorts) (net.Listener, int) {
	tb.Helper()
	for attempts := 0; attempts < 100; attempts++ {
		port := ports.Port(tb)
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err == nil {
			return listener, port
		}
	}
	tb.Fatal("unable to bind 37xxx HTTP listener")
	return nil, 0
}

func installOfficialForTest(t *testing.T) Installation {
	t.Helper()
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("official integration test requires Linux amd64/arm64")
	}
	directory := os.Getenv("YUNQIAO_FRP_DIR")
	if directory == "" {
		directory = "/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_" + runtime.GOARCH
	}
	archive := os.Getenv("YUNQIAO_FRP_ARCHIVE")
	if archive == "" {
		archive = filepath.Join(filepath.Dir(directory), "frp_linux_"+runtime.GOARCH+".tar.gz")
	}
	for _, path := range []string{archive, filepath.Join(directory, "frpc"), filepath.Join(directory, "frps")} {
		if _, err := os.Stat(path); err != nil {
			if os.IsNotExist(err) {
				t.Skipf("official frp binary/archive is unavailable: %s", path)
			}
			t.Fatalf("stat official frp input %s: %v", path, err)
		}
	}
	manager, err := NewBinaryManager(BinaryManagerConfig{InstallDir: filepath.Join(t.TempDir(), "installed"), VerifyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	installation, err := manager.InstallArchive(context.Background(), archive)
	if err != nil {
		t.Fatalf("official archive installation failed (not a skip condition): %v", err)
	}
	if _, err := VerifyBinary(context.Background(), installation.FRPC, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBinary(context.Background(), installation.FRPS, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	return installation
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !condition() {
		t.Fatal(message)
	}
}
