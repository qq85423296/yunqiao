package manager

import (
	"net"
	"strconv"
	"testing"
	"time"

	"yunqiao/internal/frp"
)

func TestTCPRelayRestartPorts(t *testing.T) {
	previous := frp.Policy{Proxies: []frp.ProxyPolicy{
		{Name: "dev.tcp.deleted", Type: "tcp", RemotePort: 37300, Enabled: true},
		{Name: "dev.tcp.disabled", Type: "tcp", RemotePort: 37301, Enabled: true},
		{Name: "dev.tcp.moved", Type: "tcp", RemotePort: 37302, Enabled: true},
		{Name: "dev.tcp.stable", Type: "tcp", RemotePort: 37303, Enabled: true},
		{Name: "dev.http.web", Type: "http", Enabled: true},
	}}
	next := frp.Policy{Proxies: []frp.ProxyPolicy{
		{Name: "dev.tcp.disabled", Type: "tcp", RemotePort: 37301, Enabled: false},
		{Name: "dev.tcp.moved", Type: "tcp", RemotePort: 37304, Enabled: true},
		{Name: "dev.tcp.stable", Type: "tcp", RemotePort: 37303, Enabled: true},
		{Name: "dev.http.web", Type: "http", Enabled: true},
	}}
	ports := tcpRelayRestartPorts(previous, next)
	if len(ports) != 3 || ports[0] != 37300 || ports[1] != 37301 || ports[2] != 37302 {
		t.Fatalf("unexpected restart ports: %v", ports)
	}
	if ports := tcpRelayRestartPorts(frp.Policy{}, next); len(ports) != 0 {
		t.Fatalf("new proxies must not restart existing streams: %v", ports)
	}
}

func TestLoopbackTCPListenerClosed(t *testing.T) {
	var listener net.Listener
	var err error
	for port := 37500; port <= 37599; port++ {
		listener, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			break
		}
	}
	if listener == nil {
		t.Fatal("no 37xxx listener available")
	}
	port := listener.Addr().(*net.TCPAddr).Port
	closed, err := loopbackTCPListenerClosed("relay-test", port)
	if err != nil || closed {
		t.Fatalf("open listener was considered closed: %v %v", closed, err)
	}
	_ = listener.Close()
	deadline := time.Now().Add(time.Second)
	for {
		closed, err = loopbackTCPListenerClosed("relay-test", port)
		if err == nil && closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed listener not observed: %v %v", closed, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
