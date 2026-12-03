package manager

import (
	"net"
	"strconv"
	"sync"
	"testing"
)

var managerTestPluginMu sync.Mutex

// managerTestPluginAddr selects a loopback port only from the range reserved for
// these tests. Keep users serial until cleanup: the probe listener must be closed
// before the service constructor can bind the selected address.
func managerTestPluginAddr(t *testing.T) string {
	t.Helper()
	managerTestPluginMu.Lock()
	t.Cleanup(managerTestPluginMu.Unlock)

	for port := 37700; port <= 37899; port++ {
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		listener, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			t.Fatalf("close manager plugin test listener on %s: %v", address, err)
		}
		return address
	}
	t.Fatal("no available manager plugin test port in 127.0.0.1:37700-37899")
	return ""
}
