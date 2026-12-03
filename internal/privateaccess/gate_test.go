package privateaccess

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Listen itself checks availability atomically. Never use ephemeral/out-of-range ports.
func gateTestListener(t *testing.T) *net.TCPListener {
	t.Helper()
	for port := 37600; port <= 37799; port++ {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			t.Cleanup(func() { l.Close() })
			return l
		}
	}
	t.Fatal("no free loopback test port in 37600–37799")
	return nil
}
func gateTestAddress(t *testing.T) string {
	t.Helper()
	l := gateTestListener(t)
	addr := l.Addr().String()
	l.Close()
	return addr
}
func gateTestBinding(l *net.TCPListener) Binding {
	return Binding{GrantID: "grant-a", ClientID: "client-a", DeviceID: "device-a", Epoch: 7, TargetIP: "127.0.0.1", TargetPort: l.Addr().(*net.TCPAddr).Port}
}
func gateTestEcho(t *testing.T) (*net.TCPListener, *atomic.Int64) {
	t.Helper()
	l := gateTestListener(t)
	count := new(atomic.Int64)
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.AcceptTCP()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				b := make([]byte, 4096)
				for {
					n, e := c.Read(b)
					if n > 0 {
						count.Add(int64(n))
						if _, err := c.Write(b[:n]); err != nil {
							return
						}
					}
					if e != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done; wg.Wait() })
	return l, count
}
func gateTestStart(t *testing.T, b Binding, d time.Duration) *Gate {
	t.Helper()
	g, err := NewGate(b, GateOptions{ListenAddress: gateTestAddress(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	if err = g.Start(b, d); err != nil {
		t.Fatal(err)
	}
	return g
}
func gateTestDial(t *testing.T, g *Gate) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", g.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tcp := c.(*net.TCPConn)
	t.Cleanup(func() { tcp.Close() })
	return tcp
}
func gateTestRoundTrip(t *testing.T, c net.Conn, p []byte) {
	t.Helper()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write(p); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(p))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, p) {
		t.Fatalf("wrong bytes: %q", got)
	}
	c.SetDeadline(time.Time{})
}
func gateTestClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 1)
	if _, err := c.Read(b); err == nil {
		t.Fatal("socket remained readable")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("socket was not closed")
	}
}
func gateTestDone(t *testing.T, g *Gate) {
	t.Helper()
	select {
	case <-g.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("gate cleanup did not finish")
	}
	if n := g.ActiveConnections(); n != 0 {
		t.Fatalf("remaining connections: %d", n)
	}
	if c, err := net.DialTimeout("tcp", g.Addr(), 100*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("listener remained open")
	}
}

func TestGateDefaultLeaseContract(t *testing.T) {
	if DefaultLeaseDuration != 30*time.Second || DefaultRenewalInterval != 10*time.Second {
		t.Fatal("default lease/renewal contract changed")
	}
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	g := gateTestStart(t, b, 0)
	g.mu.Lock()
	remaining := time.Until(g.deadline)
	g.mu.Unlock()
	if remaining < 29*time.Second || remaining > 30*time.Second {
		t.Fatalf("default remaining lease %s", remaining)
	}
}
func TestGateFreshLeaseRequiredAndNoResurrection(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	addr := gateTestAddress(t)
	g, err := NewGate(b, GateOptions{ListenAddress: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.Addr() != addr {
		t.Fatal("wrong assigned address")
	}
	if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("construction restored access without fresh lease")
	}
	if err := g.Renew(b, time.Second); err == nil {
		t.Fatal("renew activated unstarted gate")
	}
	if err := g.Start(b, time.Second); err != nil {
		t.Fatal(err)
	}
	rev := b
	rev.Epoch++
	if err := g.Revoke(rev); err != nil {
		t.Fatal(err)
	}
	if err := g.Revoke(rev); err != nil {
		t.Fatal(err)
	}
	if err := g.Start(b, time.Second); err == nil {
		t.Fatal("closed gate restarted")
	}
	if err := g.Renew(b, time.Second); err == nil {
		t.Fatal("old lease resurrected gate")
	}
	gateTestDone(t, g)
	// A new process/object is inert even when supplied the same binding.
	restarted, err := NewGate(b, GateOptions{ListenAddress: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("restart opened persisted binding")
	}
}
func TestGateContinuousSocketRenewRevokeIsolation(t *testing.T) {
	l, count := gateTestEcho(t)
	b := gateTestBinding(l)
	g := gateTestStart(t, b, 250*time.Millisecond)
	other := b
	other.GrantID = "grant-b"
	other.ClientID = "client-b"
	g2 := gateTestStart(t, other, 2*time.Second)
	c := gateTestDial(t, g)
	c2 := gateTestDial(t, g2)
	for i := 0; i < 8; i++ {
		gateTestRoundTrip(t, c, []byte(fmt.Sprintf("stream-%d", i)))
		time.Sleep(45 * time.Millisecond)
		if err := g.Renew(b, 250*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Revoke(b); err != nil {
		t.Fatal(err)
	}
	gateTestClosed(t, c)
	gateTestDone(t, g)
	stable := count.Load()
	c.Write([]byte("after revoke"))
	time.Sleep(30 * time.Millisecond)
	if count.Load() != stable {
		t.Fatal("target received bytes after revoke returned")
	}
	gateTestRoundTrip(t, c2, []byte("other grant survives"))
}
func TestGateExpiryCutsExistingSocket(t *testing.T) {
	l, count := gateTestEcho(t)
	b := gateTestBinding(l)
	g := gateTestStart(t, b, 140*time.Millisecond)
	c := gateTestDial(t, g)
	gateTestRoundTrip(t, c, []byte("before expiry"))
	gateTestDone(t, g)
	gateTestClosed(t, c)
	stable := count.Load()
	c.Write([]byte("after expiry"))
	time.Sleep(20 * time.Millisecond)
	if count.Load() != stable {
		t.Fatal("expired stream reached target")
	}
	if err := g.Renew(b, time.Second); err == nil {
		t.Fatal("expired grant renewed")
	}
}
func TestGateHalfClosePreservesResponse(t *testing.T) {
	l := gateTestListener(t)
	done := make(chan error, 1)
	go func() {
		c, err := l.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		data, err := io.ReadAll(c)
		if err == nil {
			_, err = c.Write(append([]byte("response:"), data...))
			c.CloseWrite()
		}
		done <- err
	}()
	g := gateTestStart(t, gateTestBinding(l), 2*time.Second)
	c := gateTestDial(t, g)
	if _, err := c.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "response:request" {
		t.Fatalf("lost half-close response: %q", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestGateRevokeClosesHalfOpenPair(t *testing.T) {
	l := gateTestListener(t)
	accepted := make(chan *net.TCPConn, 1)
	go func() {
		c, err := l.AcceptTCP()
		if err == nil {
			accepted <- c
		}
	}()
	b := gateTestBinding(l)
	g := gateTestStart(t, b, time.Second)
	c := gateTestDial(t, g)
	c.CloseWrite()
	var target *net.TCPConn
	select {
	case target = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("no target")
	}
	defer target.Close()
	if err := g.Revoke(b); err != nil {
		t.Fatal(err)
	}
	gateTestClosed(t, c)
	gateTestDone(t, g)
	// Incoming EOF propagates before revoke; target's write direction must also close.
	target.SetWriteDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1024*1024)
	for i := 0; i < 16; i++ {
		if _, err := target.Write(buf); err != nil {
			return
		}
	}
	t.Fatal("target write side survived revoke")
}
func TestGateBindingAndEpochRejects(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	g := gateTestStart(t, b, time.Second)
	changes := []func(*Binding){func(v *Binding) { v.GrantID = "wrong" }, func(v *Binding) { v.ClientID = "wrong" }, func(v *Binding) { v.DeviceID = "wrong" }, func(v *Binding) { v.TargetPort++ }, func(v *Binding) { v.TargetIP = "127.0.0.2" }, func(v *Binding) { v.Epoch-- }, func(v *Binding) { v.Epoch++ }}
	for i, change := range changes {
		bad := b
		change(&bad)
		if err := g.Renew(bad, time.Second); err == nil {
			t.Fatalf("renew accepted bad binding %d", i)
		}
	}
	for i, change := range changes[:6] {
		bad := b
		change(&bad)
		if err := g.Revoke(bad); err == nil {
			t.Fatalf("revoke accepted bad binding %d", i)
		}
	}
	c := gateTestDial(t, g)
	gateTestRoundTrip(t, c, []byte("still authorized"))
	for _, d := range []time.Duration{-time.Second, 31 * time.Second} {
		if err := g.Renew(b, d); err == nil {
			t.Fatal("invalid lease accepted")
		}
	}
}
func TestGateConcurrentAcceptRenewRevoke(t *testing.T) {
	l, count := gateTestEcho(t)
	b := gateTestBinding(l)
	g := gateTestStart(t, b, time.Second)
	var wg sync.WaitGroup
	begin := make(chan struct{})
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			for j := 0; j < 6; j++ {
				c, err := net.DialTimeout("tcp", g.Addr(), 100*time.Millisecond)
				if err == nil {
					c.SetDeadline(time.Now().Add(100 * time.Millisecond))
					c.Write([]byte("x"))
					io.CopyN(io.Discard, c, 1)
					c.Close()
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-begin
		for i := 0; i < 50; i++ {
			g.Renew(b, time.Second)
		}
	}()
	close(begin)
	time.Sleep(10 * time.Millisecond)
	if err := g.Revoke(b); err != nil {
		t.Fatal(err)
	}
	atReturn := count.Load()
	wg.Wait()
	gateTestDone(t, g)
	if count.Load() != atReturn {
		t.Fatal("target received bytes after concurrent revoke completed")
	}
}
func TestGateValidationAndPortConflict(t *testing.T) {
	l := gateTestListener(t)
	b := gateTestBinding(l)
	invalid := []Binding{b, b, b, b, b, b, b, b}
	invalid[0].GrantID = ""
	invalid[1].ClientID = ""
	invalid[2].DeviceID = ""
	invalid[3].Epoch = 0
	invalid[4].TargetIP = "localhost"
	invalid[5].TargetIP = "0.0.0.0"
	invalid[6].TargetIP = "224.0.0.1"
	invalid[7].TargetPort = 65536
	for i, v := range invalid {
		if _, err := NewGate(v, GateOptions{ListenAddress: "127.0.0.1:37600"}); err == nil {
			t.Fatalf("invalid binding %d", i)
		}
	}
	for _, addr := range []string{"0.0.0.0:37600", "localhost:37600", "127.0.0.1:0", "127.0.0.1:65536"} {
		if _, err := NewGate(b, GateOptions{ListenAddress: addr}); err == nil {
			t.Fatalf("bad listen address %s", addr)
		}
	}
	g, err := NewGate(b, GateOptions{ListenAddress: l.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := g.Start(b, time.Second); err == nil {
		t.Fatal("port conflict ignored")
	}
}
func TestGateConnectionLimit(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	g, err := NewGate(b, GateOptions{ListenAddress: gateTestAddress(t), MaxConnections: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := g.Start(b, time.Second); err != nil {
		t.Fatal(err)
	}
	c := gateTestDial(t, g)
	gateTestRoundTrip(t, c, []byte("first"))
	second := gateTestDial(t, g)
	gateTestClosed(t, second)
	gateTestRoundTrip(t, c, []byte(strconv.Itoa(g.ActiveConnections())))
}
