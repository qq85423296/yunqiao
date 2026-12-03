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

// gateRecordingTarget preserves the exact bytes of every accepted connection.
// Closing the listener and waiting for acceptDone before handlers.Wait prevents
// a late Add from racing the completion barrier. byteRead is a coalesced signal
// used to require real forwarded data before a test starts revocation.
type gateRecordingTarget struct {
	listener   *net.TCPListener
	byteRead   chan struct{}
	acceptDone chan struct{}
	handlers   sync.WaitGroup
	mu         sync.Mutex
	streams    [][]byte
	closeOnce  sync.Once
}

func gateTestRecordingTarget(t *testing.T) *gateRecordingTarget {
	t.Helper()
	r := &gateRecordingTarget{listener: gateTestListener(t), byteRead: make(chan struct{}, 1), acceptDone: make(chan struct{})}
	go func() {
		defer close(r.acceptDone)
		for {
			conn, err := r.listener.AcceptTCP()
			if err != nil {
				return
			}
			r.handlers.Add(1)
			go func() {
				defer r.handlers.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var stream []byte
				defer func() {
					r.mu.Lock()
					r.streams = append(r.streams, append([]byte(nil), stream...))
					r.mu.Unlock()
				}()
				buf := make([]byte, 4096)
				echo := true
				for {
					n, readErr := conn.Read(buf)
					if n > 0 {
						stream = append(stream, buf[:n]...)
						select {
						case r.byteRead <- struct{}{}:
						default:
						}
						if echo {
							if _, writeErr := conn.Write(buf[:n]); writeErr != nil {
								// Echo is only the positive-path service. An echo failure must
								// not truncate the read-side evidence or hide queued post bytes.
								echo = false
							}
						}
					}
					if readErr != nil {
						if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
							// A deadline is not a clean EOF/RST completion barrier.
							t.Errorf("recording target read reached deadline: %v", readErr)
						}
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(r.closeAndWait)
	return r
}

func (r *gateRecordingTarget) closeAndWait() {
	r.closeOnce.Do(func() { _ = r.listener.Close() })
	<-r.acceptDone
	r.handlers.Wait()
}

func (r *gateRecordingTarget) snapshot() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.streams))
	for i, stream := range r.streams {
		out[i] = append([]byte(nil), stream...)
	}
	return out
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
func TestGateRevokeTargetReadCountBarrier(t *testing.T) {
	target := gateTestListener(t)
	var count atomic.Int64
	readReturned := make(chan int, 1)
	allowCount := make(chan struct{})
	targetDone := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(allowCount) }) }
	t.Cleanup(func() {
		release()
		_ = target.Close()
		select {
		case <-targetDone:
		case <-time.After(2 * time.Second):
			t.Error("diagnostic target did not exit")
		}
	})
	go func() {
		defer close(targetDone)
		conn, err := target.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [1]byte
		n, err := conn.Read(buf[:])
		if n > 0 {
			// Prove that the target Read has completed while its Count has not.
			readReturned <- n
			<-allowCount
			count.Add(int64(n))
		}
		_ = err
	}()
	g := gateTestStart(t, gateTestBinding(target), time.Second)
	conn := gateTestDial(t, g)
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("d")); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-readReturned:
		if n != 1 {
			t.Fatalf("target read %d bytes, want 1", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("target did not return from Read")
	}
	if got := count.Load(); got != 0 {
		t.Fatalf("Count ran before diagnostic barrier: %d", got)
	}
	if err := g.Revoke(gateTestBinding(target)); err != nil {
		t.Fatal(err)
	}
	gateTestDone(t, g)
	atReturn := count.Load()
	if atReturn != 0 {
		t.Fatalf("Count changed before barrier release: %d", atReturn)
	}
	// This increase after Revoke is the exact false-positive mechanism: the byte
	// was read before Revoke, while only the external target's Count was delayed.
	release()
	select {
	case <-targetDone:
	case <-time.After(2 * time.Second):
		t.Fatal("target did not finish after barrier release")
	}
	if got := count.Load(); got <= atReturn {
		t.Fatalf("diagnostic did not prove delayed Count: before=%d after=%d", atReturn, got)
	}
}

func TestGateConcurrentAcceptRenewRevoke(t *testing.T) {
	target := gateTestRecordingTarget(t)
	b := gateTestBinding(target.listener)
	g := gateTestStart(t, b, time.Second)

	// Keep a real, already round-tripped connection across Revoke. Its post-write
	// proves that an established stream cannot forward data produced after return.
	positive := gateTestDial(t, g)
	gateTestRoundTrip(t, positive, []byte("before"))
	select {
	case <-target.byteRead: // Do not confuse the positive control with load traffic.
	case <-time.After(2 * time.Second):
		t.Fatal("positive control did not reach target")
	}

	type preWrite struct {
		marker  string
		started time.Time
	}
	var eventMu sync.Mutex
	var preWrites []preWrite
	var stopPre atomic.Bool
	var postCalls atomic.Int64
	var wg sync.WaitGroup
	begin := make(chan struct{})
	post := make(chan struct{})
	var postOnce sync.Once
	releasePost := func() { postOnce.Do(func() { close(post) }) }
	t.Cleanup(func() { releasePost(); wg.Wait() })
	preDone := make([]chan struct{}, 24)
	for worker := 0; worker < 24; worker++ {
		preDone[worker] = make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			held := make([]net.Conn, 0, 6)
			for iteration := 0; iteration < 6; iteration++ {
				conn, err := net.DialTimeout("tcp", g.Addr(), 100*time.Millisecond)
				if err != nil {
					continue
				}
				held = append(held, conn)
				if !stopPre.Load() {
					marker := fmt.Sprintf("pre-%d-%d", worker, iteration) // lowercase/digits only: never Z
					eventMu.Lock()
					preWrites = append(preWrites, preWrite{marker: marker, started: time.Now()})
					eventMu.Unlock()
					_ = conn.SetDeadline(time.Now().Add(100 * time.Millisecond))
					_, _ = conn.Write([]byte(marker))
					_, _ = io.CopyN(io.Discard, conn, int64(len(marker)))
				}
			}
			close(preDone[worker])
			<-post
			for iteration, conn := range held {
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				marker := []byte(fmt.Sprintf("Z%d-%d", worker, iteration))
				postCalls.Add(1)
				_, _ = conn.Write(marker)
				_ = conn.Close()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-begin
		for i := 0; i < 50; i++ {
			_ = g.Renew(b, time.Second)
		}
	}()
	close(begin)
	// Require actual concurrent load traffic, not only the positive control or a
	// collection of empty connections, before starting the revoke race.
	select {
	case <-target.byteRead:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent pre-revoke traffic did not reach target")
	}
	stopPre.Store(true)
	if err := g.Revoke(b); err != nil {
		t.Fatal(err)
	}
	revokeReturned := time.Now()
	gateTestDone(t, g)
	for _, done := range preDone {
		<-done
	}

	postCalls.Add(1)
	_, _ = positive.Write([]byte("Z-positive"))
	_ = positive.Close()
	releasePost()
	wg.Wait()
	target.closeAndWait()

	streams := target.snapshot()
	foundPositive := false
	for _, stream := range streams {
		if bytes.Contains(stream, []byte("before")) {
			foundPositive = true
		}
		// Every explicit post marker starts with Z. Checking one byte catches a
		// partial leak even when the rest of a marker was lost to connection close.
		if bytes.IndexByte(stream, 'Z') >= 0 {
			t.Fatalf("post-revoke payload reached target: %q", stream)
		}
	}
	if !foundPositive {
		t.Fatal("recording target lost the successful pre-revoke round trip")
	}
	if postCalls.Load() < 1 {
		t.Fatal("no post-revoke write was attempted")
	}
	eventMu.Lock()
	defer eventMu.Unlock()
	for _, write := range preWrites {
		if !write.started.After(revokeReturned) {
			continue
		}
		// A racing pre Write that began only after Revoke returned is also a
		// post-return operation; do not hide it merely because its marker is lowercase.
		for _, stream := range streams {
			if bytes.Contains(stream, []byte(write.marker)) {
				t.Fatalf("write started after Revoke returned reached target: %q in %q", write.marker, stream)
			}
		}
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
