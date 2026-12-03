package privateaccess

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func runtimeTestCoordinator(t *testing.T, persist func(Binding) error) *Coordinator {
	t.Helper()
	c, err := NewCoordinator(CoordinatorOptions{ListenAddress: func(Binding) (string, error) { return gateTestAddress(t), nil }, PersistRevocation: persist})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func runtimeTestLease(t *testing.T, c *Coordinator, b Binding, d time.Duration) string {
	t.Helper()
	addr, err := c.ApplyLease(b, d)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}
func runtimeTestDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}
func runtimeTestRefused(t *testing.T, addr string) {
	t.Helper()
	if conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("listener still accepted")
	}
}

func TestRuntimeLeaseRenewEpochAndGrantIsolation(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	c := runtimeTestCoordinator(t, func(Binding) error { return nil })
	addr := runtimeTestLease(t, c, b, 300*time.Millisecond)
	first := runtimeTestDial(t, addr)
	gateTestRoundTrip(t, first, []byte("before rotation"))
	if renewed := runtimeTestLease(t, c, b, time.Second); renewed != addr {
		t.Fatal("renew replaced active gate")
	}
	other := b
	other.GrantID = "runtime-other"
	other.ClientID = "client-other"
	otherAddr := runtimeTestLease(t, c, other, time.Second)
	survivor := runtimeTestDial(t, otherAddr)
	b.Epoch++
	nextAddr := runtimeTestLease(t, c, b, time.Second)
	gateTestClosed(t, first)
	next := runtimeTestDial(t, nextAddr)
	gateTestRoundTrip(t, next, []byte("new epoch"))
	gateTestRoundTrip(t, survivor, []byte("unrelated grant"))
	stale := b
	stale.Epoch--
	if _, err := c.ApplyLease(stale, time.Second); err == nil {
		t.Fatal("accepted old epoch")
	}
	changes := []func(*Binding){func(v *Binding) { v.ClientID = "changed" }, func(v *Binding) { v.DeviceID = "changed" }, func(v *Binding) { v.TargetIP = "127.0.0.2" }, func(v *Binding) { v.TargetPort++ }}
	for _, change := range changes {
		bad := b
		bad.Epoch++
		change(&bad)
		if _, err := c.ApplyLease(bad, time.Second); err == nil {
			t.Fatal("changed identity/target reused grant")
		}
		if _, err := c.ApplyRevoke(bad); err == nil {
			t.Fatal("changed identity/target revoked grant")
		}
	}
	gateTestRoundTrip(t, next, []byte("bad commands did not interfere"))
	b.Epoch++
	if evidence, err := c.ApplyRevoke(b); err != nil || evidence.Binding != b || !evidence.HadGate {
		t.Fatal("newer epoch revoke failed", err)
	}
	gateTestClosed(t, next)
	gateTestRoundTrip(t, survivor, []byte("other grant survives revoke"))
}
func TestRuntimeRotationClosesOldBeforeAllocation(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	addr := gateTestAddress(t)
	var old *Gate
	c, err := NewCoordinator(CoordinatorOptions{ListenAddress: func(Binding) (string, error) {
		if old != nil {
			select {
			case <-old.Done():
			default:
				t.Fatal("new address allocated before old Done")
			}
			if old.ActiveConnections() != 0 {
				t.Fatal("old socket still registered")
			}
		}
		return addr, nil
	}, PersistRevocation: func(Binding) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	runtimeTestLease(t, c, b, time.Second)
	old = c.entries[b.GrantID].gate
	conn := runtimeTestDial(t, addr)
	gateTestRoundTrip(t, conn, []byte("old"))
	b.Epoch++
	runtimeTestLease(t, c, b, time.Second)
	gateTestClosed(t, conn)
	gateTestRoundTrip(t, runtimeTestDial(t, addr), []byte("replacement"))
}

func TestRuntimeRevokePersistenceBeforeCloseAndEvidence(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	var existing net.Conn
	var writes atomic.Int32
	c := runtimeTestCoordinator(t, func(got Binding) error {
		if got != b {
			t.Error("persisted wrong binding")
		}
		// The durable fence must be attempted before closing the gate.
		gateTestRoundTrip(t, existing, []byte("persist-before-close"))
		writes.Add(1)
		return nil
	})
	addr := runtimeTestLease(t, c, b, time.Second)
	existing = runtimeTestDial(t, addr)
	before := time.Now()
	ev, err := c.ApplyRevoke(b)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.HadGate || ev.Binding != b || ev.ListenAddress != addr || ev.ObservedAt.Before(before) || ev.ObservedAt.After(time.Now()) {
		t.Fatalf("invalid completion evidence: %+v", ev)
	}
	gateTestClosed(t, existing)
	runtimeTestRefused(t, addr)
	// Successful duplicate confirmation does not call persistence again.
	if _, err := c.ApplyRevoke(b); err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 1 {
		t.Fatal("duplicate persisted twice")
	}
	b.Epoch++
	if _, err := c.ApplyLease(b, time.Second); err == nil {
		t.Fatal("terminal grant resurrected")
	}
}
func TestRuntimePersistenceFailureClosesAndRetryConfirms(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	var attempts atomic.Int32
	c := runtimeTestCoordinator(t, func(Binding) error {
		if attempts.Add(1) == 1 {
			return errors.New("storage unavailable")
		}
		return nil
	})
	addr := runtimeTestLease(t, c, b, time.Second)
	conn := runtimeTestDial(t, addr)
	gateTestRoundTrip(t, conn, []byte("live"))
	ev, err := c.ApplyRevoke(b)
	if err == nil || !ev.ObservedAt.IsZero() {
		t.Fatal("failed persistence was acknowledged")
	}
	gateTestClosed(t, conn)
	runtimeTestRefused(t, addr)
	b.Epoch++
	if _, err := c.ApplyLease(b, time.Second); err == nil {
		t.Fatal("failed persistence reopened gate")
	}
	b.Epoch--
	ev, err = c.ApplyRevoke(b)
	if err != nil || ev.ObservedAt.IsZero() {
		t.Fatal("retry did not confirm durable revoke", err)
	}
}
func TestRuntimeUnknownRevokeFencesAllLeases(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	var persisted atomic.Int32
	c := runtimeTestCoordinator(t, func(Binding) error { persisted.Add(1); return nil })
	ev, err := c.ApplyRevoke(b)
	if !errors.Is(err, ErrRuntimeUnknown) || ev.HadGate || !ev.ObservedAt.IsZero() {
		t.Fatal("unknown revoke incorrectly claimed gate execution", err)
	}
	for _, epoch := range []uint64{b.Epoch - 1, b.Epoch, b.Epoch + 1} {
		late := b
		late.Epoch = epoch
		if _, err := c.ApplyLease(late, time.Second); err == nil {
			t.Fatal("lease crossed unknown revoke fence")
		}
	}
	old := b
	old.Epoch--
	if _, err := c.ApplyRevoke(old); err == nil {
		t.Fatal("old revoke accepted")
	}
	newer := b
	newer.Epoch++
	if ev, err := c.ApplyRevoke(newer); !errors.Is(err, ErrRuntimeUnknown) || ev.HadGate || !ev.ObservedAt.IsZero() {
		t.Fatal("newer unknown revoke claimed evidence", err)
	}
	if persisted.Load() != 2 {
		t.Fatal("wrong tombstone attempts")
	}
}
func TestRuntimeExpiryCannotBeRenewedOrRotated(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	c := runtimeTestCoordinator(t, func(Binding) error { return nil })
	addr := runtimeTestLease(t, c, b, 40*time.Millisecond)
	conn := runtimeTestDial(t, addr)
	gateTestRoundTrip(t, conn, []byte("before expiry"))
	gateTestClosed(t, conn)
	if _, err := c.ApplyLease(b, time.Second); err == nil {
		t.Fatal("expired gate renewed")
	}
	b.Epoch++
	if _, err := c.ApplyLease(b, time.Second); err == nil {
		t.Fatal("expired terminal grant rotated")
	}
}
func TestRuntimeCloseConcurrentAndRestartInert(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	c := runtimeTestCoordinator(t, func(Binding) error { return nil })
	addr := runtimeTestLease(t, c, b, time.Second)
	conn := runtimeTestDial(t, addr)
	gateTestRoundTrip(t, conn, []byte("active"))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.ApplyLease(b, time.Second); c.ApplyRevoke(b); c.Close() }()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent control operations deadlocked")
	}
	gateTestClosed(t, conn)
	runtimeTestRefused(t, addr)
	if _, err := c.ApplyLease(b, time.Second); err == nil {
		t.Fatal("closed coordinator reopened")
	}
	restarted := runtimeTestCoordinator(t, func(Binding) error { return nil })
	_ = restarted
	runtimeTestRefused(t, addr)
}
func TestRuntimeInvalidLeaseDoesNotReplaceOrClose(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	c := runtimeTestCoordinator(t, func(Binding) error { return nil })
	addr := runtimeTestLease(t, c, b, time.Second)
	conn := runtimeTestDial(t, addr)
	b.Epoch++
	if _, err := c.ApplyLease(b, -time.Second); err == nil {
		t.Fatal("negative lease accepted")
	}
	gateTestRoundTrip(t, conn, []byte("invalid lease preserves old gate"))
	bad := b
	bad.GrantID = ""
	if _, err := c.ApplyRevoke(bad); err == nil {
		t.Fatal("invalid unknown revoke accepted")
	}
}
func TestRuntimeEvidenceDoesNotProbeReoccupiedAddress(t *testing.T) {
	l, _ := gateTestEcho(t)
	b := gateTestBinding(l)
	addr := gateTestAddress(t)
	c, err := NewCoordinator(CoordinatorOptions{ListenAddress: func(Binding) (string, error) { return addr, nil }, PersistRevocation: func(Binding) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	runtimeTestLease(t, c, b, time.Second)
	// Close the underlying gate independently, then emulate an unrelated process
	// taking the endpoint. Evidence describes our closed gate only and must not
	// initiate a connection to the unrelated listener.
	c.mu.Lock()
	c.entries[b.GrantID].gate.Close()
	c.mu.Unlock()
	blocker, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	ev, err := c.ApplyRevoke(b)
	if err != nil || !ev.HadGate || ev.ObservedAt.IsZero() {
		t.Fatal("closed gate missing lifecycle evidence", err)
	}
	blocker.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Millisecond))
	if conn, err := blocker.Accept(); err == nil {
		conn.Close()
		t.Fatal("runtime probed unrelated listener")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatal("listener check failed", err)
	}
}
