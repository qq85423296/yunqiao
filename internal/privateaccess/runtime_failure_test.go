package privateaccess

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func runtimeFailureBinding() Binding {
	// The target need not listen for tests that never admit a data connection.
	return Binding{GrantID: "runtime-failure", ClientID: "client-failure", DeviceID: "device-failure", Epoch: 11, TargetIP: "127.0.0.1", TargetPort: 37999}
}

func TestRuntimeInitialAllocationFailureIsTerminal(t *testing.T) {
	b := runtimeFailureBinding()
	var allocations, persists atomic.Int32
	c, err := NewCoordinator(CoordinatorOptions{
		ListenAddress: func(Binding) (string, error) {
			allocations.Add(1)
			return "", errors.New("allocator unavailable")
		},
		PersistRevocation: func(Binding) error { persists.Add(1); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if addr, err := c.ApplyLease(b, time.Second); err == nil || addr != "" {
		t.Fatalf("failed allocation returned address %q, err %v", addr, err)
	}
	for _, epoch := range []uint64{b.Epoch, b.Epoch + 1} {
		late := b
		late.Epoch = epoch
		if addr, err := c.ApplyLease(late, time.Second); !errors.Is(err, ErrClosed) || addr != "" {
			t.Fatalf("terminal allocation failure was retryable at epoch %d: address %q, err %v", epoch, addr, err)
		}
	}
	if got := allocations.Load(); got != 1 {
		t.Fatalf("terminal fence called allocator %d times, want 1", got)
	}
	ev, err := c.ApplyRevoke(b)
	if !errors.Is(err, ErrRuntimeUnknown) || ev.HadGate || !ev.ObservedAt.IsZero() || ev.ListenAddress != "" {
		t.Fatalf("failed lease fabricated completion evidence: %+v, %v", ev, err)
	}
	if got := persists.Load(); got != 1 {
		t.Fatalf("persist calls = %d, want 1", got)
	}
}

func TestRuntimeInvalidAllocatedAddressIsTerminal(t *testing.T) {
	b := runtimeFailureBinding()
	var allocations atomic.Int32
	c, err := NewCoordinator(CoordinatorOptions{
		ListenAddress: func(Binding) (string, error) {
			allocations.Add(1)
			return "localhost:37600", nil // NewGate rejects non-numeric listeners before Listen.
		},
		PersistRevocation: func(Binding) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if addr, err := c.ApplyLease(b, time.Second); err == nil || addr != "" {
		t.Fatalf("invalid listener address returned address %q, err %v", addr, err)
	}
	b.Epoch++
	if addr, err := c.ApplyLease(b, time.Second); !errors.Is(err, ErrClosed) || addr != "" {
		t.Fatalf("invalid address reopened grant: address %q, err %v", addr, err)
	}
	if got := allocations.Load(); got != 1 {
		t.Fatalf("terminal fence called allocator %d times, want 1", got)
	}
}

func TestRuntimeRotationAllocationFailureClosesOldAndFences(t *testing.T) {
	target, _ := gateTestEcho(t)
	b := gateTestBinding(target)
	oldAddress := gateTestAddress(t)
	var allocations atomic.Int32
	var persisted Binding
	c, err := NewCoordinator(CoordinatorOptions{
		ListenAddress: func(Binding) (string, error) {
			if allocations.Add(1) == 1 {
				return oldAddress, nil
			}
			return "", errors.New("replacement allocation failed")
		},
		PersistRevocation: func(got Binding) error { persisted = got; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := runtimeTestLease(t, c, b, time.Second); got != oldAddress {
		t.Fatalf("ApplyLease returned %q, want gate address %q", got, oldAddress)
	}
	conn := runtimeTestDial(t, oldAddress)
	gateTestRoundTrip(t, conn, []byte("old epoch live"))
	oldGate := c.entries[b.GrantID].gate
	b.Epoch++
	if addr, err := c.ApplyLease(b, time.Second); err == nil || addr != "" {
		t.Fatalf("failed rotation returned address %q, err %v", addr, err)
	}
	gateTestClosed(t, conn)
	select {
	case <-oldGate.Done():
	default:
		t.Fatal("rotation allocation failure returned before old gate Done")
	}
	if got := oldGate.ActiveConnections(); got != 0 {
		t.Fatalf("old gate retained %d connections", got)
	}
	for _, epoch := range []uint64{b.Epoch, b.Epoch + 1} {
		late := b
		late.Epoch = epoch
		if addr, err := c.ApplyLease(late, time.Second); !errors.Is(err, ErrClosed) || addr != "" {
			t.Fatalf("failed rotation was revived at epoch %d: address %q, err %v", epoch, addr, err)
		}
	}
	if got := allocations.Load(); got != 2 {
		t.Fatalf("allocator calls = %d, want initial allocation plus one failed rotation", got)
	}
	ev, err := c.ApplyRevoke(b)
	if err != nil || !ev.HadGate || ev.Binding != b || ev.ListenAddress != oldAddress || ev.ObservedAt.IsZero() {
		t.Fatalf("owned old gate completion missing after failed rotation: %+v, %v", ev, err)
	}
	if persisted != b {
		t.Fatalf("persisted binding %+v, want %+v", persisted, b)
	}
}

func TestRuntimeRotationStartConflictTracksClosedReplacement(t *testing.T) {
	target, _ := gateTestEcho(t)
	b := gateTestBinding(target)
	blocker := gateTestListener(t)
	conflictAddress := blocker.Addr().String()
	oldAddress := gateTestAddress(t)
	var allocations atomic.Int32
	c, err := NewCoordinator(CoordinatorOptions{
		ListenAddress: func(Binding) (string, error) {
			if allocations.Add(1) == 1 {
				return oldAddress, nil
			}
			return conflictAddress, nil
		},
		PersistRevocation: func(Binding) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := runtimeTestLease(t, c, b, time.Second); got != oldAddress {
		t.Fatalf("ApplyLease returned %q, want old gate address %q", got, oldAddress)
	}
	oldConn := runtimeTestDial(t, oldAddress)
	gateTestRoundTrip(t, oldConn, []byte("old gate live"))
	oldGate := c.entries[b.GrantID].gate
	b.Epoch++
	if addr, err := c.ApplyLease(b, time.Second); err == nil || addr != "" {
		t.Fatalf("conflicting replacement returned address %q, err %v", addr, err)
	}
	gateTestClosed(t, oldConn)
	select {
	case <-oldGate.Done():
	default:
		t.Fatal("replacement Start failure left old gate running")
	}
	if got := oldGate.ActiveConnections(); got != 0 {
		t.Fatalf("replacement Start failure left %d old connections", got)
	}
	replacement := c.entries[b.GrantID].gate
	if replacement == nil || replacement.Addr() != conflictAddress {
		t.Fatalf("replacement ownership was not recorded: %+v", replacement)
	}
	select {
	case <-replacement.Done():
	default:
		t.Fatal("failed replacement was not closed")
	}
	if got := replacement.ActiveConnections(); got != 0 {
		t.Fatalf("failed replacement retained %d connections", got)
	}
	ev, err := c.ApplyRevoke(b)
	if err != nil || !ev.HadGate || ev.Binding != b || ev.ListenAddress != conflictAddress || ev.ObservedAt.IsZero() {
		t.Fatalf("failed replacement lost its own completion evidence: %+v, %v", ev, err)
	}
	// Evidence must come from the failed replacement's lifecycle, not a dial to
	// the unrelated listener that still owns conflictAddress.
	if err := blocker.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := blocker.Accept(); err == nil {
		conn.Close()
		t.Fatal("revocation probed unrelated conflicting listener")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatal("conflicting listener check failed", err)
	}
	late := b
	late.Epoch++
	if addr, err := c.ApplyLease(late, time.Second); !errors.Is(err, ErrClosed) || addr != "" {
		t.Fatalf("failed replacement was revived: address %q, err %v", addr, err)
	}
}

func TestRuntimeStartConflictFailureIsTerminal(t *testing.T) {
	blocker := gateTestListener(t)
	address := blocker.Addr().String()
	b := runtimeFailureBinding()
	var allocations atomic.Int32
	c, err := NewCoordinator(CoordinatorOptions{
		ListenAddress:     func(Binding) (string, error) { allocations.Add(1); return address, nil },
		PersistRevocation: func(Binding) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if addr, err := c.ApplyLease(b, time.Second); err == nil || addr != "" {
		t.Fatalf("conflicting Start returned address %q, err %v", addr, err)
	}
	failedGate := c.entries[b.GrantID].gate
	if failedGate == nil {
		t.Fatal("Start failure discarded its gate instead of retaining a terminal fence")
	}
	select {
	case <-failedGate.Done():
	default:
		t.Fatal("failed Start gate was not closed")
	}
	if got := failedGate.ActiveConnections(); got != 0 {
		t.Fatalf("failed Start retained %d connections", got)
	}
	// Release only our blocker. A retry must still be rejected locally; do not dial
	// the old address, which could now belong to an unrelated process.
	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	for _, epoch := range []uint64{b.Epoch, b.Epoch + 1} {
		late := b
		late.Epoch = epoch
		if addr, err := c.ApplyLease(late, time.Second); !errors.Is(err, ErrClosed) || addr != "" {
			t.Fatalf("Start conflict was revived at epoch %d: address %q, err %v", epoch, addr, err)
		}
	}
	if got := allocations.Load(); got != 1 {
		t.Fatalf("terminal Start failure called allocator %d times, want 1", got)
	}
	ev, err := c.ApplyRevoke(b)
	if err != nil || !ev.HadGate || ev.Binding != b || ev.ListenAddress != address || ev.ObservedAt.IsZero() {
		t.Fatalf("owned failed gate lost completion evidence: %+v, %v", ev, err)
	}
}

func TestRuntimeUnknownRevokePersistenceFailureRetryStaysFenced(t *testing.T) {
	b := runtimeFailureBinding()
	var attempts, allocations atomic.Int32
	c, err := NewCoordinator(CoordinatorOptions{
		ListenAddress: func(Binding) (string, error) {
			allocations.Add(1)
			return gateTestAddress(t), nil
		},
		PersistRevocation: func(got Binding) error {
			if got != b {
				t.Errorf("persisted binding %+v, want %+v", got, b)
			}
			if attempts.Add(1) == 1 {
				return errors.New("durable write failed")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ev, err := c.ApplyRevoke(b)
	if !errors.Is(err, ErrRevocationUnconfirmed) || ev.HadGate || !ev.ObservedAt.IsZero() || ev.ListenAddress != "" {
		t.Fatalf("unknown persistence failure fabricated evidence or lost persistence error: %+v, %v", ev, err)
	}
	for i := 0; i < 2; i++ {
		ev, err = c.ApplyRevoke(b)
		if !errors.Is(err, ErrRuntimeUnknown) || ev.HadGate || !ev.ObservedAt.IsZero() || ev.ListenAddress != "" {
			t.Fatalf("unknown revoke retry %d fabricated gate evidence: %+v, %v", i, ev, err)
		}
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("persistence attempts = %d, want one failure plus one success", got)
	}
	for _, epoch := range []uint64{b.Epoch - 1, b.Epoch, b.Epoch + 1} {
		late := b
		late.Epoch = epoch
		if addr, err := c.ApplyLease(late, time.Second); err == nil || addr != "" {
			t.Fatalf("unknown revoke fence allowed epoch %d: address %q, err %v", epoch, addr, err)
		}
	}
	if got := allocations.Load(); got != 0 {
		t.Fatalf("fenced unknown grant invoked allocator %d times", got)
	}
}

func TestRuntimePersistenceFailureAttemptsWriteBeforeClose(t *testing.T) {
	target, _ := gateTestEcho(t)
	b := gateTestBinding(target)
	var existing net.Conn
	c := runtimeTestCoordinator(t, func(Binding) error {
		// A failed durable write does not permit continued access after ApplyRevoke,
		// but the write must still be attempted while the owned gate is live.
		gateTestRoundTrip(t, existing, []byte("write-attempt-before-failed-close"))
		return errors.New("durable write failed")
	})
	address := runtimeTestLease(t, c, b, time.Second)
	existing = runtimeTestDial(t, address)
	ev, err := c.ApplyRevoke(b)
	if !errors.Is(err, ErrRevocationUnconfirmed) || ev.HadGate || !ev.ObservedAt.IsZero() {
		t.Fatalf("failed persistence returned completion: %+v, %v", ev, err)
	}
	gateTestClosed(t, existing)
	gate := c.entries[b.GrantID].gate
	select {
	case <-gate.Done():
	default:
		t.Fatal("persistence failure returned before gate Done")
	}
	if got := gate.ActiveConnections(); got != 0 {
		t.Fatalf("persistence failure retained %d connections", got)
	}
}

func TestRuntimeDeadlineFenceDoesNotWaitForExpiryWorker(t *testing.T) {
	b := runtimeFailureBinding()
	gate, err := NewGate(b, GateOptions{ListenAddress: "127.0.0.1:37650"})
	if err != nil {
		t.Fatal(err)
	}
	// Model a past monotonic deadline whose expiry worker has not been scheduled.
	// No listener is opened; ApplyLease must notice the deadline itself.
	gate.started = true
	gate.deadline = time.Now().Add(-time.Second)
	c, err := NewCoordinator(CoordinatorOptions{
		ListenAddress:     func(Binding) (string, error) { return "127.0.0.1:37651", nil },
		PersistRevocation: func(Binding) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.entries[b.GrantID] = &runtimeEntry{binding: b, gate: gate}
	if addr, err := c.ApplyLease(b, time.Second); !errors.Is(err, ErrClosed) || addr != "" {
		t.Fatalf("past deadline renewed before expiry worker ran: address %q, err %v", addr, err)
	}
	select {
	case <-gate.Done():
	default:
		t.Fatal("deadline fence did not close owned gate")
	}
	if got := gate.ActiveConnections(); got != 0 {
		t.Fatalf("deadline fence retained %d connections", got)
	}
	b.Epoch++
	if addr, err := c.ApplyLease(b, time.Second); !errors.Is(err, ErrClosed) || addr != "" {
		t.Fatalf("past deadline grant rotated after terminal fence: address %q, err %v", addr, err)
	}
}
