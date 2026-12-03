// Package privateaccess provides an in-memory, per-grant TCP enforcement gate.
// It does not authenticate control messages or persist grants. The caller must
// verify leases against authoritative revocation/epoch state before Start/Renew,
// and must configure every provider path to use this gate's loopback address.
package privateaccess

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	DefaultLeaseDuration = 30 * time.Second
	// DefaultRenewalInterval is the caller's renewal cadence, not an automatic
	// renewal: a disconnected caller must let the gate fail closed.
	DefaultRenewalInterval = 10 * time.Second
	defaultMaxConnections  = 64
)

var (
	ErrBinding  = errors.New("gate binding mismatch")
	ErrLease    = errors.New("gate lease must be positive and at most 30 seconds")
	ErrInactive = errors.New("gate is not active")
	ErrClosed   = errors.New("gate is permanently closed")
)

// Binding is immutable for a gate's lifetime. A changed target or epoch needs a
// new gate after closing the old one. It contains no secretKey or credentials.
type Binding struct {
	GrantID    string
	ClientID   string
	DeviceID   string
	Epoch      uint64
	TargetIP   string
	TargetPort int
}

type GateOptions struct {
	// ListenAddress must contain a numeric loopback IP and a nonzero port.
	ListenAddress string
	// MaxConnections includes accepted sockets still dialing the target. Zero
	// selects 64; a negative value is invalid.
	MaxConnections int
}

type socketPair struct{ incoming, outgoing *net.TCPConn }

// Gate is inert after construction. Start requires a fresh, authenticated lease;
// no wall-clock timestamp or cached file can open it. It is safe for concurrent
// use, and cannot be reopened after expiry, Revoke or Close.
type Gate struct {
	mu              sync.Mutex
	binding         Binding
	address         string
	target          string
	maxConnections  int
	started, closed bool
	deadline        time.Time // time.Now().Add retains Go's monotonic clock reading.
	listener        *net.TCPListener
	pairs           map[*socketPair]struct{}
	ctx             context.Context
	cancel          context.CancelFunc
	wake            chan struct{}
	done            chan struct{}
	finishOnce      sync.Once
	workers         sync.WaitGroup
}

func NewGate(binding Binding, options GateOptions) (*Gate, error) {
	ip, err := netip.ParseAddr(binding.TargetIP)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || !(ip.IsGlobalUnicast() || ip.IsLoopback()) || binding.TargetPort < 1 || binding.TargetPort > 65535 || binding.GrantID == "" || binding.ClientID == "" || binding.DeviceID == "" || binding.Epoch == 0 {
		return nil, errors.New("invalid gate binding")
	}
	endpoint, err := netip.ParseAddrPort(options.ListenAddress)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" {
		return nil, errors.New("gate listener must be a numeric loopback address and nonzero port")
	}
	if options.MaxConnections < 0 {
		return nil, errors.New("invalid gate connection limit")
	}
	if options.MaxConnections == 0 {
		options.MaxConnections = defaultMaxConnections
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Gate{binding: binding, address: options.ListenAddress, target: net.JoinHostPort(ip.String(), strconv.Itoa(binding.TargetPort)), maxConnections: options.MaxConnections, pairs: make(map[*socketPair]struct{}), ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}, nil
}

func leaseDuration(duration time.Duration) (time.Duration, error) {
	if duration == 0 {
		return DefaultLeaseDuration, nil
	}
	if duration < 0 || duration > DefaultLeaseDuration {
		return 0, ErrLease
	}
	return duration, nil
}

// Start opens the listener exactly once. The duration is the remaining duration
// of a freshly authorized lease, capped at 30s. A zero duration selects 30s.
// The caller must also cap it at the grant's remaining authorized lifetime.
func (g *Gate) Start(binding Binding, duration time.Duration) error {
	duration, err := leaseDuration(duration)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if binding != g.binding {
		return ErrBinding
	}
	if g.closed {
		return ErrClosed
	}
	if g.started {
		return errors.New("gate already started")
	}
	// Capture the local deadline before opening the listener, so setup cannot
	// extend the authorized window.
	deadline := time.Now().Add(duration)
	endpoint, err := net.ResolveTCPAddr("tcp", g.address)
	if err != nil {
		return errors.New("invalid gate listen address")
	}
	listener, err := net.ListenTCP("tcp", endpoint)
	if err != nil {
		return errors.New("gate listen failed")
	}
	g.listener = listener
	g.deadline = deadline
	g.started = true
	g.workers.Add(1)
	go g.accept()
	go g.watchLease()
	return nil
}

// Renew only extends the current, still-live binding. Neither a previous nor a
// future epoch can renew this gate, and delayed renewal cannot revive expiry.
func (g *Gate) Renew(binding Binding, duration time.Duration) error {
	duration, err := leaseDuration(duration)
	if err != nil {
		return err
	}
	g.mu.Lock()
	if binding != g.binding {
		g.mu.Unlock()
		return ErrBinding
	}
	if g.closed {
		g.mu.Unlock()
		return ErrClosed
	}
	if !g.started {
		g.mu.Unlock()
		return ErrInactive
	}
	if !time.Now().Before(g.deadline) {
		g.closeLocked()
		g.mu.Unlock()
		g.finish()
		return ErrClosed
	}
	g.deadline = time.Now().Add(duration)
	select {
	case g.wake <- struct{}{}:
	default:
	}
	g.mu.Unlock()
	return nil
}

// Revoke accepts the same identity/target and the current or a newer epoch.
// Managers persist revocation/new epoch before calling this method. Successful
// return (also for a duplicate) means listener, pending dials and both ends of
// every accepted socket pair have closed and forwarding goroutines have exited.
func (g *Gate) Revoke(binding Binding) error {
	g.mu.Lock()
	epoch := binding.Epoch
	binding.Epoch = g.binding.Epoch
	if binding != g.binding || epoch < g.binding.Epoch {
		g.mu.Unlock()
		return ErrBinding
	}
	g.closeLocked()
	g.mu.Unlock()
	g.finish()
	return nil
}

// Close is a local fail-closed shutdown, including before Start. It is idempotent.
func (g *Gate) Close() error { g.mu.Lock(); g.closeLocked(); g.mu.Unlock(); g.finish(); return nil }

// Addr is the fixed configured loopback address, including before Start.
func (g *Gate) Addr() string { return g.address }

// Done closes only after forwarding and accept workers have stopped.
func (g *Gate) Done() <-chan struct{}  { return g.done }
func (g *Gate) ActiveConnections() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.pairs) }

// closeLocked shares the admission lock with accept, Renew and target attachment.
func (g *Gate) closeLocked() {
	if g.closed {
		return
	}
	g.closed = true
	g.cancel()
	if g.listener != nil {
		g.listener.Close()
	}
	for pair := range g.pairs {
		pair.incoming.Close()
		if pair.outgoing != nil {
			pair.outgoing.Close()
		}
	}
}
func (g *Gate) finish() { g.workers.Wait(); g.finishOnce.Do(func() { close(g.done) }) }

func (g *Gate) watchLease() {
	for {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return
		}
		remaining := time.Until(g.deadline)
		if remaining <= 0 {
			g.closeLocked()
			g.mu.Unlock()
			g.finish()
			return
		}
		g.mu.Unlock()
		timer := time.NewTimer(remaining)
		select {
		case <-timer.C:
		case <-g.wake:
		case <-g.ctx.Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}

func (g *Gate) accept() {
	defer g.workers.Done()
	for {
		incoming, err := g.listener.AcceptTCP()
		if err != nil {
			// Any unexpected listener failure also ends active access.
			g.mu.Lock()
			g.closeLocked()
			g.mu.Unlock()
			go g.finish() // this accept worker must return before waiting.
			return
		}
		g.mu.Lock()
		if g.closed || !time.Now().Before(g.deadline) {
			incoming.Close()
			g.closeLocked()
			g.mu.Unlock()
			go g.finish()
			return
		}
		if len(g.pairs) >= g.maxConnections {
			incoming.Close()
			g.mu.Unlock()
			continue
		}
		pair := &socketPair{incoming: incoming}
		g.pairs[pair] = struct{}{}
		// Add and admission occur under the same lock as close; no worker can be
		// added after shutdown starts waiting.
		g.workers.Add(1)
		go g.forward(pair)
		g.mu.Unlock()
	}
}

func (g *Gate) forward(pair *socketPair) {
	defer g.workers.Done()
	defer func() {
		g.mu.Lock()
		pair.incoming.Close()
		if pair.outgoing != nil {
			pair.outgoing.Close()
		}
		delete(g.pairs, pair)
		g.mu.Unlock()
	}()
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(g.ctx, "tcp", g.target)
	if err != nil {
		return
	}
	target := conn.(*net.TCPConn)
	g.mu.Lock()
	if g.closed || !time.Now().Before(g.deadline) {
		target.Close()
		g.mu.Unlock()
		return
	}
	pair.outgoing = target
	g.mu.Unlock()
	// Preserve TCP half-close: EOF on one direction must not discard the peer's
	// delayed reply. Revoke/expiry still closes both sockets immediately.
	copied := make(chan struct{}, 1)
	copyHalf := func(dst, src *net.TCPConn) {
		_, err := io.Copy(dst, src)
		if err != nil {
			dst.Close()
			src.Close()
			return
		}
		dst.CloseWrite()
		src.CloseRead()
	}
	go func() { copyHalf(target, pair.incoming); copied <- struct{}{} }()
	copyHalf(pair.incoming, target)
	<-copied
}
