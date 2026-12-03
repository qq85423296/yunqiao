package privateaccess

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

var (
	ErrRevocationUnconfirmed = errors.New("source revocation persistence is unconfirmed")
	ErrCompletionUnconfirmed = errors.New("source gate closure is unconfirmed")
	ErrRuntimeUnknown        = errors.New("source runtime has no gate execution evidence for grant")
)

// CoordinatorOptions supplies local integration hooks, not a lease verifier or
// a ledger. Both callbacks must return promptly and must not reenter Coordinator.
// They run within its serialized control-operation lock. Data forwarding does
// not acquire that lock, so unrelated active grants keep forwarding.
type CoordinatorOptions struct {
	// ListenAddress allocates a numeric loopback address for a new gate. No
	// listener is opened by NewCoordinator. Port ownership remains the caller's
	// responsibility; Gate.Start checks availability atomically.
	ListenAddress func(Binding) (string, error)
	// PersistRevocation must durably record the exact binding and epoch before
	// returning nil. It must accept idempotent retries. This runtime does not
	// implement persistence; a missing callback is rejected at construction.
	PersistRevocation func(Binding) error
}

// CompletionEvidence is source-local execution evidence, not an authenticated
// network ACK. Binding includes the observed device and revocation epoch.
// ObservedAt is sampled only after durable callback success, Gate.Close,
// gate.Done, and zero active connections. HadGate is true only for a gate owned
// by this Coordinator. Unknown grants receive a fence but no completion evidence.
// This proves closure of this gate's listener and registered sockets only. A
// gate whose own Start failed can prove only its nil listener and zero sockets;
// it says nothing about the conflicting process, another process binding the
// same address later, historical unknown processes, visitor/frpc cleanup, or
// manager-side convergence.
type CompletionEvidence struct {
	Binding       Binding
	ListenAddress string
	ObservedAt    time.Time
	HadGate       bool
}

type runtimeEntry struct {
	binding   Binding
	gate      *Gate
	terminal  bool
	persisted bool
}

// Coordinator owns only source-local gates and in-memory epoch/terminal fences.
// Inputs must already be authenticated and checked against trusted revocation
// state. NewCoordinator never restores listeners or reads persisted leases.
// Restart loses in-memory fences: callers must reconcile durable tombstones
// before delivering fresh leases. A terminal grant ID cannot be reused here.
// Control operations are serialized; callbacks must not call back into it.
type Coordinator struct {
	mu      sync.Mutex
	options CoordinatorOptions
	entries map[string]*runtimeEntry
	closed  bool
}

func NewCoordinator(options CoordinatorOptions) (*Coordinator, error) {
	if options.ListenAddress == nil || options.PersistRevocation == nil {
		return nil, errors.New("source runtime requires address allocator and durable revocation callback")
	}
	return &Coordinator{options: options, entries: make(map[string]*runtimeEntry)}, nil
}

func validRuntimeBinding(b Binding) bool {
	ip, err := netip.ParseAddr(b.TargetIP)
	return err == nil && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() && (ip.IsGlobalUnicast() || ip.IsLoopback()) && b.TargetPort > 0 && b.TargetPort <= 65535 && b.GrantID != "" && b.ClientID != "" && b.DeviceID != "" && b.Epoch > 0
}
func sameRuntimeIdentity(a, b Binding) bool { a.Epoch = b.Epoch; return a == b }

// ApplyLease opens a new gate, renews the current epoch, or closes the old gate
// completely before installing a higher epoch. It never changes identity/target
// for an existing grant. Expired/revoked/failed gates cannot be resurrected,
// including by a higher epoch. The returned address configures the provider.
// duration is a trusted remaining lifetime, with Gate's 30s cap/default.
func (c *Coordinator) ApplyLease(binding Binding, duration time.Duration) (string, error) {
	if !validRuntimeBinding(binding) {
		return "", ErrBinding
	}
	if _, err := leaseDuration(duration); err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", ErrClosed
	}
	entry := c.entries[binding.GrantID]
	if entry != nil {
		if !sameRuntimeIdentity(entry.binding, binding) || binding.Epoch < entry.binding.Epoch {
			return "", ErrBinding
		}
		if entry.terminal {
			return "", ErrClosed
		}
		// Inspect the gate's monotonic deadline under its lock. Done alone may lag
		// the deadline while the expiry worker is waiting to be scheduled.
		entry.gate.mu.Lock()
		live := !entry.gate.closed && time.Now().Before(entry.gate.deadline)
		entry.gate.mu.Unlock()
		if !live {
			entry.terminal = true
			entry.gate.Close()
			return "", ErrClosed
		}
		if binding.Epoch == entry.binding.Epoch {
			if err := entry.gate.Renew(binding, duration); err != nil {
				entry.terminal = true
				entry.gate.Close()
				return "", err
			}
			return entry.gate.Addr(), nil
		}
		// Preserve the fence even if allocation or startup of the replacement fails.
		entry.gate.Close()
		entry.binding = binding
		entry.terminal = true
	} else {
		entry = &runtimeEntry{binding: binding, terminal: true}
		c.entries[binding.GrantID] = entry
	}
	address, err := c.options.ListenAddress(binding)
	if err != nil {
		return "", errors.New("source gate address allocation failed")
	}
	gate, err := NewGate(binding, GateOptions{ListenAddress: address})
	if err != nil {
		return "", err
	}
	// Record ownership before Start so a failed listen retains this gate's local
	// Close/Done/zero-connection evidence. The entry remains terminal on failure.
	entry.gate = gate
	if err := gate.Start(binding, duration); err != nil {
		gate.Close()
		return "", err
	}
	entry.terminal = false
	return gate.Addr(), nil
}

// ApplyRevoke installs an irreversible in-memory terminal fence, attempts the
// durable tombstone callback BEFORE closing the gate, and always closes on
// callback failure. A failure returns zero evidence; repeat the revoke to retry
// persistence/observation. Same identity/target with epoch >= current is allowed.
// Unknown grants are fenced too, so delayed leases cannot open them, but return
// ErrRuntimeUnknown with zero evidence even after successful persistence. Revocation
// can still be recorded/confirmed after local Close, which itself is not a
// durable revocation operation.
func (c *Coordinator) ApplyRevoke(binding Binding) (CompletionEvidence, error) {
	if !validRuntimeBinding(binding) {
		return CompletionEvidence{}, ErrBinding
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[binding.GrantID]
	if entry != nil {
		if !sameRuntimeIdentity(entry.binding, binding) || binding.Epoch < entry.binding.Epoch {
			return CompletionEvidence{}, ErrBinding
		}
		if binding.Epoch > entry.binding.Epoch {
			entry.persisted = false
		}
		entry.binding = binding
	} else {
		entry = &runtimeEntry{binding: binding}
		c.entries[binding.GrantID] = entry
	}
	entry.terminal = true
	if !entry.persisted {
		err := c.options.PersistRevocation(binding)
		// Close even when persistence fails; never claim the durable ACK succeeded.
		if entry.gate != nil {
			entry.gate.Close()
		}
		if err != nil {
			return CompletionEvidence{}, ErrRevocationUnconfirmed
		}
		entry.persisted = true
	} else if entry.gate != nil {
		entry.gate.Close()
	}
	if entry.gate == nil {
		return CompletionEvidence{}, ErrRuntimeUnknown
	}
	gate := entry.gate
	select {
	case <-gate.Done():
	default:
		return CompletionEvidence{}, ErrCompletionUnconfirmed
	}
	if gate.ActiveConnections() != 0 {
		return CompletionEvidence{}, ErrCompletionUnconfirmed
	}
	return CompletionEvidence{Binding: binding, ListenAddress: gate.Addr(), ObservedAt: time.Now().UTC(), HadGate: true}, nil
}

// Close fails closed for every gate and prevents future leases. It is safe to
// repeat concurrently. It neither writes durable tombstones nor emits ACKs.
func (c *Coordinator) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, entry := range c.entries {
		entry.terminal = true
		if entry.gate != nil {
			entry.gate.Close()
		}
	}
	return nil
}
