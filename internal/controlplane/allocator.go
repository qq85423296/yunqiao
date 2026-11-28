package controlplane

import (
	"fmt"
)

const (
	defaultBindPortStart      = 40000
	defaultVhostHTTPPortStart = 41000
	defaultRemotePortStart    = 42000
	defaultRemoteRangeSize    = 10
	defaultMaxInstances       = 1000
)

// AllocatorConfig reserves non-overlapping port pools without opening listeners.
type AllocatorConfig struct {
	BindPortStart      int
	VhostHTTPPortStart int
	RemotePortStart    int
	RemoteRangeSize    int
	MaxInstances       int
}

// DefaultAllocatorConfig returns production defaults outside the local 37xxx test range.
func DefaultAllocatorConfig() AllocatorConfig {
	return AllocatorConfig{
		BindPortStart:      defaultBindPortStart,
		VhostHTTPPortStart: defaultVhostHTTPPortStart,
		RemotePortStart:    defaultRemotePortStart,
		RemoteRangeSize:    defaultRemoteRangeSize,
		MaxInstances:       defaultMaxInstances,
	}
}

// Allocation contains only the ports assigned to one relay instance.
type Allocation struct {
	BindPort        int
	VhostHTTPPort   int
	RemotePortStart int
	RemotePortEnd   int
}

// Allocator is a monotonic, in-memory port allocator. Allocated ports are never reused.
type Allocator struct {
	config AllocatorConfig
	next   int
}

// NewAllocator validates all port pools for the configured capacity.
func NewAllocator(config AllocatorConfig) (*Allocator, error) {
	defaults := DefaultAllocatorConfig()
	if config.BindPortStart == 0 {
		config.BindPortStart = defaults.BindPortStart
	}
	if config.VhostHTTPPortStart == 0 {
		config.VhostHTTPPortStart = defaults.VhostHTTPPortStart
	}
	if config.RemotePortStart == 0 {
		config.RemotePortStart = defaults.RemotePortStart
	}
	if config.RemoteRangeSize == 0 {
		config.RemoteRangeSize = defaults.RemoteRangeSize
	}
	if config.MaxInstances == 0 {
		config.MaxInstances = defaults.MaxInstances
	}
	if config.RemoteRangeSize < 0 || config.MaxInstances <= 0 {
		return nil, fmt.Errorf("invalid allocator capacity or range size")
	}
	if config.BindPortStart < 1 || config.VhostHTTPPortStart < 1 || config.RemotePortStart < 1 {
		return nil, fmt.Errorf("allocator port starts must be positive")
	}

	bindEnd, ok := poolEnd(config.BindPortStart, config.MaxInstances, 1)
	if !ok {
		return nil, fmt.Errorf("bind port pool exceeds 65535")
	}
	vhostEnd, ok := poolEnd(config.VhostHTTPPortStart, config.MaxInstances, 1)
	if !ok {
		return nil, fmt.Errorf("vhost HTTP port pool exceeds 65535")
	}
	remoteEnd, ok := poolEnd(config.RemotePortStart, config.MaxInstances, config.RemoteRangeSize)
	if !ok {
		return nil, fmt.Errorf("remote port pool exceeds 65535")
	}

	pools := [][2]int{
		{config.BindPortStart, bindEnd},
		{config.VhostHTTPPortStart, vhostEnd},
		{config.RemotePortStart, remoteEnd},
	}
	for i := 0; i < len(pools); i++ {
		for j := i + 1; j < len(pools); j++ {
			if rangesOverlap(pools[i][0], pools[i][1], pools[j][0], pools[j][1]) {
				return nil, fmt.Errorf("allocator port pools overlap")
			}
		}
	}
	return &Allocator{config: config}, nil
}

// Allocate reserves the next unique ports. It does not create a network listener.
func (a *Allocator) Allocate() (Allocation, error) {
	if a.next >= a.config.MaxInstances {
		return Allocation{}, &Error{
			Code:    "allocator_exhausted",
			Status:  503,
			Message: "relay instance capacity is exhausted",
		}
	}
	index := a.next
	a.next++
	return a.allocationAt(index)
}

// allocationAt derives a deterministic allocation without advancing the cursor.
func (a *Allocator) allocationAt(index int) (Allocation, error) {
	if index < 0 || index >= a.config.MaxInstances {
		return Allocation{}, &Error{
			Code:    "allocator_exhausted",
			Status:  503,
			Message: "relay instance capacity is exhausted",
		}
	}
	remoteStart := a.config.RemotePortStart + index*a.config.RemoteRangeSize
	return Allocation{
		BindPort:        a.config.BindPortStart + index,
		VhostHTTPPort:   a.config.VhostHTTPPortStart + index,
		RemotePortStart: remoteStart,
		RemotePortEnd:   remoteStart + a.config.RemoteRangeSize - 1,
	}, nil
}

func poolEnd(start, count, stride int) (int, bool) {
	end64 := int64(start) + int64(count-1)*int64(stride)
	return int(end64), end64 <= 65535
}

func rangesOverlap(aStart, aEnd, bStart, bEnd int) bool {
	return aStart <= bEnd && bStart <= aEnd
}
