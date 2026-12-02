// Package persist provides the manager's durable SQLite state. It stores only
// credential hashes and ciphertext; plaintext enrollment secrets and tokens
// never cross this package's API.
package persist

import (
	"time"
)

// Enrollment is the durable, plaintext-secret-free enrollment state.
type Enrollment struct {
	EnrollmentID   string
	SecretHash     [32]byte
	ExpiresAt      time.Time
	Consumed       bool
	ConsumedAt     time.Time
	FailedAttempts int
	LockedUntil    time.Time
}

// Attempt contains an encrypted exchange response. RequestHash excludes the
// enrollment secret; SecretHash authenticates the decrypting party separately.
type Attempt struct {
	AttemptID          string
	EnrollmentID       string
	DeviceID           string
	RequestHash        [32]byte
	SecretHash         [32]byte
	ResponseNonce      []byte
	ResponseCiphertext []byte
	CreatedAt          time.Time
}

// Device is the private manager record. Data token fields contain AES-GCM
// output, never plaintext. Public projections are built by controlplane.
type Device struct {
	DeviceID             string
	EnrollmentID         string
	Name                 string
	Platform             string
	Arch                 string
	CreatedAt            time.Time
	ControlTokenHash     [32]byte
	DataTokenHash        [32]byte
	DataTokenNonce       []byte
	DataTokenCiphertext  []byte
	Status               string
	StartDisabled        bool
	RevocationEpoch      uint64
	DesiredRevision      uint64
	ObservedRevision     uint64
	LastError            string
	LocalCleanup         string
	DataPlaneState       string
	ControlRevoked       bool
	ExternalAccess       string
	AgentVersion         string
	Capabilities         []string
	ServiceState         string
	NetworkPhase         string
	PlatformCapabilities []string
	RevokedAt            time.Time
	Relay                RelayAllocation
}

// RelayAllocation is the durable port and desired lifecycle allocation.
type RelayAllocation struct {
	RelayInstanceID string
	AllocationIndex int
	BindPort        int
	VhostHTTPPort   int
	RemotePortStart int
	RemotePortEnd   int
	DesiredState    string
	EngineState     string
}

// AuditEntry is deliberately limited to non-secret operational metadata.
type AuditEntry struct {
	ID              int64     `json:"id"`
	Action          string    `json:"action"`
	ObjectType      string    `json:"object_type"`
	ObjectID        string    `json:"object_id"`
	DeviceID        string    `json:"device_id,omitempty"`
	RelayInstanceID string    `json:"relay_instance_id,omitempty"`
	Revision        uint64    `json:"revision,omitempty"`
	AttemptID       string    `json:"attempt_id,omitempty"`
	TaskID          string    `json:"task_id,omitempty"`
	SourceIP        string    `json:"source_ip,omitempty"`
	Result          string    `json:"result"`
	ErrorCode       string    `json:"error_code,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// ExchangeWrite is built inside the exchange transaction after the allocator
// index has been reserved. All secret-bearing fields are hashes or ciphertext.
type ExchangeWrite struct {
	Attempt Attempt
	Device  Device
}

// ExchangeParams describes an atomic enrollment consumption.
type ExchangeParams struct {
	EnrollmentID string
	AttemptID    string
	SecretHash   [32]byte
	Now          time.Time
	MaxInstances int
	Build        func(allocationIndex int) (ExchangeWrite, error)
	Audit        AuditEntry
}

// RateConfig is the durable limiter policy applied to non-idempotent calls.
type RateConfig struct {
	IPLimit                int
	IPWindow               time.Duration
	GlobalLimit            int
	GlobalWindow           time.Duration
	EnrollmentFailureLimit int
	EnrollmentLockout      time.Duration
}
