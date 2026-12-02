// Package syncmodel defines the versioned configuration and evidence exchanged
// between the manager and a connector. It contains no transport or storage logic.
package syncmodel

import "time"

const (
	SchemaVersion      = 1
	MinAgentVersion    = "0.1.0"
	TCPMinAgentVersion = "0.3.0"
)

// Tunnel is the manager-owned desired proxy. HTTP remains the default for old
// envelopes; TCP carries an explicit remote port and no HTTP routing domain.
type Tunnel struct {
	ChannelID    string `json:"channel_id"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	LocalIP      string `json:"local_ip"`
	LocalPort    int    `json:"local_port"`
	CustomDomain string `json:"custom_domain"`
	RemotePort   *int   `json:"remote_port,omitempty"`
	RouteDomain  string `json:"route_domain,omitempty"`
	Enabled      bool   `json:"enabled"`
}

// DataPlane contains the secret needed by frpc. It is never included in status reports.
type DataPlane struct {
	RelayInstanceID string `json:"relay_instance_id"`
	CredentialEpoch uint64 `json:"credential_epoch"`
	Token           string `json:"token"`
}

// ConfigEnvelope is the immutable desired configuration at one device revision.
type ConfigEnvelope struct {
	SchemaVersion     int       `json:"schema_version"`
	DeviceID          string    `json:"device_id"`
	Revision          uint64    `json:"revision"`
	ConfigHash        string    `json:"config_hash"`
	MinAgentVersion   string    `json:"min_agent_version"`
	CreatedAt         time.Time `json:"created_at"`
	RollbackOf        *uint64   `json:"rollback_of"`
	ServerAddr        string    `json:"server_addr"`
	BindPort          int       `json:"bind_port"`
	VhostHTTPPort     int       `json:"vhost_http_port"`
	TLSCAFile         string    `json:"tls_ca_file,omitempty"`
	TLSServerName     string    `json:"tls_server_name,omitempty"`
	TLSEnabled        bool      `json:"tls_enabled"`
	TLSUseSystemRoots bool      `json:"tls_use_system_roots"`
	TLSCAPEM          string    `json:"tls_ca_pem,omitempty"`
	FrpcAdminPort     int       `json:"frpc_admin_port"`
	FrpcAdminUser     string    `json:"frpc_admin_user"`
	FrpcAdminPassword string    `json:"frpc_admin_password"`
	Tunnels           []Tunnel  `json:"tunnels"`
	DataPlane         DataPlane `json:"data_plane"`
	FrpcTOML          string    `json:"frpc_toml,omitempty"`
}

// ApplyReport is the connector's observed state, never an echo of secret configuration.
type ApplyReport struct {
	DeviceID             string    `json:"device_id"`
	DesiredRevision      uint64    `json:"desired_revision"`
	ObservedRevision     uint64    `json:"observed_revision"`
	EffectiveHash        string    `json:"effective_hash"`
	AttemptID            string    `json:"attempt_id"`
	ReportSeq            uint64    `json:"report_seq"`
	AgentBootID          string    `json:"agent_boot_id"`
	FrpcBootID           string    `json:"frpc_boot_id"`
	ApplyState           string    `json:"apply_state"`
	LastErrorCode        string    `json:"last_error_code,omitempty"`
	LastError            string    `json:"last_error,omitempty"`
	AgentVersion         string    `json:"agent_version"`
	Capabilities         []string  `json:"capabilities,omitempty"`
	ServiceState         string    `json:"service_state,omitempty"`
	PlatformCapabilities []string  `json:"platform_capabilities,omitempty"`
	NetworkPhase         string    `json:"network_phase,omitempty"`
	ReportedAt           time.Time `json:"reported_at"`
	LocalChecks          []Check   `json:"local_checks,omitempty"`
}

// Check is one observed diagnostic fragment with its independent source.
type Check struct {
	Stage      int               `json:"stage"`
	Observer   string            `json:"observer"`
	Source     string            `json:"source"`
	ObservedAt time.Time         `json:"observed_at"`
	Status     string            `json:"status"`
	Evidence   map[string]string `json:"evidence,omitempty"`
	ErrorCode  string            `json:"error_code,omitempty"`
	NextAction string            `json:"next_action,omitempty"`
}

// DiagnosticTask is leased to a connector for local stages of a path check.
type DiagnosticTask struct {
	TaskID         string    `json:"task_id"`
	Type           string    `json:"type"`
	DeviceID       string    `json:"device_id"`
	ChannelID      string    `json:"channel_id"`
	Attempt        int       `json:"attempt"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	CreatedAt      time.Time `json:"created_at"`
}

// DiagnosticResult is uploaded once per task/observer/stage.
type DiagnosticResult struct {
	TaskID    string  `json:"task_id"`
	ChannelID string  `json:"channel_id"`
	Checks    []Check `json:"checks"`
	Late      bool    `json:"late"`
}
