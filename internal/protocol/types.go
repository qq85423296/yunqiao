// Package protocol defines the wire contracts shared by the manager and connector.
package protocol

import "time"

// DeviceMetadata identifies the connector host without containing credentials.
type DeviceMetadata struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
}

// Enrollment is the one-time pairing material returned to an administrator.
type Enrollment struct {
	EnrollmentID string    `json:"enrollment_id"`
	Secret       string    `json:"secret"`
	ManagerURL   string    `json:"manager_url,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// ExchangeRequest consumes one enrollment. AttemptID makes retries idempotent.
type ExchangeRequest struct {
	EnrollmentID string         `json:"enrollment_id"`
	Secret       string         `json:"secret"`
	AttemptID    string         `json:"attempt_id"`
	Device       DeviceMetadata `json:"device"`
}

// PortRange is an inclusive range of remote ports assigned to one relay.
type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// RelayInstance describes desired allocation only; it does not assert a process is running.
type RelayInstance struct {
	RelayInstanceID string    `json:"relay_instance_id"`
	BindPort        int       `json:"bind_port"`
	VhostHTTPPort   int       `json:"vhost_http_port"`
	RemotePortRange PortRange `json:"remote_port_range"`
	DesiredState    string    `json:"desired_state"`
	EngineState     string    `json:"engine_state"`
}

// ExchangeResponse is returned only to the pairing connector, never by the device list API.
type ExchangeResponse struct {
	DeviceID         string        `json:"device_id"`
	ControlToken     string        `json:"control_token"`
	DataToken        string        `json:"data_token"`
	RelayInstance    RelayInstance `json:"relay_instance"`
	DesiredRevision  uint64        `json:"desired_revision"`
	ObservedRevision uint64        `json:"observed_revision"`
	ManagerURL       string        `json:"manager_url,omitempty"`
}

// Device is the credential-free administrator view of a paired device.
type Device struct {
	DeviceID             string        `json:"device_id"`
	Name                 string        `json:"name"`
	Platform             string        `json:"platform"`
	Arch                 string        `json:"arch"`
	CreatedAt            time.Time     `json:"created_at"`
	RelayInstance        RelayInstance `json:"relay_instance"`
	Status               string        `json:"status"`
	StartDisabled        bool          `json:"start_disabled"`
	RevocationEpoch      uint64        `json:"revocation_epoch"`
	DesiredRevision      uint64        `json:"desired_revision"`
	ObservedRevision     uint64        `json:"observed_revision"`
	LastError            string        `json:"last_error"`
	LocalCleanup         string        `json:"local_cleanup"`
	DataPlaneState       string        `json:"data_plane_state"`
	ControlRevoked       bool          `json:"control_revoked"`
	ExternalAccess       string        `json:"external_access"`
	AgentVersion         string        `json:"agent_version,omitempty"`
	Capabilities         []string      `json:"capabilities,omitempty"`
	ServiceState         string        `json:"service_state,omitempty"`
	NetworkPhase         string        `json:"network_phase,omitempty"`
	PlatformCapabilities []string      `json:"platform_capabilities,omitempty"`
	ManagementState      string        `json:"management_state,omitempty"`
	LastManagementAt     time.Time     `json:"last_management_at,omitempty"`
}

// DeviceList is returned by the administrator device list endpoint.
type DeviceList struct {
	Devices []Device `json:"devices"`
}

// ErrorBody is the stable structure used for all HTTP API errors.
type ErrorBody struct {
	Error APIError `json:"error"`
}

// APIError contains a machine-readable code and a safe human-readable message.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
