// Package frp adapts the official frp v0.72.0 binaries without importing or
// forking frp. All engine interaction is through processes, TOML, Admin HTTP,
// and the official server plugin HTTP protocol.
package frp

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"yunqiao/internal/endpoint"
)

const (
	// EngineVersion is the only official frp version accepted by this package.
	EngineVersion        = "0.72.0"
	EngineVersionTag     = "v0.72.0"
	OfficialSourceCommit = "bafec21abce5f91ae4a05b4bd19c55543c263128"
)

// PortRange is inclusive.
type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// AdminConfig configures a loopback-only frp Admin API. Timeout bounds each
// request, including reading its response body.
type AdminConfig struct {
	Address  string        `json:"address"`
	Port     int           `json:"port"`
	Username string        `json:"username"`
	Password string        `json:"password"`
	Timeout  time.Duration `json:"-"`
}

// Lifecycle is deliberately explicit. Start accepts only DesiredState=active,
// StartDisabled=false; no missing lifecycle value is interpreted as active.
type Lifecycle struct {
	DesiredState    string `json:"desired_state"`
	StartDisabled   bool   `json:"start_disabled"`
	RevocationEpoch uint64 `json:"revocation_epoch"`
}

// InstanceState is observed process/Admin state, not public reachability.
type InstanceState string

const (
	StateNotStarted = "not_started"
	StateStarting   = "starting"
	StateRunning    = "running"
	StateDegraded   = "degraded"
	StateStopped    = "stopped"
	StateFailed     = "failed"
)

var (
	ErrStartDisabled    = errors.New("frp instance start is disabled or not active")
	ErrInstanceExists   = errors.New("frp instance already exists with a different configuration")
	ErrInstanceNotFound = errors.New("frp instance not found")
	ErrIdentityChanged  = errors.New("refusing to apply a different device or relay identity to the same Applier")
)

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return nil
}

func (r PortRange) Validate() error {
	if err := validatePort(r.Start); err != nil {
		return fmt.Errorf("remote port range start: %w", err)
	}
	if err := validatePort(r.End); err != nil {
		return fmt.Errorf("remote port range end: %w", err)
	}
	if r.End < r.Start {
		return fmt.Errorf("remote port range end must not be below start")
	}
	return nil
}

func (r PortRange) Contains(port int) bool { return port >= r.Start && port <= r.End }

func validateID(value, field string) error {
	if value == "" || len(value) > 128 {
		return fmt.Errorf("%s must contain 1 to 128 characters", field)
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("%s contains an unsupported character", field)
	}
	return nil
}

func validateSecret(value, field string) error {
	if strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > 4096 || !utf8.ValidString(value) {
		return fmt.Errorf("%s must be non-blank valid UTF-8 of at most 4096 characters", field)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func validatePrintable(value, field string, maximum int) error {
	if value == "" || utf8.RuneCountInString(value) > maximum || !utf8.ValidString(value) {
		return fmt.Errorf("%s has an invalid length or encoding", field)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func validateAdmin(config AdminConfig) error {
	address := config.Address
	if address == "" {
		address = "127.0.0.1"
	}
	if !isLoopbackHost(address) {
		return fmt.Errorf("Admin address must be a loopback IP")
	}
	if err := validatePort(config.Port); err != nil {
		return fmt.Errorf("Admin port: %w", err)
	}
	if err := validatePrintable(config.Username, "Admin username", 256); err != nil {
		return err
	}
	if err := validateSecret(config.Password, "Admin password"); err != nil {
		return err
	}
	if config.Timeout < 0 {
		return fmt.Errorf("Admin timeout must not be negative")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func loopbackAddress(config AdminConfig) string {
	address := config.Address
	if address == "" {
		address = "127.0.0.1"
	}
	return net.JoinHostPort(address, strconv.Itoa(config.Port))
}

func validatePluginAddress(address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || !isLoopbackHost(host) {
		return fmt.Errorf("plugin address must be a loopback host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return fmt.Errorf("plugin port is invalid")
	}
	return validatePort(port)
}

func normalizeDomain(value string) (string, error) {
	parsed, err := endpoint.ParseCustomDomain(value)
	if err != nil {
		return "", err
	}
	return parsed.Host, nil
}

// BackendHostHeader restores the configured public authority only when an
// additional-port route alias replaced it for frps vhost selection.
func BackendHostHeader(publicDomain, routeDomain string) (string, error) {
	publicEntry, err := endpoint.ParseCustomDomain(publicDomain)
	if err != nil {
		return "", err
	}
	if routeDomain == "" {
		return "", nil
	}
	routeEntry, err := endpoint.ParseCustomDomain(routeDomain)
	if err != nil {
		return "", err
	}
	if routeEntry.Host == publicEntry.Host {
		return "", nil
	}
	return publicEntry.Canonical, nil
}

func validateAbsolutePath(path, field string) error {
	if path == "" || !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("%s must be an absolute path", field)
	}
	return nil
}

func fingerprint(secret string) string {
	digest := sha256.Sum256([]byte(secret))
	return "sha256:" + hex.EncodeToString(digest[:])
}

// DeviceUser carries the exact device, relay and revocation epoch through the
// official top-level frpc user field. The plugin compares the whole value; it
// does not treat a self-asserted device ID as independent authentication.
func DeviceUser(deviceID, relayInstanceID string, revocationEpoch uint64) string {
	return deviceID + "@" + relayInstanceID + "@" + strconv.FormatUint(revocationEpoch, 10)
}

// WireProxyName is the actual name after official frp applies its user namespace.
func WireProxyName(deviceID, relayInstanceID string, revocationEpoch uint64, canonicalProxyName string) string {
	return DeviceUser(deviceID, relayInstanceID, revocationEpoch) + "." + canonicalProxyName
}

// PluginPath binds a callback to one per-device frps instance.
func PluginPath(relayInstanceID string) string {
	return "/yunqiao/frps/" + url.PathEscape(relayInstanceID)
}

func redact(text string, secrets ...string) string {
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
	}
	if len(text) > 8192 {
		text = text[:8192] + "…"
	}
	return text
}
