package syncmodel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"yunqiao/internal/endpoint"
)

// Hash returns the SHA-256 of the complete canonical envelope, including the
// managed model, TOML and data-plane metadata. ConfigHash itself is excluded.
func (c ConfigEnvelope) Hash() (string, error) {
	copy := c
	copy.ConfigHash = ""
	encoded, err := json.Marshal(copy)
	if err != nil {
		return "", fmt.Errorf("encode config envelope: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// Validate checks the envelope before any secret configuration is written.
func (c ConfigEnvelope) Validate() error {
	if c.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema version %d", c.SchemaVersion)
	}
	if c.DeviceID == "" || c.Revision == 0 || c.MinAgentVersion == "" {
		return fmt.Errorf("device, revision and minimum agent version are required")
	}
	if net.ParseIP(c.ServerAddr) == nil && !validHost(c.ServerAddr) {
		return fmt.Errorf("invalid relay server address")
	}
	if !validPort(c.BindPort) || !validPort(c.VhostHTTPPort) || c.BindPort == c.VhostHTTPPort {
		return fmt.Errorf("invalid relay listener ports")
	}
	if c.FrpcAdminPort != 0 {
		if !validPort(c.FrpcAdminPort) || c.FrpcAdminUser == "" || len(c.FrpcAdminPassword) < 32 {
			return fmt.Errorf("invalid frpc Admin credentials")
		}
	}
	if c.TLSEnabled && !c.TLSUseSystemRoots && c.TLSCAPEM == "" && c.TLSCAFile == "" {
		return fmt.Errorf("TLS requires a CA file or CA PEM content")
	}
	if c.DataPlane.RelayInstanceID == "" || c.DataPlane.CredentialEpoch == 0 || len(c.DataPlane.Token) != 64 {
		return fmt.Errorf("invalid data-plane credential metadata")
	}
	seenDomains := make(map[string]struct{}, len(c.Tunnels))
	seenRouteDomains := make(map[string]struct{}, len(c.Tunnels))
	seenNames := make(map[string]struct{}, len(c.Tunnels))
	seenRemotePorts := make(map[int]struct{}, len(c.Tunnels))
	for _, tunnel := range c.Tunnels {
		if tunnel.ChannelID == "" || strings.TrimSpace(tunnel.Name) == "" {
			return fmt.Errorf("tunnel ID and name are required")
		}
		if net.ParseIP(tunnel.LocalIP) == nil || !validPort(tunnel.LocalPort) {
			return fmt.Errorf("invalid local target for tunnel %s", tunnel.Name)
		}
		if _, exists := seenNames[tunnel.Name]; exists {
			return fmt.Errorf("duplicate tunnel name %s", tunnel.Name)
		}
		seenNames[tunnel.Name] = struct{}{}
		switch tunnel.Type {
		case "http":
			if tunnel.RemotePort != nil {
				return fmt.Errorf("HTTP tunnel %s must not carry a remote port", tunnel.Name)
			}
			if _, err := endpoint.ParseCustomDomain(tunnel.CustomDomain); err != nil {
				return fmt.Errorf("invalid custom domain for tunnel %s", tunnel.Name)
			}
			if tunnel.RouteDomain != "" {
				if _, err := endpoint.ParseCustomDomain(tunnel.RouteDomain); err != nil {
					return fmt.Errorf("invalid route domain for tunnel %s", tunnel.Name)
				}
				if _, exists := seenRouteDomains[tunnel.RouteDomain]; exists {
					return fmt.Errorf("duplicate route domain %s", tunnel.RouteDomain)
				}
				seenRouteDomains[tunnel.RouteDomain] = struct{}{}
			}
			if _, exists := seenDomains[tunnel.CustomDomain]; exists {
				return fmt.Errorf("duplicate custom domain %s", tunnel.CustomDomain)
			}
			seenDomains[tunnel.CustomDomain] = struct{}{}
		case "tcp":
			if tunnel.RemotePort == nil || !validPort(*tunnel.RemotePort) {
				return fmt.Errorf("TCP tunnel %s requires a valid remote port", tunnel.Name)
			}
			if tunnel.CustomDomain != "" || tunnel.RouteDomain != "" {
				return fmt.Errorf("TCP tunnel %s must not carry an HTTP domain", tunnel.Name)
			}
			if _, exists := seenRemotePorts[*tunnel.RemotePort]; exists {
				return fmt.Errorf("duplicate TCP remote port %d", *tunnel.RemotePort)
			}
			seenRemotePorts[*tunnel.RemotePort] = struct{}{}
		default:
			return fmt.Errorf("unsupported channel type %q", tunnel.Type)
		}
	}
	return nil
}

// ValidateHash checks both the model and the immutable envelope hash.
func (c ConfigEnvelope) ValidateHash() error {
	if err := c.Validate(); err != nil {
		return err
	}
	hash, err := c.Hash()
	if err != nil {
		return err
	}
	if c.ConfigHash == "" || c.ConfigHash != hash {
		return fmt.Errorf("configuration hash mismatch")
	}
	return nil
}

// AgentCompatible reports whether agentVersion meets the required semantic version.
func AgentCompatible(agentVersion, required string) bool {
	agent := versionParts(agentVersion)
	minimum := versionParts(required)
	for i := 0; i < 3; i++ {
		if agent[i] > minimum[i] {
			return true
		}
		if agent[i] < minimum[i] {
			return false
		}
	}
	return true
}

func versionParts(value string) [3]int {
	var result [3]int
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	parts := strings.Split(value, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		number, _ := strconv.Atoi(strings.Split(parts[i], "-")[0])
		result[i] = number
	}
	return result
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

func validHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, " /\\?#@")
}
