package manager

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"yunqiao/internal/channels"
	"yunqiao/internal/endpoint"
	"yunqiao/internal/frp"
	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

const connectorTLSCAPath = "/var/lib/yunqiao/frpc-ca.pem"

// derivedSecret deterministically derives independent, printable credentials.
// HMAC-SHA256 provides both DBSecret keying and purpose/device domain separation.
// The result is deliberately never logged or persisted by this package.
func (s *Service) derivedSecret(purpose, deviceID string) string {
	mac := hmac.New(sha256.New, []byte(s.config.DBSecret))
	_, _ = mac.Write([]byte("yunqiao-manager\x00"))
	_, _ = mac.Write([]byte(purpose))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(deviceID))
	return hex.EncodeToString(mac.Sum(nil))
}

// BuildConfig renders and, only when its stable content changed, publishes the
// next immutable device configuration. Reusing CreatedAt and the current
// revision for comparison makes repeated reconciliation byte-for-byte stable.
func (s *Service) BuildConfig(deviceID string) (syncmodel.ConfigEnvelope, error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()

	device, exists := s.control.DeviceByID(deviceID)
	if !exists {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("device was not found")
	}
	dataToken, err := s.control.DataToken(deviceID)
	if err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("read device data credential: %w", err)
	}
	desired, err := s.channels.List(deviceID)
	if err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("list desired channels: %w", err)
	}
	ports := s.adminPorts(s.control.Devices())
	adminPort := ports[deviceID]
	if adminPort == 0 {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("no stable frpc Admin port is available")
	}

	latest, latestErr := s.channels.Latest(deviceID)
	hasLatest := latestErr == nil
	if latestErr != nil && !errors.Is(latestErr, channels.ErrNotFound) {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("load latest desired configuration: %w", latestErr)
	}
	revision := uint64(1)
	createdAt := s.now().UTC()
	var rollbackOf *uint64
	if hasLatest {
		revision = latest.Revision
		createdAt = latest.CreatedAt
		rollbackOf = latest.RollbackOf
	}

	envelope, err := s.renderConfig(device, dataToken, desired, adminPort, revision, createdAt, rollbackOf)
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	if hasLatest && envelope.ConfigHash == latest.ConfigHash {
		if device.DesiredRevision > latest.Revision {
			return syncmodel.ConfigEnvelope{}, fmt.Errorf("control desired revision is ahead of the channel store")
		}
		if device.DesiredRevision < latest.Revision {
			if err := s.control.SetDesiredRevision(deviceID, latest.Revision); err != nil {
				return syncmodel.ConfigEnvelope{}, fmt.Errorf("synchronize desired revision: %w", err)
			}
		}
		return latest, nil
	}
	if hasLatest {
		if latest.Revision == ^uint64(0) {
			return syncmodel.ConfigEnvelope{}, fmt.Errorf("device revision space is exhausted")
		}
		revision = latest.Revision + 1
		createdAt = s.now().UTC()
		rollbackOf = nil
		envelope, err = s.renderConfig(device, dataToken, desired, adminPort, revision, createdAt, rollbackOf)
		if err != nil {
			return syncmodel.ConfigEnvelope{}, err
		}
	}
	if err := s.channels.Publish(envelope); err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("publish desired configuration: %w", err)
	}
	if err := s.control.SetDesiredRevision(deviceID, envelope.Revision); err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("synchronize desired revision: %w", err)
	}
	s.notifySync()
	return envelope, nil
}

func (s *Service) renderConfig(device protocol.Device, dataToken string, desired []channels.Channel, adminPort int, revision uint64, createdAt time.Time, rollbackOf *uint64) (syncmodel.ConfigEnvelope, error) {
	tlsEnabled, tlsServerName, tlsCAPEM, err := s.tlsForConnector()
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	credentialEpoch := device.RevocationEpoch
	if credentialEpoch < 1 {
		credentialEpoch = 1
	}
	tunnels := stableTunnels(desired)
	adminPassword := s.derivedSecret("frpc-admin-v1", device.DeviceID)
	frpcAdminPort := adminPort - s.config.AdminPortStart + s.config.FrpcAdminPortStart
	if frpcAdminPort < 1 || frpcAdminPort > 65535 {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("no stable frpc Admin port is available")
	}
	vhostHTTPPort, err := s.effectiveVhostHTTPPort(device, desired, adminPort, frpcAdminPort)
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	frpcTunnels := enabledFRPCTunnels(tunnels)
	routeDomains := make(map[string]string, len(frpcTunnels))
	for index := range frpcTunnels {
		if frpcTunnels[index].Type != "http" {
			continue
		}
		routeDomain := routingCustomDomain(syncmodel.Tunnel{ChannelID: frpcTunnels[index].Name, CustomDomain: frpcTunnels[index].CustomDomain}, vhostHTTPPort)
		hostHeader, err := frp.BackendHostHeader(frpcTunnels[index].CustomDomain, routeDomain)
		if err != nil {
			return syncmodel.ConfigEnvelope{}, err
		}
		frpcTunnels[index].HostHeaderRewrite = hostHeader
		frpcTunnels[index].CustomDomain = routeDomain
		routeDomains[frpcTunnels[index].Name] = routeDomain
	}
	for index := range tunnels {
		tunnels[index].RouteDomain = routeDomains[tunnels[index].ChannelID]
	}
	candidate := frp.FRPCCandidate{
		DeviceID: device.DeviceID, RelayInstanceID: device.RelayInstance.RelayInstanceID,
		ServerAddr: s.config.RelayAddr, ServerPort: device.RelayInstance.BindPort,
		DataToken: dataToken,
		Admin: frp.AdminConfig{
			Address: "127.0.0.1", Port: frpcAdminPort,
			Username: "yunqiao", Password: adminPassword, Timeout: 3 * time.Second,
		},
		TLS: frp.FRPCTLSConfig{
			Enabled: tlsEnabled, ServerName: tlsServerName,
			CAFile: connectorTLSCAPath, UseSystemRoots: false,
		},
		Tunnels: frpcTunnels, RevocationEpoch: credentialEpoch, Revision: revision,
	}
	if !tlsEnabled {
		candidate.TLS = frp.FRPCTLSConfig{}
	}
	rendered, err := frp.RenderFRPC(candidate)
	if err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("render frpc configuration: %w", err)
	}
	envelope := syncmodel.ConfigEnvelope{
		SchemaVersion: syncmodel.SchemaVersion, DeviceID: device.DeviceID,
		Revision: revision, MinAgentVersion: requiredAgentVersion(desired),
		CreatedAt: createdAt.UTC(), RollbackOf: rollbackOf,
		ServerAddr: s.config.RelayAddr, BindPort: device.RelayInstance.BindPort,
		VhostHTTPPort: vhostHTTPPort,
		TLSEnabled:    tlsEnabled, TLSServerName: tlsServerName, TLSCAPEM: tlsCAPEM,
		TLSUseSystemRoots: false, FrpcAdminPort: frpcAdminPort,
		FrpcAdminUser: "yunqiao", FrpcAdminPassword: adminPassword,
		Tunnels: tunnels,
		DataPlane: syncmodel.DataPlane{
			RelayInstanceID: device.RelayInstance.RelayInstanceID,
			CredentialEpoch: credentialEpoch, Token: dataToken,
		},
		FrpcTOML: string(rendered.TOML),
	}
	envelope.ConfigHash, err = envelope.Hash()
	if err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("hash desired configuration: %w", err)
	}
	if err := envelope.ValidateHash(); err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("validate desired configuration: %w", err)
	}
	return envelope, nil
}

// effectiveVhostHTTPPort chooses the primary frps vhost listener. Additional
// explicit public ports are served by the manager's port router with distinct
// internal route hosts, so one device can expose multiple local services.
func (s *Service) effectiveVhostHTTPPort(device protocol.Device, desired []channels.Channel, adminPort, frpcAdminPort int) (int, error) {
	selected := device.RelayInstance.VhostHTTPPort
	explicit := make(map[int]struct{})
	for _, tunnel := range desired {
		if tunnel.Type != "http" {
			continue
		}
		entry, err := endpoint.ParseCustomDomain(tunnel.CustomDomain)
		if err != nil {
			return 0, err
		}
		if entry.Port != 0 {
			explicit[entry.Port] = struct{}{}
		}
	}
	ports := make([]int, 0, len(explicit))
	for port := range explicit {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	if len(ports) > 0 {
		selected = ports[0]
	}
	for _, port := range ports {
		if port == device.RelayInstance.BindPort || port == adminPort || port == frpcAdminPort {
			return 0, fmt.Errorf("vhost port %d conflicts with bind or Admin port", port)
		}
		if port >= device.RelayInstance.RemotePortRange.Start && port <= device.RelayInstance.RemotePortRange.End {
			return 0, fmt.Errorf("vhost port %d overlaps the remote port range", port)
		}
		for _, address := range []string{s.config.Addr, s.config.PluginAddr} {
			_, portText, err := net.SplitHostPort(address)
			if err == nil {
				managerPort, err := strconv.Atoi(portText)
				if err == nil && port == managerPort {
					return 0, fmt.Errorf("vhost port %d conflicts with the manager or plugin listener", port)
				}
			}
		}
		for _, other := range s.control.Devices() {
			if other.DeviceID == device.DeviceID {
				continue
			}
			if port == other.RelayInstance.BindPort || port == other.RelayInstance.VhostHTTPPort {
				return 0, fmt.Errorf("vhost port %d is already allocated to another device", port)
			}
		}
	}
	return selected, nil
}

// routingCustomDomain returns the frp Host for one proxy. Additional public
// ports use deterministic internal aliases so the manager's port router can
// distinguish channels even when users expose the same IP on different ports.
func routingCustomDomain(tunnel syncmodel.Tunnel, primaryPort int) string {
	entry, err := endpoint.ParseCustomDomain(tunnel.CustomDomain)
	if err != nil {
		return tunnel.CustomDomain
	}
	if entry.Port == 0 || entry.Port == primaryPort {
		return entry.Host
	}
	return "route-" + strings.ReplaceAll(tunnel.ChannelID, "_", "-") + ".yunqiao.local"
}

// tlsForConnector reads trust material without sending a manager-local CA path
// to the connector. A server certificate is accepted as PEM for self-signed
// development deployments; production can provide a separate CA certificate.
func (s *Service) tlsForConnector() (enabled bool, serverName, pem string, err error) {
	if s.config.TLSCertFile == "" {
		return false, "", "", nil
	}
	caFile := s.config.TLSCAFile
	if caFile == "" {
		caFile = s.config.TLSCertFile
	}
	encoded, err := os.ReadFile(caFile)
	if err != nil {
		return false, "", "", fmt.Errorf("read relay TLS CA: %w", err)
	}
	if len(encoded) > 1<<20 {
		return false, "", "", fmt.Errorf("relay TLS CA exceeds the size limit")
	}
	pem = string(encoded)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(encoded) {
		return false, "", "", fmt.Errorf("relay TLS CA contains no valid PEM certificate")
	}
	serverName = s.config.TLSServerName
	if serverName == "" {
		serverName = s.config.RelayAddr
	}
	return true, serverName, pem, nil
}

func requiredAgentVersion(desired []channels.Channel) string {
	for _, channel := range desired {
		if channel.Type == "tcp" {
			return syncmodel.TCPMinAgentVersion
		}
	}
	return syncmodel.MinAgentVersion
}

func stableTunnels(desired []channels.Channel) []syncmodel.Tunnel {
	ordered := append([]channels.Channel(nil), desired...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ChannelID < ordered[j].ChannelID })
	tunnels := make([]syncmodel.Tunnel, 0, len(ordered))
	for _, channel := range ordered {
		tunnels = append(tunnels, syncmodel.Tunnel{
			ChannelID: channel.ChannelID, Name: channel.Name, Type: channel.Type,
			LocalIP: channel.LocalIP, LocalPort: channel.LocalPort,
			CustomDomain: channel.CustomDomain, RemotePort: channel.RemotePort, Enabled: channel.Enabled,
		})
	}
	return tunnels
}

func enabledFRPCTunnels(tunnels []syncmodel.Tunnel) []frp.Tunnel {
	result := make([]frp.Tunnel, 0, len(tunnels))
	for _, tunnel := range tunnels {
		if !tunnel.Enabled {
			continue
		}
		remotePort := 0
		if tunnel.RemotePort != nil {
			remotePort = *tunnel.RemotePort
		}
		result = append(result, frp.Tunnel{
			Name: tunnel.ChannelID, Type: tunnel.Type, LocalIP: tunnel.LocalIP,
			LocalPort: tunnel.LocalPort, CustomDomain: tunnel.CustomDomain, RemotePort: remotePort,
		})
	}
	return result
}
