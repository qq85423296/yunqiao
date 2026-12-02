package frp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"yunqiao/internal/endpoint"
)

const (
	dataTokenEnv     = "YUNQIAO_FRP_DATA_TOKEN"
	adminPasswordEnv = "YUNQIAO_FRP_ADMIN_PASSWORD"
)

// FRPSTLSConfig enables explicit server-side data-plane TLS.
type FRPSTLSConfig struct {
	Enabled  bool
	CertFile string
	KeyFile  string
}

// PluginConfig points one frps instance at the same-host plugin server.
type PluginConfig struct {
	Address string
	Path    string
}

// FRPSConfig is the complete desired configuration for one device process.
type FRPSConfig struct {
	DeviceID          string
	RelayInstanceID   string
	DataToken         string
	BindAddr          string
	BindPort          int
	VhostHTTPPort     int
	Custom404Page     string
	RemotePortRange   PortRange
	MaxPortsPerClient int
	WorkDir           string
	Admin             AdminConfig
	Plugin            PluginConfig
	TLS               FRPSTLSConfig
	Lifecycle         Lifecycle
}

// FRPCCandidate is the manager-owned desired connector configuration.
type FRPCCandidate struct {
	DeviceID        string
	RelayInstanceID string
	ServerAddr      string
	ServerPort      int
	DataToken       string
	Admin           AdminConfig
	TLS             FRPCTLSConfig
	Tunnels         []HTTPTunnel
	RevocationEpoch uint64
	Revision        uint64
}

// FRPCTLSConfig makes server identity and trust explicit. CAFile and
// UseSystemRoots are mutually exclusive; neither disables certificate checks.
type FRPCTLSConfig struct {
	Enabled        bool
	ServerName     string
	CAFile         string
	UseSystemRoots bool
}

// Tunnel is one managed proxy. An empty Type retains the historical HTTP
// default. The on-wire name includes the protocol through CanonicalProxyNameForType.
type Tunnel struct {
	Name              string
	Type              string
	LocalIP           string
	LocalPort         int
	CustomDomain      string
	HostHeaderRewrite string
	RemotePort        int
}

// HTTPTunnel is retained as an alias for existing HTTP callers and snapshots.
type HTTPTunnel = Tunnel

// RenderedConfig has no secret in TOML. SecretJSON must be stored 0600 and
// loaded into the child environment, never into a shell command line.
type RenderedConfig struct {
	TOML       []byte
	SecretJSON []byte
	GlobalHash string
	ProxyHash  string
	ConfigHash string
}

type engineSecrets struct {
	DataToken     string `json:"data_token"`
	AdminPassword string `json:"admin_password"`
}

func CanonicalProxyName(deviceID, shortName string) string {
	return CanonicalProxyNameForType(deviceID, "http", shortName)
}

// CanonicalProxyNameForType adds a protocol segment without changing the
// historical HTTP names used by existing connector snapshots and policies.
func CanonicalProxyNameForType(deviceID, proxyType, shortName string) string {
	if proxyType == "" {
		proxyType = "http"
	}
	return deviceID + "." + proxyType + "." + shortName
}

// RenderFRPS validates and renders official v0.72.0 TOML without plaintext secrets.
func RenderFRPS(config FRPSConfig) (RenderedConfig, error) {
	if err := validateFRPS(config); err != nil {
		return RenderedConfig{}, err
	}
	bindAddr := config.BindAddr
	if bindAddr == "" {
		bindAddr = "0.0.0.0"
	}
	pluginPath := config.Plugin.Path
	if pluginPath == "" {
		pluginPath = PluginPath(config.RelayInstanceID)
	}
	quota := config.MaxPortsPerClient
	if quota == 0 {
		quota = 32
	}
	var b strings.Builder
	writeTOML := func(key, value string) { b.WriteString(key + " = " + tomlQuote(value) + "\n") }
	writeTOML("bindAddr", bindAddr)
	b.WriteString("bindPort = " + strconv.Itoa(config.BindPort) + "\n")
	b.WriteString("vhostHTTPPort = " + strconv.Itoa(config.VhostHTTPPort) + "\n")
	if config.Custom404Page != "" {
		writeTOML("custom404Page", config.Custom404Page)
	}
	b.WriteString("maxPortsPerClient = " + strconv.Itoa(quota) + "\n")
	fmt.Fprintf(&b, "allowPorts = [{ start = %d, end = %d }]\n", config.RemotePortRange.Start, config.RemotePortRange.End)
	writeTOML("auth.method", "token")
	writeTOML("auth.token", "{{ .Envs."+dataTokenEnv+" }}")
	writeTOML("webServer.addr", "127.0.0.1")
	b.WriteString("webServer.port = " + strconv.Itoa(config.Admin.Port) + "\n")
	writeTOML("webServer.user", config.Admin.Username)
	writeTOML("webServer.password", "{{ .Envs."+adminPasswordEnv+" }}")
	b.WriteString("webServer.pprofEnable = false\n")
	fmt.Fprintf(&b, "transport.tls.force = %t\n", config.TLS.Enabled)
	if config.TLS.Enabled {
		writeTOML("transport.tls.certFile", config.TLS.CertFile)
		writeTOML("transport.tls.keyFile", config.TLS.KeyFile)
	}
	writeTOML("log.to", "console")
	writeTOML("log.level", "info")
	b.WriteString("log.disablePrintColor = true\n")
	b.WriteString("\n[[httpPlugins]]\n")
	writeTOML("addr", config.Plugin.Address)
	writeTOML("path", pluginPath)
	b.WriteString("ops = [\"Login\", \"NewProxy\", \"CloseProxy\", \"Ping\", \"NewWorkConn\", \"NewUserConn\"]\n")
	secretJSON, err := json.Marshal(engineSecrets{DataToken: config.DataToken, AdminPassword: config.Admin.Password})
	if err != nil {
		return RenderedConfig{}, err
	}
	secretJSON = append(secretJSON, '\n')
	result := []byte(b.String())
	return RenderedConfig{
		TOML:       result,
		SecretJSON: secretJSON,
		GlobalHash: hashBytes(result, secretJSON),
		ConfigHash: hashBytes(result, secretJSON),
	}, nil
}

func validateFRPS(config FRPSConfig) error {
	if err := validateID(config.DeviceID, "device ID"); err != nil {
		return err
	}
	if err := validateID(config.RelayInstanceID, "relay instance ID"); err != nil {
		return err
	}
	if err := validateSecret(config.DataToken, "data token"); err != nil {
		return err
	}
	if config.BindAddr != "" && net.ParseIP(config.BindAddr) == nil {
		return fmt.Errorf("frps bind address must be an IP address")
	}
	for name, port := range map[string]int{"bind": config.BindPort, "vhost HTTP": config.VhostHTTPPort, "Admin": config.Admin.Port} {
		if err := validatePort(port); err != nil {
			return fmt.Errorf("%s port: %w", name, err)
		}
	}
	if config.BindPort == config.VhostHTTPPort || config.BindPort == config.Admin.Port || config.VhostHTTPPort == config.Admin.Port {
		return fmt.Errorf("frps bind, vhost HTTP and Admin ports must be distinct")
	}
	if config.RemotePortRange.Contains(config.BindPort) || config.RemotePortRange.Contains(config.VhostHTTPPort) || config.RemotePortRange.Contains(config.Admin.Port) {
		return fmt.Errorf("remote port range overlaps an frps fixed listener")
	}
	if err := config.RemotePortRange.Validate(); err != nil {
		return err
	}
	if config.MaxPortsPerClient < 0 || config.MaxPortsPerClient > 10000 {
		return fmt.Errorf("max ports per client is invalid")
	}
	if err := validateAbsolutePath(config.WorkDir, "frps work directory"); err != nil {
		return err
	}
	if config.Custom404Page != "" {
		if !filepath.IsAbs(config.Custom404Page) {
			return fmt.Errorf("custom404Page must be an absolute path")
		}
		info, err := os.Stat(config.Custom404Page)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64*1024 {
			return fmt.Errorf("custom404Page must be a regular HTML file of at most 64 KiB")
		}
	}
	if err := validateAdmin(config.Admin); err != nil {
		return err
	}
	if config.Admin.Address != "" && config.Admin.Address != "127.0.0.1" {
		return fmt.Errorf("frps Admin must use 127.0.0.1")
	}
	if err := validatePluginAddress(config.Plugin.Address); err != nil {
		return err
	}
	pluginPath := config.Plugin.Path
	if pluginPath == "" {
		pluginPath = PluginPath(config.RelayInstanceID)
	}
	if pluginPath != PluginPath(config.RelayInstanceID) {
		return fmt.Errorf("plugin path must be the canonical per-relay path")
	}
	if config.Lifecycle.DesiredState != "active" || config.Lifecycle.StartDisabled {
		return ErrStartDisabled
	}
	if config.TLS.Enabled {
		if err := validateAbsolutePath(config.TLS.CertFile, "frps TLS certificate"); err != nil {
			return err
		}
		if err := validateAbsolutePath(config.TLS.KeyFile, "frps TLS key"); err != nil {
			return err
		}
	}
	return nil
}

// RenderFRPC renders official TOML and separate global/proxy change hashes.
func RenderFRPC(candidate FRPCCandidate) (RenderedConfig, error) {
	if err := validateFRPC(candidate); err != nil {
		return RenderedConfig{}, err
	}
	var global strings.Builder
	writeTOML := func(key, value string) { global.WriteString(key + " = " + tomlQuote(value) + "\n") }
	writeTOML("serverAddr", candidate.ServerAddr)
	global.WriteString("serverPort = " + strconv.Itoa(candidate.ServerPort) + "\n")
	writeTOML("user", DeviceUser(candidate.DeviceID, candidate.RelayInstanceID, candidate.RevocationEpoch))
	writeTOML("auth.method", "token")
	writeTOML("auth.token", "{{ .Envs."+dataTokenEnv+" }}")
	global.WriteString("loginFailExit = false\n")
	writeTOML("webServer.addr", "127.0.0.1")
	global.WriteString("webServer.port = " + strconv.Itoa(candidate.Admin.Port) + "\n")
	writeTOML("webServer.user", candidate.Admin.Username)
	writeTOML("webServer.password", "{{ .Envs."+adminPasswordEnv+" }}")
	global.WriteString("webServer.pprofEnable = false\n")
	fmt.Fprintf(&global, "transport.tls.enable = %t\n", candidate.TLS.Enabled)
	if candidate.TLS.Enabled {
		writeTOML("transport.tls.serverName", candidate.TLS.ServerName)
		if candidate.TLS.CAFile != "" {
			writeTOML("transport.tls.trustedCaFile", candidate.TLS.CAFile)
		}
	}
	writeTOML("log.to", "console")
	writeTOML("log.level", "info")
	global.WriteString("log.disablePrintColor = true\n")
	secretJSON, err := json.Marshal(engineSecrets{DataToken: candidate.DataToken, AdminPassword: candidate.Admin.Password})
	if err != nil {
		return RenderedConfig{}, err
	}
	secretJSON = append(secretJSON, '\n')
	var proxies strings.Builder
	tunnels := append([]Tunnel(nil), candidate.Tunnels...)
	sort.Slice(tunnels, func(i, j int) bool { return tunnels[i].Name < tunnels[j].Name })
	for _, tunnel := range tunnels {
		proxyType := tunnel.Type
		if proxyType == "" {
			proxyType = "http"
		}
		proxies.WriteString("\n[[proxies]]\n")
		proxies.WriteString("name = " + tomlQuote(CanonicalProxyNameForType(candidate.DeviceID, proxyType, tunnel.Name)) + "\n")
		proxies.WriteString("type = " + tomlQuote(proxyType) + "\n")
		proxies.WriteString("localIP = " + tomlQuote(tunnel.LocalIP) + "\n")
		proxies.WriteString("localPort = " + strconv.Itoa(tunnel.LocalPort) + "\n")
		if proxyType == "http" {
			domain, _ := normalizeDomain(tunnel.CustomDomain)
			proxies.WriteString("customDomains = [" + tomlQuote(domain) + "]\n")
			if tunnel.HostHeaderRewrite != "" {
				proxies.WriteString("hostHeaderRewrite = " + tomlQuote(tunnel.HostHeaderRewrite) + "\n")
			}
		} else {
			proxies.WriteString("remotePort = " + strconv.Itoa(tunnel.RemotePort) + "\n")
		}
	}
	combined := append([]byte(global.String()), []byte(proxies.String())...)
	return RenderedConfig{
		TOML:       combined,
		SecretJSON: secretJSON,
		GlobalHash: hashBytes([]byte(global.String()), secretJSON),
		ProxyHash:  hashBytes([]byte(proxies.String())),
		ConfigHash: hashBytes(combined, secretJSON),
	}, nil
}

func validateFRPC(candidate FRPCCandidate) error {
	if err := validateID(candidate.DeviceID, "device ID"); err != nil {
		return err
	}
	if err := validateID(candidate.RelayInstanceID, "relay instance ID"); err != nil {
		return err
	}
	if err := validatePrintable(candidate.ServerAddr, "frpc server address", 253); err != nil {
		return err
	}
	if strings.ContainsAny(candidate.ServerAddr, "/@") {
		return fmt.Errorf("frpc server address is invalid")
	}
	if err := validatePort(candidate.ServerPort); err != nil {
		return err
	}
	if err := validateSecret(candidate.DataToken, "data token"); err != nil {
		return err
	}
	if err := validateAdmin(candidate.Admin); err != nil {
		return err
	}
	if candidate.Admin.Address != "" && candidate.Admin.Address != "127.0.0.1" {
		return fmt.Errorf("frpc Admin must use 127.0.0.1")
	}
	if candidate.TLS.Enabled {
		if err := validatePrintable(candidate.TLS.ServerName, "TLS server name", 253); err != nil {
			return err
		}
		if (candidate.TLS.CAFile == "") != candidate.TLS.UseSystemRoots {
			return fmt.Errorf("TLS requires exactly one of CAFile or UseSystemRoots")
		}
		if candidate.TLS.CAFile != "" {
			if err := validateAbsolutePath(candidate.TLS.CAFile, "frpc TLS CA file"); err != nil {
				return err
			}
		}
	} else if candidate.TLS.ServerName != "" || candidate.TLS.CAFile != "" || candidate.TLS.UseSystemRoots {
		return fmt.Errorf("disabled TLS must not carry ambiguous trust settings")
	}
	names := make(map[string]struct{}, len(candidate.Tunnels))
	domains := make(map[string]struct{}, len(candidate.Tunnels))
	remotePorts := make(map[int]struct{}, len(candidate.Tunnels))
	for _, tunnel := range candidate.Tunnels {
		if err := validateID(tunnel.Name, "tunnel name"); err != nil {
			return err
		}
		if net.ParseIP(tunnel.LocalIP) == nil {
			return fmt.Errorf("tunnel local IP must be an IP address")
		}
		if err := validatePort(tunnel.LocalPort); err != nil {
			return err
		}
		proxyType := tunnel.Type
		if proxyType == "" {
			proxyType = "http"
		}
		if _, exists := names[tunnel.Name]; exists {
			return fmt.Errorf("duplicate tunnel name %q", tunnel.Name)
		}
		names[tunnel.Name] = struct{}{}
		switch proxyType {
		case "http":
			if tunnel.RemotePort != 0 {
				return fmt.Errorf("HTTP tunnel %q must not carry a remote port", tunnel.Name)
			}
			domain, err := normalizeDomain(tunnel.CustomDomain)
			if err != nil {
				return err
			}
			if tunnel.HostHeaderRewrite != "" {
				if _, err := endpoint.ParseCustomDomain(tunnel.HostHeaderRewrite); err != nil {
					return fmt.Errorf("HTTP tunnel %q has an invalid Host rewrite: %w", tunnel.Name, err)
				}
			}
			if _, exists := domains[domain]; exists {
				return fmt.Errorf("duplicate custom domain %q", domain)
			}
			domains[domain] = struct{}{}
		case "tcp":
			if tunnel.CustomDomain != "" || tunnel.HostHeaderRewrite != "" {
				return fmt.Errorf("TCP tunnel %q must not carry HTTP routing fields", tunnel.Name)
			}
			if err := validatePort(tunnel.RemotePort); err != nil {
				return fmt.Errorf("TCP tunnel remote port: %w", err)
			}
			if _, exists := remotePorts[tunnel.RemotePort]; exists {
				return fmt.Errorf("duplicate TCP remote port %d", tunnel.RemotePort)
			}
			remotePorts[tunnel.RemotePort] = struct{}{}
		default:
			return fmt.Errorf("unsupported tunnel type %q", proxyType)
		}
	}
	return nil
}

func tomlQuote(value string) string {
	// All callers validate against control characters. Escape the two TOML basic
	// string metacharacters explicitly instead of relying on Go-only \x escapes.
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(value) + "\""
}

func hashBytes(parts ...[]byte) string {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func decodeSecrets(data []byte) (engineSecrets, error) {
	var secrets engineSecrets
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&secrets); err != nil {
		return engineSecrets{}, fmt.Errorf("decode frp secret file: %w", err)
	}
	if err := validateSecret(secrets.DataToken, "data token"); err != nil {
		return engineSecrets{}, err
	}
	if err := validateSecret(secrets.AdminPassword, "Admin password"); err != nil {
		return engineSecrets{}, err
	}
	return secrets, nil
}

func engineEnvironment(secrets engineSecrets) []string {
	environment := make([]string, 0, len(os.Environ())+2)
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, dataTokenEnv+"=") || strings.HasPrefix(value, adminPasswordEnv+"=") {
			continue
		}
		environment = append(environment, value)
	}
	return append(environment, dataTokenEnv+"="+secrets.DataToken, adminPasswordEnv+"="+secrets.AdminPassword)
}

func verifyConfig(ctx context.Context, binaryPath, configPath string, secrets engineSecrets, timeout time.Duration) error {
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	verifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(verifyCtx, binaryPath, "verify", "--strict-config=true", "-c", configPath)
	command.Env = engineEnvironment(secrets)
	output, err := command.CombinedOutput()
	if verifyCtx.Err() != nil {
		return fmt.Errorf("frp config verify timed out: %w", verifyCtx.Err())
	}
	if err != nil {
		return fmt.Errorf("official frp config verify failed: %w: %s", err, redact(strings.TrimSpace(string(output)), secrets.DataToken, secrets.AdminPassword))
	}
	return nil
}

func writeFileAtomic(filename string, data []byte, mode os.FileMode) (returnErr error) {
	directory := filepath.Dir(filename)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".yunqiao-write-")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		file.Close()
		if returnErr != nil {
			_ = os.Remove(temporary)
		}
	}()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, filename); err != nil {
		return err
	}
	if err := os.Chmod(filename, mode); err != nil {
		return err
	}
	return nil
}
