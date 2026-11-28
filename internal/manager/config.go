// Package manager wires the persistent control plane, relay engine and HTTP UI.
package manager

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"yunqiao/internal/tlsconfig"
)

// Config contains only non-secret runtime settings. Secret material is passed by environment.
type Config struct {
	Addr        string
	PublicURL   string
	RelayAddr   string
	DBPath      string
	DBSecret    string
	FRPSBinary  string
	WorkDir     string
	TLSCertFile string
	TLSKeyFile  string
	// TLSCAFile optionally contains the CA PEM sent to connectors. If empty,
	// TLSCertFile is used as the trust PEM (the common self-signed development case).
	TLSCAFile          string
	TLSServerName      string
	PluginAddr         string
	BindPortStart      int
	VhostPortStart     int
	AdminPortStart     int
	FrpcAdminPortStart int
	RemotePortStart    int
	RemoteRangeSize    int
	MaxInstances       int
	LongPollMaxSeconds int
	DevInsecure        bool
	SkipEngineStart    bool
}

// ApplyDefaults fills development-safe defaults without inventing credentials.
func (c *Config) ApplyDefaults() {
	if c.Addr == "" {
		c.Addr = "127.0.0.1:37000"
	}
	if c.PublicURL == "" {
		c.PublicURL = "http://" + c.Addr
	}
	if c.RelayAddr == "" {
		c.RelayAddr = "127.0.0.1"
	}
	if c.WorkDir == "" {
		c.WorkDir = filepath.Join(os.TempDir(), "yunqiao-manager")
	}
	if c.DBPath == "" {
		c.DBPath = filepath.Join(c.WorkDir, "yunqiao.db")
	}
	if c.PluginAddr == "" {
		c.PluginAddr = "127.0.0.1:37010"
	}
	if c.BindPortStart == 0 {
		c.BindPortStart = 40000
	}
	if c.VhostPortStart == 0 {
		c.VhostPortStart = 41000
	}
	if c.AdminPortStart == 0 {
		c.AdminPortStart = 43000
	}
	if c.FrpcAdminPortStart == 0 {
		c.FrpcAdminPortStart = 44000
	}
	if c.RemotePortStart == 0 {
		c.RemotePortStart = 42000
	}
	if c.RemoteRangeSize == 0 {
		c.RemoteRangeSize = 10
	}
	if c.MaxInstances == 0 {
		c.MaxInstances = 100
	}
	if c.LongPollMaxSeconds == 0 {
		c.LongPollMaxSeconds = 30
	}
}

// Validate checks security invariants before any listener or child process starts.
func (c Config) Validate() error {
	if c.DBSecret == "" || len(c.DBSecret) < 32 {
		return fmt.Errorf("DBSecret must be provided and contain at least 32 characters")
	}
	if c.DBPath == "" {
		return fmt.Errorf("DBPath is required after defaults are applied")
	}
	if _, err := url.ParseRequestURI(c.PublicURL); err != nil {
		return fmt.Errorf("invalid manager public URL: %w", err)
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("TLS certificate and key must be configured together")
	}
	if c.TLSCAFile != "" && c.TLSCertFile == "" {
		return fmt.Errorf("TLS CA requires the relay TLS certificate and key")
	}
	if c.TLSCertFile != "" {
		for _, file := range []string{c.TLSCertFile, c.TLSKeyFile} {
			if !filepath.IsAbs(file) {
				return fmt.Errorf("TLS certificate and key must use absolute paths")
			}
			info, err := os.Stat(file)
			if err != nil || info.IsDir() {
				return fmt.Errorf("TLS certificate or key is not readable")
			}
		}
		if c.TLSCAFile != "" {
			if !filepath.IsAbs(c.TLSCAFile) {
				return fmt.Errorf("TLS CA must use an absolute path")
			}
			if info, err := os.Stat(c.TLSCAFile); err != nil || info.IsDir() {
				return fmt.Errorf("TLS CA is not readable")
			}
		}
		if strings.ContainsAny(c.TLSServerName, " /\\?#@") {
			return fmt.Errorf("invalid relay TLS server name")
		}
	}
	if !c.DevInsecure {
		if err := tlsconfig.ValidateServerExposure(c.Addr, c.PublicURL, c.TLSCertFile, c.TLSKeyFile); err != nil {
			return err
		}
	}
	if c.WorkDir == "" || !filepath.IsAbs(c.WorkDir) {
		return fmt.Errorf("WorkDir must be an absolute path")
	}
	pluginHost, pluginPort, err := net.SplitHostPort(c.PluginAddr)
	if err != nil {
		return fmt.Errorf("invalid plugin address: %w", err)
	}
	pluginIP := net.ParseIP(pluginHost)
	if pluginIP == nil || !pluginIP.IsLoopback() {
		return fmt.Errorf("plugin address must use a loopback IP")
	}
	if pluginPort == "" {
		return fmt.Errorf("plugin address must include a port")
	}
	if !c.SkipEngineStart {
		if c.FRPSBinary == "" || !filepath.IsAbs(c.FRPSBinary) {
			return fmt.Errorf("FRPSBinary must be an absolute path to the verified official frps binary")
		}
		if info, err := os.Stat(c.FRPSBinary); err != nil || info.IsDir() || info.Mode()&0111 == 0 {
			return fmt.Errorf("official frps binary is missing or not executable")
		}
	}
	if strings.TrimSpace(c.RelayAddr) == "" || strings.ContainsAny(c.RelayAddr, " /\\?#@") {
		return fmt.Errorf("invalid relay address")
	}
	if net.ParseIP(c.RelayAddr) == nil && !tlsconfig.IsLoopbackURL("http://"+c.RelayAddr) && !validDNS(c.RelayAddr) {
		return fmt.Errorf("invalid relay address")
	}
	if c.LongPollMaxSeconds < 1 || c.LongPollMaxSeconds > 120 {
		return fmt.Errorf("long poll max seconds must be between 1 and 120")
	}
	if err := validatePortPools(c); err != nil {
		return err
	}
	return nil
}

func validatePortPools(c Config) error {
	if c.MaxInstances <= 0 || c.RemoteRangeSize <= 0 {
		return fmt.Errorf("instance capacity and remote range size must be positive")
	}
	pools := []struct {
		name  string
		start int
		size  int
	}{
		{"bind", c.BindPortStart, 1},
		{"vhost HTTP", c.VhostPortStart, 1},
		{"frps Admin", c.AdminPortStart, 1},
		{"frpc Admin", c.FrpcAdminPortStart, 1},
		{"remote", c.RemotePortStart, c.RemoteRangeSize},
	}
	type portRange struct{ start, end int }
	ranges := make([]portRange, len(pools))
	for index, pool := range pools {
		if pool.start < 1 || pool.start > 65535 {
			return fmt.Errorf("%s port pool start is invalid", pool.name)
		}
		end := int64(pool.start) + int64(c.MaxInstances-1)*int64(pool.size) + int64(pool.size-1)
		if end > 65535 {
			return fmt.Errorf("%s port pool exceeds 65535", pool.name)
		}
		ranges[index] = portRange{start: pool.start, end: int(end)}
	}
	for left := range pools {
		for right := left + 1; right < len(pools); right++ {
			if ranges[left].start <= ranges[right].end && ranges[right].start <= ranges[left].end {
				return fmt.Errorf("%s and %s port pools overlap", pools[left].name, pools[right].name)
			}
		}
	}
	return nil
}

func validDNS(value string) bool {
	if value == "" || len(value) > 253 || strings.Contains(value, "..") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
