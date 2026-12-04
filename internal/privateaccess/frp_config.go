package privateaccess

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const PrivatePurpose = "private-access"
const privateTokenEnv = "YUNQIAO_PRIVATE_TOKEN"
const privatePluginEnv = "YUNQIAO_PRIVATE_PLUGIN"
const privateAdminEnv = "YUNQIAO_PRIVATE_ADMIN"
const privateCredentialEnv = "YUNQIAO_PRIVATE_CREDENTIAL"
const privateGrantEnv = "YUNQIAO_PRIVATE_GRANT_SECRET"

// PrivateSecret is resolved by the caller from an independent private vault.
// References, not plaintext, belong in persistent desired-state records.
type PrivateSecret struct {
	Ref   string
	Value string `json:"-"`
}

func (PrivateSecret) String() string     { return "[private secret]" }
func (s PrivateSecret) GoString() string { return s.String() }

// NewPrivateSecret creates 256 random bits; it does not persist the result.
func NewPrivateSecret(ref string) (PrivateSecret, error) {
	if ref == "" {
		return PrivateSecret{}, errors.New("private secret reference required")
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return PrivateSecret{}, errors.New("private randomness unavailable")
	}
	return PrivateSecret{Ref: ref, Value: hex.EncodeToString(b[:])}, nil
}
func validPrivateSecret(s PrivateSecret) bool {
	b, err := hex.DecodeString(s.Value)
	return s.Ref != "" && err == nil && len(b) == 32
}
func privateID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func privatePort(p int) bool             { return p >= 1 && p <= 65535 }
func loopback(s string) bool             { ip := net.ParseIP(s); return ip != nil && ip.IsLoopback() }
func ProviderUser(device string) string  { return "provider_" + device }
func VisitorUser(client string) string   { return "visitor_" + client }
func GrantProxyName(grant string) string { return "grant_" + grant + "_s" }

func privateBindAddress(value string) bool {
	ip := net.ParseIP(value)
	return ip != nil && (ip.IsUnspecified() || ip.IsLoopback() || ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast())
}

func privateClientEndpoint(value string) bool {
	ip := net.ParseIP(value)
	if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	return ip.IsLoopback() || ip.IsGlobalUnicast()
}

func privateSafeText(value string, maximum int) bool {
	if value == "" || utf8.RuneCountInString(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func privateTLSPath(value string) bool {
	return privateSafeText(value, 4096) && filepath.IsAbs(value) && !strings.ContainsAny(value, "\"'")
}

// PrivateFRPSTLSConfig enables explicit server-side data-plane TLS. The key is
// referenced by path; its contents never enter the rendered configuration.
type PrivateFRPSTLSConfig struct {
	Enabled  bool
	CertFile string
	KeyFile  string
}

func validatePrivateFRPSTLS(c PrivateFRPSTLSConfig) error {
	if !c.Enabled {
		if c.CertFile != "" || c.KeyFile != "" {
			return errors.New("disabled private frps TLS must not carry certificate paths")
		}
		return nil
	}
	if !privateTLSPath(c.CertFile) || !privateTLSPath(c.KeyFile) {
		return errors.New("private frps TLS requires safe absolute certificate and key paths")
	}
	return nil
}

// PrivateFRPCTLSConfig makes server identity and trust explicit. When enabled,
// ServerName and CAFile are mandatory; no implicit system-root or skip-verification
// mode is rendered. A zero loopback config retains frp's automatic TLS default,
// but does not claim CA-backed server identity verification.
type PrivateFRPCTLSConfig struct {
	Enabled    bool
	ServerName string
	CAFile     string
}

func validatePrivateFRPCTLS(c PrivateFRPCTLSConfig) error {
	if !c.Enabled {
		if c.ServerName != "" || c.CAFile != "" {
			return errors.New("disabled private frpc TLS must not carry trust settings")
		}
		return nil
	}
	if !privateSafeText(c.ServerName, 253) || !privateTLSPath(c.CAFile) {
		return errors.New("private frpc TLS requires a server name and safe absolute CA path")
	}
	return nil
}

// PrivateAdmin is optional, local-only and independent of public frp admin.
type PrivateAdmin struct {
	Port     int
	User     string
	Password PrivateSecret
}
type PrivateFRPSConfig struct {
	Purpose, InstanceID string
	BindAddr            string
	BindPort            int
	Token               PrivateSecret
	PluginCredential    PrivateSecret
	Admin               *PrivateAdmin
	PluginPort          int
	TLS                 PrivateFRPSTLSConfig
}

func (PrivateFRPSConfig) String() string     { return "[private frps configuration]" }
func (c PrivateFRPSConfig) GoString() string { return c.String() }

type PrivateClientConfig struct {
	Purpose, InstanceID, DeviceID, ClientID, GrantID, Role string
	Epoch                                                  uint64
	ServerAddr                                             string
	ServerPort                                             int
	Transport                                              string // Only tcp is implemented; no XTCP or fallback claims.
	TLS                                                    PrivateFRPCTLSConfig
	Token, Credential, GrantSecret                         PrivateSecret
	Admin                                                  *PrivateAdmin
	GateIP                                                 string
	GatePort                                               int
	BindIP                                                 string
	BindPort                                               int
}

func (PrivateClientConfig) String() string     { return "[private frpc configuration]" }
func (c PrivateClientConfig) GoString() string { return c.String() }

// RenderedConfig follows the existing frp template/environment + 0600 secret
// JSON pattern, without importing any public engine or connector code. SecretJSON
// must be written 0600 in a private 0700 directory and never logged or passed in
// argv. No process lifecycle or secret-file writer is installed by this module.
type RenderedConfig struct {
	TOML       []byte
	SecretJSON []byte `json:"-"`
}

func (r RenderedConfig) Preview() string  { return string(r.TOML) }
func (RenderedConfig) String() string     { return "[private rendered configuration; secrets omitted]" }
func (r RenderedConfig) GoString() string { return r.String() }
func privateTemplate(env string) string   { return strconv.Quote("{{ .Envs." + env + " }}") }
func privateAdmin(b *strings.Builder, a *PrivateAdmin, secrets map[string]string) error {
	if a == nil {
		return nil
	}
	if !privatePort(a.Port) || !privateID(a.User) || !validPrivateSecret(a.Password) {
		return errors.New("invalid private admin configuration")
	}
	fmt.Fprintf(b, "webServer.addr = \"127.0.0.1\"\nwebServer.port = %d\nwebServer.user = %s\nwebServer.password = %s\nwebServer.pprofEnable = false\n", a.Port, strconv.Quote(a.User), privateTemplate(privateAdminEnv))
	secrets[privateAdminEnv] = a.Password.Value
	return nil
}
func privateRendered(b *strings.Builder, s map[string]string) (RenderedConfig, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return RenderedConfig{}, errors.New("private secret encoding failed")
	}
	return RenderedConfig{TOML: []byte(b.String()), SecretJSON: data}, nil
}

// RenderPrivateFRPS intentionally exposes no public proxy listeners. allowPorts
// is not an STCP restriction: the mandatory private policy must deny all TCP,
// UDP and other public NewProxy requests before frps creates listeners.
func RenderPrivateFRPS(c PrivateFRPSConfig) (RenderedConfig, error) {
	if c.Purpose != PrivatePurpose || !privateID(c.InstanceID) || !privatePort(c.BindPort) || !privatePort(c.PluginPort) || c.BindPort == c.PluginPort || !validPrivateSecret(c.Token) || !validPrivateSecret(c.PluginCredential) {
		return RenderedConfig{}, errors.New("invalid private frps configuration")
	}
	bindAddr := c.BindAddr
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	if !privateBindAddress(bindAddr) {
		return RenderedConfig{}, errors.New("private frps bind address must be a numeric unicast or unspecified IP")
	}
	if !loopback(bindAddr) && !c.TLS.Enabled {
		return RenderedConfig{}, errors.New("private frps bind beyond loopback requires TLS")
	}
	if err := validatePrivateFRPSTLS(c.TLS); err != nil {
		return RenderedConfig{}, err
	}
	credentials := []PrivateSecret{c.Token, c.PluginCredential}
	if c.Admin != nil {
		if c.Admin.Port == c.BindPort || c.Admin.Port == c.PluginPort {
			return RenderedConfig{}, errors.New("private admin must be independent")
		}
		credentials = append(credentials, c.Admin.Password)
	}
	for i, credential := range credentials {
		for j := 0; j < i; j++ {
			if credential.Ref == credentials[j].Ref || strings.EqualFold(credential.Value, credentials[j].Value) {
				return RenderedConfig{}, errors.New("private server credentials must be independent")
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "bindAddr = %s\nbindPort = %d\nauth.method = \"token\"\nauth.token = %s\n", strconv.Quote(bindAddr), c.BindPort, privateTemplate(privateTokenEnv))
	secrets := map[string]string{privateTokenEnv: c.Token.Value, privatePluginEnv: c.PluginCredential.Value}
	if err := privateAdmin(&b, c.Admin, secrets); err != nil {
		return RenderedConfig{}, err
	}
	fmt.Fprintf(&b, "transport.tls.force = %t\n", c.TLS.Enabled)
	if c.TLS.Enabled {
		fmt.Fprintf(&b, "transport.tls.certFile = %s\ntransport.tls.keyFile = %s\n", strconv.Quote(c.TLS.CertFile), strconv.Quote(c.TLS.KeyFile))
	}
	fmt.Fprintf(&b, "\n[[httpPlugins]]\nname = \"private-access\"\naddr = \"127.0.0.1:%d\"\npath = %s\nops = [\"Login\", \"NewProxy\", \"CloseProxy\", \"Ping\", \"NewWorkConn\", \"NewUserConn\"]\n", c.PluginPort, strconv.Quote("/private-access/"+c.InstanceID+"/{{ .Envs."+privatePluginEnv+" }}"))
	return privateRendered(&b, secrets)
}

func RenderPrivateFRPC(c PrivateClientConfig) (RenderedConfig, error) {
	if c.Purpose != PrivatePurpose || !privateID(c.InstanceID) || !privateID(c.DeviceID) || !privateID(c.ClientID) || !privateID(c.GrantID) || c.Epoch == 0 || !privateClientEndpoint(c.ServerAddr) || !privatePort(c.ServerPort) || c.Transport != "tcp" || !validPrivateSecret(c.Token) || !validPrivateSecret(c.Credential) || !validPrivateSecret(c.GrantSecret) {
		return RenderedConfig{}, errors.New("invalid private frpc configuration")
	}
	if !loopback(c.ServerAddr) && !c.TLS.Enabled {
		return RenderedConfig{}, errors.New("remote private frpc endpoint requires TLS")
	}
	if err := validatePrivateFRPCTLS(c.TLS); err != nil {
		return RenderedConfig{}, err
	}
	secretsList := []PrivateSecret{c.Token, c.Credential, c.GrantSecret}
	if c.Admin != nil {
		secretsList = append(secretsList, c.Admin.Password)
		if c.Admin.Port == c.ServerPort {
			return RenderedConfig{}, errors.New("private admin port overlaps server")
		}
	}
	for i, s := range secretsList {
		for j := 0; j < i; j++ {
			if s.Ref == secretsList[j].Ref || strings.EqualFold(s.Value, secretsList[j].Value) {
				return RenderedConfig{}, errors.New("private credentials must be independent")
			}
		}
	}
	user := ProviderUser(c.DeviceID)
	if c.Role == "visitor" {
		user = VisitorUser(c.ClientID)
	} else if c.Role != "provider" {
		return RenderedConfig{}, errors.New("invalid private role")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "serverAddr = %s\nserverPort = %d\nuser = %s\ntransport.protocol = \"tcp\"\nauth.method = \"token\"\nauth.token = %s\n", strconv.Quote(c.ServerAddr), c.ServerPort, strconv.Quote(user), privateTemplate(privateTokenEnv))
	// Keep the legacy loopback zero value verbatim: omitting enable retains the
	// official automatic TLS default, without asserting explicit CA verification.
	if c.TLS.Enabled {
		fmt.Fprintf(&b, "transport.tls.enable = true\ntransport.tls.serverName = %s\ntransport.tls.trustedCaFile = %s\n", strconv.Quote(c.TLS.ServerName), strconv.Quote(c.TLS.CAFile))
	}
	secrets := map[string]string{privateTokenEnv: c.Token.Value, privateCredentialEnv: c.Credential.Value, privateGrantEnv: c.GrantSecret.Value}
	if err := privateAdmin(&b, c.Admin, secrets); err != nil {
		return RenderedConfig{}, err
	}
	for _, kv := range [][2]string{{"purpose", c.Purpose}, {"instance_id", c.InstanceID}, {"device_id", c.DeviceID}, {"client_id", c.ClientID}, {"grant_id", c.GrantID}, {"role", c.Role}, {"epoch", strconv.FormatUint(c.Epoch, 10)}} {
		fmt.Fprintf(&b, "metadatas.%s = %s\n", kv[0], strconv.Quote(kv[1]))
	}
	fmt.Fprintf(&b, "metadatas.credential = %s\n", privateTemplate(privateCredentialEnv))
	if c.Role == "provider" {
		if !loopback(c.GateIP) || !privatePort(c.GatePort) {
			return RenderedConfig{}, errors.New("provider requires explicit loopback gate")
		}
		fmt.Fprintf(&b, "\n[[proxies]]\nname = %s\ntype = \"stcp\"\nlocalIP = %s\nlocalPort = %d\nsecretKey = %s\nallowUsers = [%s]\n", strconv.Quote(GrantProxyName(c.GrantID)), strconv.Quote(c.GateIP), c.GatePort, privateTemplate(privateGrantEnv), strconv.Quote(VisitorUser(c.ClientID)))
	} else {
		if !loopback(c.BindIP) || !privatePort(c.BindPort) {
			return RenderedConfig{}, errors.New("visitor requires explicit loopback bind port")
		}
		fmt.Fprintf(&b, "\n[[visitors]]\nname = %s\ntype = \"stcp\"\nserverUser = %s\nserverName = %s\nsecretKey = %s\nbindAddr = %s\nbindPort = %d\n", strconv.Quote("visit_"+c.GrantID), strconv.Quote(ProviderUser(c.DeviceID)), strconv.Quote(GrantProxyName(c.GrantID)), privateTemplate(privateGrantEnv), strconv.Quote(c.BindIP), c.BindPort)
	}
	return privateRendered(&b, secrets)
}
