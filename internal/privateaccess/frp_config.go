package privateaccess

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const PrivatePurpose = "private-access"
const privateTokenEnv = "YUNQIAO_PRIVATE_TOKEN"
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

// PrivateAdmin is optional, local-only and independent of public frp admin.
type PrivateAdmin struct {
	Port     int
	User     string
	Password PrivateSecret
}
type PrivateFRPSConfig struct {
	Purpose, InstanceID string
	BindPort            int
	Token               PrivateSecret
	Admin               *PrivateAdmin
	PluginPort          int
}

func (PrivateFRPSConfig) String() string     { return "[private frps configuration]" }
func (c PrivateFRPSConfig) GoString() string { return c.String() }

type PrivateClientConfig struct {
	Purpose, InstanceID, DeviceID, ClientID, GrantID, Role string
	Epoch                                                  uint64
	ServerAddr                                             string
	ServerPort                                             int
	Transport                                              string // Only tcp is implemented; no XTCP or fallback claims.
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
	if c.Purpose != PrivatePurpose || !privateID(c.InstanceID) || !privatePort(c.BindPort) || !privatePort(c.PluginPort) || c.BindPort == c.PluginPort || !validPrivateSecret(c.Token) {
		return RenderedConfig{}, errors.New("invalid private frps configuration")
	}
	if c.Admin != nil && (c.Admin.Port == c.BindPort || c.Admin.Port == c.PluginPort || c.Admin.Password.Ref == c.Token.Ref || c.Admin.Password.Value == c.Token.Value) {
		return RenderedConfig{}, errors.New("private admin must be independent")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "bindAddr = \"127.0.0.1\"\nbindPort = %d\nauth.method = \"token\"\nauth.token = %s\n", c.BindPort, privateTemplate(privateTokenEnv))
	secrets := map[string]string{privateTokenEnv: c.Token.Value}
	if err := privateAdmin(&b, c.Admin, secrets); err != nil {
		return RenderedConfig{}, err
	}
	fmt.Fprintf(&b, "\n[[httpPlugins]]\nname = \"private-access\"\naddr = \"127.0.0.1:%d\"\npath = %s\nops = [\"Login\", \"NewProxy\", \"CloseProxy\", \"Ping\", \"NewWorkConn\", \"NewUserConn\"]\n", c.PluginPort, strconv.Quote("/private-access/"+c.InstanceID))
	return privateRendered(&b, secrets)
}

func RenderPrivateFRPC(c PrivateClientConfig) (RenderedConfig, error) {
	if c.Purpose != PrivatePurpose || !privateID(c.InstanceID) || !privateID(c.DeviceID) || !privateID(c.ClientID) || !privateID(c.GrantID) || c.Epoch == 0 || !loopback(c.ServerAddr) || !privatePort(c.ServerPort) || c.Transport != "tcp" || !validPrivateSecret(c.Token) || !validPrivateSecret(c.Credential) || !validPrivateSecret(c.GrantSecret) {
		return RenderedConfig{}, errors.New("invalid private frpc configuration")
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
			if s.Ref == secretsList[j].Ref || s.Value == secretsList[j].Value {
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
