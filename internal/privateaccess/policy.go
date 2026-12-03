package privateaccess

import (
	"crypto/subtle"
	"encoding/json"
	"strconv"
	"time"
)

// Policy is an immutable per-grant snapshot supplied by a future adapter. The
// adapter must load a fresh snapshot on every operation; this module owns no
// cache, HTTP endpoint, native authentication or connection lifecycle.
type Policy struct {
	Purpose, InstanceID, DeviceID, ClientID, GrantID string
	Epoch                                            uint64
	ProviderCredential                               PrivateSecret
	VisitorCredential                                PrivateSecret
	GrantSecret                                      PrivateSecret
	ExpiresAt                                        time.Time
	Revoked                                          bool
}

func (Policy) String() string     { return "[private policy; secrets omitted]" }
func (p Policy) GoString() string { return p.String() }

type PolicyDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
	// CredentialChecked is only pre-native-authentication Login evidence.
	CredentialChecked bool `json:"credential_checked"`
	// ControlObserved means a trusted nested UserInfo with nonempty RunID was
	// seen in an official callback; it is never a LoginResp ACK or visitor proof.
	ControlObserved bool `json:"control_observed"`
}
type privateUserInfo struct {
	User  string            `json:"user"`
	Metas map[string]string `json:"metas"`
	RunID string            `json:"run_id"`
}

// These callback DTOs are decode-only. Their printable forms intentionally
// discard all fields, including untrusted metadata and nested raw JSON.
func (privateUserInfo) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}
func (privateUserInfo) String() string     { return "[private user info; secrets omitted]" }
func (u privateUserInfo) GoString() string { return u.String() }

type privatePluginContent struct {
	User       json.RawMessage   `json:"user"`
	Metas      map[string]string `json:"metas"`
	RunID      string            `json:"run_id"`
	ProxyName  string            `json:"proxy_name"`
	ProxyType  string            `json:"proxy_type"`
	SecretKey  string            `json:"-"`
	AllowUsers []string          `json:"allow_users"`
	RemotePort int               `json:"remote_port"`
}

func (privatePluginContent) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}
func (privatePluginContent) String() string     { return "[private callback; secrets omitted]" }
func (c privatePluginContent) GoString() string { return c.String() }
func samePrivateSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func (p Policy) valid(now time.Time) bool {
	if p.Purpose != PrivatePurpose || !privateID(p.InstanceID) || !privateID(p.DeviceID) || !privateID(p.ClientID) || !privateID(p.GrantID) || p.Epoch == 0 || p.Revoked || !now.Before(p.ExpiresAt) {
		return false
	}
	s := []PrivateSecret{p.ProviderCredential, p.VisitorCredential, p.GrantSecret}
	for i, v := range s {
		if !validPrivateSecret(v) {
			return false
		}
		for j := 0; j < i; j++ {
			if v.Ref == s[j].Ref || samePrivateSecret(v.Value, s[j].Value) {
				return false
			}
		}
	}
	return true
}
func (p Policy) identity(u privateUserInfo) (string, bool) {
	m := u.Metas
	for k, v := range map[string]string{"purpose": PrivatePurpose, "instance_id": p.InstanceID, "device_id": p.DeviceID, "client_id": p.ClientID, "grant_id": p.GrantID, "epoch": strconv.FormatUint(p.Epoch, 10)} {
		if m[k] != v {
			return "", false
		}
	}
	switch m["role"] {
	case "provider":
		return "provider", u.User == ProviderUser(p.DeviceID) && samePrivateSecret(m["credential"], p.ProviderCredential.Value)
	case "visitor":
		return "visitor", u.User == VisitorUser(p.ClientID) && samePrivateSecret(m["credential"], p.VisitorCredential.Value)
	}
	return "", false
}

// Authorize consumes only the official plugin content object (not its HTTP
// envelope). Unknown operations fail closed. Login runs before native auth and
// accepts empty run_id; neither an arbitrary supplied run_id nor this decision
// establishes a session. All other identities come only from nested UserInfo.
// There is no NewVisitor hook. NewUserConn identifies the provider, never visitor.
func (p Policy) Authorize(op string, content json.RawMessage) PolicyDecision {
	return p.AuthorizeAt(op, content, time.Now())
}
func (p Policy) AuthorizeAt(op string, content json.RawMessage, now time.Time) PolicyDecision {
	deny := func(reason string) PolicyDecision { return PolicyDecision{Reason: reason} }
	if !p.valid(now) {
		return deny("policy_unavailable")
	}
	switch op {
	case "Login", "NewProxy", "CloseProxy", "Ping", "NewWorkConn", "NewUserConn":
	default:
		return deny("unsupported_operation")
	}
	if len(content) > 64<<10 {
		return deny("invalid_content")
	}
	var c privatePluginContent
	if json.Unmarshal(content, &c) != nil {
		return deny("invalid_content")
	}
	// Decode the wire secret explicitly; default JSON output of typed content
	// must never include it.
	var fields map[string]json.RawMessage
	if json.Unmarshal(content, &fields) != nil {
		return deny("invalid_content")
	}
	if raw, exists := fields["sk"]; exists && json.Unmarshal(raw, &c.SecretKey) != nil {
		return deny("invalid_content")
	}
	var u privateUserInfo
	if op == "Login" {
		if json.Unmarshal(c.User, &u.User) != nil {
			return deny("invalid_identity")
		}
		u.Metas = c.Metas
		u.RunID = c.RunID
	} else {
		if json.Unmarshal(c.User, &u) != nil || u.RunID == "" {
			return deny("invalid_identity")
		}
	}
	role, ok := p.identity(u)
	if !ok {
		return deny("invalid_identity")
	}
	if op == "Login" {
		return PolicyDecision{Allowed: true, Reason: "credentials_checked_pre_native_auth", CredentialChecked: true}
	}
	switch op {
	case "NewProxy":
		if role != "provider" {
			return deny("role_forbidden")
		}
		if c.ProxyType != "stcp" || c.ProxyName != ProviderUser(p.DeviceID)+"."+GrantProxyName(p.GrantID) || c.RemotePort != 0 || len(c.AllowUsers) != 1 || c.AllowUsers[0] != VisitorUser(p.ClientID) || !samePrivateSecret(c.SecretKey, p.GrantSecret.Value) {
			return deny("proxy_policy_mismatch")
		}
	case "NewUserConn", "CloseProxy":
		if role != "provider" {
			return deny("role_forbidden")
		}
		if c.ProxyName != ProviderUser(p.DeviceID)+"."+GrantProxyName(p.GrantID) {
			return deny("proxy_policy_mismatch")
		}
		if op == "NewUserConn" && c.ProxyType != "stcp" {
			return deny("proxy_policy_mismatch")
		}
	case "NewWorkConn":
		if role != "provider" {
			return deny("role_forbidden")
		}
	case "Ping": // Both roles may keep their control connection alive.
	}
	return PolicyDecision{Allowed: true, Reason: "policy_allowed", ControlObserved: true}
}
