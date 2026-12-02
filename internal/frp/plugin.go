package frp

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pluginProtocolVersion = "0.1.0"
	defaultPluginDeadline = 500 * time.Millisecond
	maxPluginRequestBytes = 64 << 10
)

// ProxyPolicy is an exact manager-approved proxy entry.
type ProxyPolicy struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	CustomDomains []string `json:"custom_domains,omitempty"`
	RemotePort    int      `json:"remote_port"`
	Locations     []string `json:"locations,omitempty"`
	Enabled       bool     `json:"enabled"`
}

// Policy lives only in the same-host memory cache. DataTokenFingerprint binds
// updates to the configured credential without retaining or logging the token.
type Policy struct {
	DeviceID             string        `json:"device_id"`
	RelayInstanceID      string        `json:"relay_instance_id"`
	DesiredState         string        `json:"desired_state"`
	StartDisabled        bool          `json:"start_disabled"`
	Revoked              bool          `json:"revoked"`
	RevocationEpoch      uint64        `json:"revocation_epoch"`
	DataTokenFingerprint string        `json:"data_token_fingerprint"`
	RemotePortRange      PortRange     `json:"remote_port_range"`
	MaxProxies           int           `json:"max_proxies"`
	Proxies              []ProxyPolicy `json:"proxies"`
	ExpiresAt            time.Time     `json:"expires_at"`
}

// Decision is secret-free audit evidence, not an accounting ledger.
type Decision struct {
	RelayInstanceID string    `json:"relay_instance_id"`
	DeviceID        string    `json:"device_id,omitempty"`
	Operation       string    `json:"operation"`
	ProxyName       string    `json:"proxy_name,omitempty"`
	Allowed         bool      `json:"allowed"`
	ReasonCode      string    `json:"reason_code"`
	ObservedAt      time.Time `json:"observed_at"`
}

// PluginEvent is an asynchronous hint. CloseProxy never mutates desired state.
type PluginEvent struct {
	RelayInstanceID string    `json:"relay_instance_id"`
	DeviceID        string    `json:"device_id,omitempty"`
	Operation       string    `json:"operation"`
	ProxyName       string    `json:"proxy_name,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
}

type cachedPolicy struct {
	policy    Policy
	updatedAt time.Time
}

// ServerPlugin implements official allow/deny responses using only local memory.
type ServerPlugin struct {
	mu        sync.RWMutex
	policies  map[string]cachedPolicy
	deadline  time.Duration
	now       func() time.Time
	decisions chan Decision
	events    chan PluginEvent
}

func NewServerPlugin(deadline time.Duration) *ServerPlugin {
	if deadline <= 0 {
		deadline = defaultPluginDeadline
	}
	return &ServerPlugin{
		policies:  make(map[string]cachedPolicy),
		deadline:  deadline,
		now:       time.Now,
		decisions: make(chan Decision, 256),
		events:    make(chan PluginEvent, 256),
	}
}

func TokenFingerprint(token string) string { return fingerprint(token) }

// UpdatePolicy atomically replaces one relay's cache entry after full validation.
func (p *ServerPlugin) UpdatePolicy(policy Policy) error {
	if err := validatePolicy(policy); err != nil {
		return err
	}
	policy.Proxies = cloneProxyPolicies(policy.Proxies)
	p.mu.Lock()
	defer p.mu.Unlock()
	if current, exists := p.policies[policy.RelayInstanceID]; exists {
		if current.policy.DeviceID != policy.DeviceID {
			return fmt.Errorf("relay instance cannot be reassigned to another device")
		}
		if policy.RevocationEpoch < current.policy.RevocationEpoch {
			return fmt.Errorf("revocation epoch must not move backwards")
		}
	}
	p.policies[policy.RelayInstanceID] = cachedPolicy{policy: policy, updatedAt: p.now().UTC()}
	return nil
}

// Revoke advances the epoch and disables all new Login/NewProxy calls immediately.
// Existing sessions still require Supervisor.Stop for hard disconnection.
func (p *ServerPlugin) Revoke(relayInstanceID string, revocationEpoch uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	current, exists := p.policies[relayInstanceID]
	if !exists {
		return ErrInstanceNotFound
	}
	if revocationEpoch <= current.policy.RevocationEpoch {
		return fmt.Errorf("revocation epoch must increase")
	}
	current.policy.Revoked = true
	current.policy.StartDisabled = true
	current.policy.DesiredState = "revoked"
	current.policy.RevocationEpoch = revocationEpoch
	current.updatedAt = p.now().UTC()
	p.policies[relayInstanceID] = current
	return nil
}

func (p *ServerPlugin) Policy(relayInstanceID string) (Policy, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cached, exists := p.policies[relayInstanceID]
	if !exists {
		return Policy{}, false
	}
	cached.policy.Proxies = cloneProxyPolicies(cached.policy.Proxies)
	return cached.policy, true
}

func (p *ServerPlugin) Decisions() <-chan Decision { return p.decisions }
func (p *ServerPlugin) Events() <-chan PluginEvent { return p.events }

func validatePolicy(policy Policy) error {
	if err := validateID(policy.DeviceID, "policy device ID"); err != nil {
		return err
	}
	if err := validateID(policy.RelayInstanceID, "policy relay ID"); err != nil {
		return err
	}
	if policy.ExpiresAt.IsZero() {
		return fmt.Errorf("policy cache expiry is required")
	}
	if policy.RemotePortRange.Start != 0 || policy.RemotePortRange.End != 0 {
		if err := policy.RemotePortRange.Validate(); err != nil {
			return err
		}
	}
	if policy.MaxProxies < 0 || policy.MaxProxies > 10000 {
		return fmt.Errorf("policy proxy quota is invalid")
	}
	if policy.DataTokenFingerprint != "" {
		if !strings.HasPrefix(policy.DataTokenFingerprint, "sha256:") {
			return fmt.Errorf("data token fingerprint is invalid")
		}
		decoded, err := hex.DecodeString(strings.TrimPrefix(policy.DataTokenFingerprint, "sha256:"))
		if err != nil || len(decoded) != 32 {
			return fmt.Errorf("data token fingerprint is invalid")
		}
	}
	if policy.DesiredState == "active" && (policy.Revoked || policy.StartDisabled || policy.ExpiresAt.IsZero() || policy.DataTokenFingerprint == "") {
		return fmt.Errorf("active policy has invalid lifecycle, credential fingerprint or expiry")
	}
	if len(policy.Proxies) > policy.MaxProxies {
		return fmt.Errorf("policy exceeds proxy quota")
	}
	names := make(map[string]struct{}, len(policy.Proxies))
	remotePorts := make(map[int]struct{}, len(policy.Proxies))
	for _, proxy := range policy.Proxies {
		if err := validateID(proxy.Name, "policy proxy name"); err != nil {
			return err
		}
		if proxy.Type != "http" && proxy.Type != "tcp" && proxy.Type != "https" && proxy.Type != "udp" {
			return fmt.Errorf("policy proxy type is not supported")
		}
		if proxy.RemotePort < 0 || proxy.RemotePort > 65535 {
			return fmt.Errorf("policy remote port is invalid")
		}
		if proxy.RemotePort > 0 && !policy.RemotePortRange.Contains(proxy.RemotePort) {
			return fmt.Errorf("policy remote port is outside the relay range")
		}
		switch proxy.Type {
		case "http":
			if proxy.RemotePort != 0 {
				return fmt.Errorf("HTTP policy must not carry a remote port")
			}
		case "tcp":
			if proxy.RemotePort == 0 {
				return fmt.Errorf("TCP policy requires a remote port")
			}
			if len(proxy.CustomDomains) != 0 || len(proxy.Locations) != 0 {
				return fmt.Errorf("TCP policy must not carry HTTP routing fields")
			}
			if proxy.Enabled {
				if _, exists := remotePorts[proxy.RemotePort]; exists {
					return fmt.Errorf("duplicate enabled TCP remote port")
				}
				remotePorts[proxy.RemotePort] = struct{}{}
			}
		}
		if _, exists := names[proxy.Name]; exists {
			return fmt.Errorf("duplicate policy proxy")
		}
		names[proxy.Name] = struct{}{}
		for _, domain := range proxy.CustomDomains {
			if _, err := normalizeDomain(domain); err != nil {
				return err
			}
		}
		for _, location := range proxy.Locations {
			if location == "" || !strings.HasPrefix(location, "/") || strings.ContainsAny(location, "\r\n") {
				return fmt.Errorf("policy proxy location is invalid")
			}
		}
	}
	return nil
}

func cloneProxyPolicies(input []ProxyPolicy) []ProxyPolicy {
	output := make([]ProxyPolicy, len(input))
	for i, proxy := range input {
		output[i] = proxy
		output[i].CustomDomains = append([]string(nil), proxy.CustomDomains...)
		output[i].Locations = append([]string(nil), proxy.Locations...)
	}
	return output
}

type pluginRequest struct {
	Version string          `json:"version"`
	Op      string          `json:"op"`
	Content json.RawMessage `json:"content"`
}

type pluginResponse struct {
	Reject       bool   `json:"reject"`
	RejectReason string `json:"reject_reason,omitempty"`
	Unchange     bool   `json:"unchange"`
}

type pluginContent struct {
	User          any            `json:"user"`
	RunID         string         `json:"run_id,omitempty"`
	ProxyName     string         `json:"proxy_name,omitempty"`
	ProxyType     string         `json:"proxy_type,omitempty"`
	RemotePort    int            `json:"remote_port,omitempty"`
	CustomDomains []string       `json:"custom_domains,omitempty"`
	Subdomain     string         `json:"subdomain,omitempty"`
	Locations     []string       `json:"locations,omitempty"`
	RemoteAddr    string         `json:"remote_addr,omitempty"`
	Metas         map[string]any `json:"metas,omitempty"`
}

// Handler serves only canonical per-relay paths and rejects non-loopback peers.
func (p *ServerPlugin) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := p.now()
		ctx, cancel := context.WithTimeout(r.Context(), p.deadline)
		defer cancel()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writePluginResponse(w, pluginResponse{Reject: true, RejectReason: "method_not_allowed", Unchange: true})
			return
		}
		if !requestFromLoopback(r) {
			writePluginResponse(w, pluginResponse{Reject: true, RejectReason: "loopback_required", Unchange: true})
			return
		}
		relayID := strings.TrimPrefix(r.URL.Path, "/yunqiao/frps/")
		if relayID == r.URL.Path || relayID == "" || relayID != PluginPath(relayID)[len("/yunqiao/frps/"):] || strings.Contains(relayID, "/") {
			writePluginResponse(w, pluginResponse{Reject: true, RejectReason: "unknown_relay", Unchange: true})
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPluginRequestBytes))
		if err != nil {
			p.recordDecision(Decision{RelayInstanceID: relayID, Allowed: false, ReasonCode: "invalid_body", ObservedAt: p.now().UTC()})
			writePluginResponse(w, pluginResponse{Reject: true, RejectReason: "invalid_body", Unchange: true})
			return
		}
		var request pluginRequest
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		decodeErr := decoder.Decode(&request)
		reason := ""
		switch {
		case decodeErr != nil:
			reason = "invalid_envelope"
		case request.Version != pluginProtocolVersion:
			reason = "unsupported_protocol_version"
		case request.Op == "":
			reason = "missing_operation"
		}
		if reason != "" {
			p.recordDecision(Decision{RelayInstanceID: relayID, Operation: request.Op, Allowed: false, ReasonCode: reason, ObservedAt: p.now().UTC()})
			writePluginResponse(w, pluginResponse{Reject: true, RejectReason: reason, Unchange: true})
			return
		}
		var content pluginContent
		if len(request.Content) > 0 {
			contentDecoder := json.NewDecoder(strings.NewReader(string(request.Content)))
			// Official NewProxy content contains many version-specific fields. We
			// tolerate those fields while fail-closed comparing every security key.
			if err := contentDecoder.Decode(&content); err != nil {
				reason := "invalid_content"
				var typeError *json.UnmarshalTypeError
				if errors.As(err, &typeError) && typeError.Field != "" {
					reason += "_" + typeError.Field
				}
				p.decide(relayID, request.Op, "", false, reason)
				writePluginResponse(w, pluginResponse{Reject: true, RejectReason: reason, Unchange: true})
				return
			}
		}
		if ctx.Err() != nil || p.now().Sub(started) > p.deadline {
			p.decide(relayID, request.Op, content.ProxyName, false, "deadline_exceeded")
			writePluginResponse(w, pluginResponse{Reject: true, RejectReason: "deadline_exceeded", Unchange: true})
			return
		}
		allowed, reason := p.authorize(relayID, request.Op, content)
		if request.Op == "CloseProxy" {
			p.emitEvent(relayID, content)
			// CloseProxy is only an asynchronous hint, never an authorization or ledger action.
			allowed, reason = true, "event_recorded"
		}
		p.decide(relayID, request.Op, content.ProxyName, allowed, reason)
		writePluginResponse(w, pluginResponse{Reject: !allowed, RejectReason: reasonIfRejected(allowed, reason), Unchange: true})
	})
}

func (p *ServerPlugin) authorize(relayID, operation string, content pluginContent) (bool, string) {
	if operation == "CloseProxy" {
		return true, "event_recorded"
	}
	switch operation {
	case "Login", "NewProxy", "Ping", "NewWorkConn", "NewUserConn":
	default:
		return false, "unsupported_operation"
	}
	p.mu.RLock()
	cached, exists := p.policies[relayID]
	policy := cached.policy
	p.mu.RUnlock()
	if !exists {
		return false, "policy_not_loaded"
	}
	now := p.now().UTC()
	if !now.Before(policy.ExpiresAt) {
		return false, "policy_expired"
	}
	if policy.Revoked || policy.StartDisabled || policy.DesiredState != "active" {
		return false, "instance_not_active"
	}
	expectedUser := DeviceUser(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch)
	user, validUser := officialPluginUser(content.User)
	if !validUser || subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) != 1 {
		return false, "identity_or_epoch_mismatch"
	}
	if operation == "Login" || operation == "Ping" {
		return true, "allowed"
	}
	if operation == "NewWorkConn" {
		// v0.72.0 NewWorkConn contains no proxy identity. It is an authenticated
		// work-connection authorization only, not a proxy approval callback.
		return true, "allowed_work_conn"
	}
	proxy, found := findProxyPolicy(policy, content.ProxyName)
	if !found || !proxy.Enabled {
		return false, "proxy_not_approved"
	}
	if content.ProxyType != proxy.Type {
		return false, "proxy_type_mismatch"
	}
	if operation == "NewProxy" {
		if content.RemotePort != proxy.RemotePort || (content.RemotePort != 0 && !policy.RemotePortRange.Contains(content.RemotePort)) {
			return false, "remote_port_mismatch"
		}
		if !equalStrings(content.CustomDomains, proxy.CustomDomains) || content.Subdomain != "" || !equalStrings(content.Locations, proxy.Locations) {
			return false, "http_entry_mismatch"
		}
		enabled := 0
		for _, candidate := range policy.Proxies {
			if candidate.Enabled {
				enabled++
			}
		}
		if enabled > policy.MaxProxies {
			return false, "proxy_quota_exceeded"
		}
	}
	return true, "allowed"
}

func findProxyPolicy(policy Policy, name string) (ProxyPolicy, bool) {
	for _, proxy := range policy.Proxies {
		wireName := WireProxyName(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch, proxy.Name)
		if wireName == name {
			return proxy, true
		}
	}
	return ProxyPolicy{}, false
}

func officialPluginUser(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, typed != ""
	case map[string]any:
		user, ok := typed["user"].(string)
		return user, ok && user != ""
	default:
		return "", false
	}
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func requestFromLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	return isLoopbackHost(host)
}

func (p *ServerPlugin) decide(relayID, operation, proxyName string, allowed bool, reason string) {
	policy, _ := p.Policy(relayID)
	decision := Decision{RelayInstanceID: relayID, DeviceID: policy.DeviceID, Operation: operation, ProxyName: proxyName, Allowed: allowed, ReasonCode: reason, ObservedAt: p.now().UTC()}
	select {
	case p.decisions <- decision:
	default:
	}
}

func (p *ServerPlugin) recordDecision(decision Decision) {
	select {
	case p.decisions <- decision:
	default:
	}
}

func (p *ServerPlugin) emitEvent(relayID string, content pluginContent) {
	policy, _ := p.Policy(relayID)
	event := PluginEvent{RelayInstanceID: relayID, DeviceID: policy.DeviceID, Operation: "CloseProxy", ProxyName: content.ProxyName, ObservedAt: p.now().UTC()}
	select {
	case p.events <- event:
	default:
	}
}

func reasonIfRejected(allowed bool, reason string) string {
	if allowed {
		return ""
	}
	return reason
}

func writePluginResponse(w http.ResponseWriter, response pluginResponse) {
	_ = json.NewEncoder(w).Encode(response)
}

// NewPluginHTTPServer adds hard socket timeouts around the handler's internal deadline.
// The caller must listen with ListenPluginLoopback; no public listener is created implicitly.
func NewPluginHTTPServer(plugin *ServerPlugin) *http.Server {
	return &http.Server{
		Handler:           plugin.Handler(),
		ReadHeaderTimeout: 250 * time.Millisecond,
		ReadTimeout:       plugin.deadline,
		WriteTimeout:      plugin.deadline,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func ListenPluginLoopback(port int) (net.Listener, error) {
	if err := validatePort(port); err != nil {
		return nil, err
	}
	return net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}
