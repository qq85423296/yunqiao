package privateaccess

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	pluginAdapterProtocolVersion = "0.1.0"
	maxPluginAdapterBodyBytes    = 64 << 10
	defaultPluginAdapterRunLimit = 1024
	pluginAdapterConflictReason  = "run_identity_conflict"
)

// ErrPluginAdapterConfiguration is deliberately fixed: dependency construction
// failures cannot disclose a credential reference, URL, request or runtime detail.
var ErrPluginAdapterConfiguration = errors.New("private plugin adapter requires load, runtime permit and request teardown")

// RuntimePermitFunc is the mandatory current-process execution decision. The
// implementation must use live, monotonic runtime state and bind the complete
// snapshot to trusted current-process startup/issuance records, including
// OwnerID, ServiceID, InstanceID and both independent instance counters. The
// snapshot itself is never the expected source. This adapter neither supplies
// that implementation nor treats durable wall-clock expiry as a permit. A permit
// is never restored from a snapshot or cached across operations.
type RuntimePermitFunc func(AuthorizationSnapshot) error

// RequestTeardownFunc requests teardown of the previously observed control
// binding after a permanent local fence. The conflicting incoming request is
// still rejected. It is not an ACK and does not prove that frps, a control
// connection, a proxy, a listener or any data flow has closed. The hook receives
// no secret, reference, RunID, raw request or URL, and runs without the
// observation mutex held.
type RequestTeardownFunc func(ctx context.Context, binding ControlBinding, reason string)

// ControlBinding is the complete non-secret identity associated with one
// observed control RunID. RunID itself remains only in the internal map key and
// is never passed to the teardown hook. The two instance counters and grant
// epoch are independent and must not be collapsed into one generation value.
type ControlBinding struct {
	OwnerID                 string
	ServiceID               string
	InstanceID              string
	Binding                 Binding
	InstanceGeneration      uint64
	InstanceRevocationEpoch uint64
	Role                    string
}

func (ControlBinding) String() string { return "[private control binding; identity omitted]" }
func (c ControlBinding) GoString() string {
	return c.String()
}
func (ControlBinding) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}

type pluginAdapterRequest struct {
	Version string          `json:"version"`
	Op      string          `json:"op"`
	Content json.RawMessage `json:"content"`
}

func (pluginAdapterRequest) String() string { return "[private callback envelope; content omitted]" }
func (r pluginAdapterRequest) GoString() string {
	return r.String()
}
func (pluginAdapterRequest) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}

// pluginAdapterResponse contains only fixed protocol fields and fixed reason
// codes. It never carries content, RunID, identity, target or error details.
type pluginAdapterResponse struct {
	Reject       bool   `json:"reject"`
	RejectReason string `json:"reject_reason,omitempty"`
	Unchange     bool   `json:"unchange"`
}

func (pluginAdapterResponse) String() string { return "[private callback response]" }
func (r pluginAdapterResponse) GoString() string {
	return r.String()
}

type pluginRunKey struct {
	instanceID string
	runID      string
}

func (pluginRunKey) String() string { return "[private run key; identity omitted]" }
func (k pluginRunKey) GoString() string {
	return k.String()
}
func (pluginRunKey) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}

type pluginRunState struct {
	binding ControlBinding
	fenced  bool
}

func (pluginRunState) String() string { return "[private run state; identity omitted]" }
func (s pluginRunState) GoString() string {
	return s.String()
}
func (pluginRunState) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}

// PluginAdapter is a request-scoped http.Handler, not a listener, manager,
// native frp authenticator or runtime permit issuer. It owns no goroutines.
// Observation/fence storage is process-local, bounded and intentionally not
// persisted; restart requires a fresh RuntimePermit rather than wall-clock
// recovery. A saturated table permanently denies control observations.
type PluginAdapter struct {
	load            AuthorizationLoaderFunc
	permit          RuntimePermitFunc
	requestTeardown RequestTeardownFunc
	now             func() time.Time

	mu                sync.Mutex
	runs              map[pluginRunKey]pluginRunState
	runLimit          int
	runStateSaturated bool
}

var _ http.Handler = (*PluginAdapter)(nil)

// NewPluginAdapter requires every security dependency. In particular, a nil
// RuntimePermitFunc must never degrade into an allow-all callback.
func NewPluginAdapter(load AuthorizationLoaderFunc, permit RuntimePermitFunc, teardown RequestTeardownFunc) (*PluginAdapter, error) {
	if load == nil || permit == nil || teardown == nil {
		return nil, ErrPluginAdapterConfiguration
	}
	return &PluginAdapter{
		load: load, permit: permit, requestTeardown: teardown, now: time.Now,
		runs: make(map[pluginRunKey]pluginRunState), runLimit: defaultPluginAdapterRunLimit,
	}, nil
}

type pluginAdapterIdentity struct {
	grantID string
	runID   string
	role    string
}

func (pluginAdapterIdentity) String() string { return "[private callback identity; fields omitted]" }
func (i pluginAdapterIdentity) GoString() string {
	return i.String()
}
func (pluginAdapterIdentity) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}

// ServeHTTP implements the official v0.72.0 request shape: both the URL query
// and JSON envelope carry version/op. Every known operation performs a fresh
// load. Only path-authenticated requests reach Permit; only fully authorized
// non-Login operations reach observation. Login is pre-native-authentication
// credential evidence only and never creates, clears or restores run state.
func (a *PluginAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r == nil || r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writePluginAdapterResponse(w, true, "method_not_allowed")
		return
	}
	instanceID, presentedCredential, ok := parsePluginAdapterPath(r)
	if !ok {
		writePluginAdapterResponse(w, true, "path_authentication_failed")
		return
	}
	queryOp, ok := parsePluginAdapterQuery(r.URL.RawQuery)
	if !ok {
		writePluginAdapterResponse(w, true, "invalid_query")
		return
	}
	if r.Body == nil {
		writePluginAdapterResponse(w, true, "invalid_body")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPluginAdapterBodyBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxPluginAdapterBodyBytes {
		writePluginAdapterResponse(w, true, "invalid_body")
		return
	}
	request, ok := parsePluginAdapterEnvelope(body)
	if !ok {
		writePluginAdapterResponse(w, true, "invalid_envelope")
		return
	}
	if queryOp != request.Op {
		writePluginAdapterResponse(w, true, "invalid_query")
		return
	}
	if !supportedPluginAdapterOperation(request.Op) {
		writePluginAdapterResponse(w, true, "unsupported_operation")
		return
	}
	identity, ok := parsePluginAdapterIdentity(request.Op, request.Content)
	if !ok {
		writePluginAdapterResponse(w, true, "invalid_identity")
		return
	}

	snapshot, err := a.load(r.Context(), instanceID, identity.grantID, a.now())
	if err != nil {
		writePluginAdapterResponse(w, true, "authorization_unavailable")
		return
	}
	if !authenticatedPluginCredential(presentedCredential, snapshot.PluginCredential) {
		writePluginAdapterResponse(w, true, "path_authentication_failed")
		return
	}
	if !validPluginAdapterSnapshot(snapshot, instanceID, identity.grantID) {
		writePluginAdapterResponse(w, true, "authorization_unavailable")
		return
	}
	// The durable loader owns closing its read transaction before returning.
	// Permit is deliberately after that return and before Policy.AuthorizeAt.
	if err := a.permit(snapshot); err != nil {
		writePluginAdapterResponse(w, true, "runtime_permit_denied")
		return
	}
	decision := snapshot.Policy.AuthorizeAt(request.Op, request.Content, a.now())
	if !decision.Allowed {
		reason := decision.Reason
		if reason == "" {
			reason = "policy_denied"
		}
		writePluginAdapterResponse(w, true, reason)
		return
	}
	if request.Op == "Login" {
		writePluginAdapterResponse(w, false, "")
		return
	}
	if !decision.ControlObserved || identity.runID == "" {
		writePluginAdapterResponse(w, true, "invalid_identity")
		return
	}
	binding := ControlBinding{
		OwnerID: snapshot.OwnerID, ServiceID: snapshot.ServiceID, InstanceID: instanceID,
		Binding: snapshot.Binding, InstanceGeneration: snapshot.InstanceGeneration,
		InstanceRevocationEpoch: snapshot.InstanceRevocationEpoch, Role: identity.role,
	}
	key := pluginRunKey{instanceID: instanceID, runID: identity.runID}
	reason, teardownBinding, requestTeardown := a.observePluginRun(key, binding)
	if requestTeardown {
		// The old observation is already fenced under the mutex. It is the control
		// that may have forwarded traffic; the conflicting incoming request is
		// denied. This request is never an acknowledgement of teardown completion.
		a.requestTeardown(r.Context(), teardownBinding, pluginAdapterConflictReason)
	}
	if reason != "" {
		writePluginAdapterResponse(w, true, reason)
		return
	}
	writePluginAdapterResponse(w, false, "")
}

func parsePluginAdapterPath(r *http.Request) (string, string, bool) {
	if r.URL == nil || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.Opaque != "" || r.URL.EscapedPath() != r.URL.Path {
		return "", "", false
	}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) != 4 || parts[0] != "" || parts[1] != PrivatePurpose || !privateID(parts[2]) || len(parts[3]) != 64 {
		return "", "", false
	}
	decoded, err := hex.DecodeString(parts[3])
	if err != nil || len(decoded) != 32 {
		return "", "", false
	}
	return parts[2], parts[3], true
}

func parsePluginAdapterQuery(raw string) (string, bool) {
	// ParseQuery reports malformed escapes and semicolons. Unlike URL.Query, its
	// error is not discarded. Empty segments are not an official Encode shape.
	if raw == "" {
		return "", false
	}
	segments := strings.Split(raw, "&")
	if len(segments) != 2 || segments[0] == "" || segments[1] == "" {
		return "", false
	}
	values, err := url.ParseQuery(raw)
	if err != nil || len(values) != 2 || len(values["op"]) != 1 || len(values["version"]) != 1 {
		return "", false
	}
	if values["version"][0] != pluginAdapterProtocolVersion || values["op"][0] == "" {
		return "", false
	}
	return values["op"][0], true
}

func parsePluginAdapterEnvelope(body []byte) (pluginAdapterRequest, bool) {
	if !validSinglePluginJSON(body) {
		return pluginAdapterRequest{}, false
	}
	// encoding/json matches struct fields case-insensitively. Check the raw key
	// set as well so only the exact wire names version/op/content are accepted.
	var envelopeFields map[string]json.RawMessage
	if json.Unmarshal(body, &envelopeFields) != nil || len(envelopeFields) != 3 {
		return pluginAdapterRequest{}, false
	}
	for _, name := range []string{"version", "op", "content"} {
		if _, exists := envelopeFields[name]; !exists {
			return pluginAdapterRequest{}, false
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request pluginAdapterRequest
	if err := decoder.Decode(&request); err != nil || request.Version != pluginAdapterProtocolVersion || request.Op == "" {
		return pluginAdapterRequest{}, false
	}
	content := bytes.TrimSpace(request.Content)
	if len(content) < 2 || content[0] != '{' {
		return pluginAdapterRequest{}, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(content, &fields); err != nil || fields == nil {
		return pluginAdapterRequest{}, false
	}
	return request, true
}

// validSinglePluginJSON rejects duplicate keys at every object level, malformed
// JSON and trailing values. Content fields themselves remain version-tolerant;
// Policy.AuthorizeAt validates every security-relevant field for each operation.
func validSinglePluginJSON(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if !consumePluginJSONValue(decoder) {
		return false
	}
	var trailing json.RawMessage
	return decoder.Decode(&trailing) == io.EOF
}

func consumePluginJSONValue(decoder *json.Decoder) bool {
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		return true
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return false
			}
			key, ok := keyToken.(string)
			if !ok {
				return false
			}
			if _, duplicate := seen[key]; duplicate {
				return false
			}
			seen[key] = struct{}{}
			if !consumePluginJSONValue(decoder) {
				return false
			}
		}
	case '[':
		for decoder.More() {
			if !consumePluginJSONValue(decoder) {
				return false
			}
		}
	default:
		return false
	}
	closing, err := decoder.Token()
	expected := json.Delim('}')
	if delimiter == '[' {
		expected = json.Delim(']')
	}
	return err == nil && closing == expected
}

func supportedPluginAdapterOperation(op string) bool {
	switch op {
	case "Login", "NewProxy", "CloseProxy", "Ping", "NewWorkConn", "NewUserConn":
		return true
	default:
		return false
	}
}

func parsePluginAdapterIdentity(op string, content json.RawMessage) (pluginAdapterIdentity, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(content, &fields) != nil {
		return pluginAdapterIdentity{}, false
	}
	identityFields := fields
	if op != "Login" {
		var nested map[string]json.RawMessage
		rawUser, exists := fields["user"]
		if !exists || json.Unmarshal(rawUser, &nested) != nil || nested == nil {
			return pluginAdapterIdentity{}, false
		}
		identityFields = nested
	}
	var user string
	if rawUser, exists := identityFields["user"]; !exists || json.Unmarshal(rawUser, &user) != nil || user == "" {
		return pluginAdapterIdentity{}, false
	}
	var metas map[string]string
	if rawMetas, exists := identityFields["metas"]; !exists || json.Unmarshal(rawMetas, &metas) != nil || metas == nil {
		return pluginAdapterIdentity{}, false
	}
	identity := pluginAdapterIdentity{grantID: metas["grant_id"], role: metas["role"]}
	if !privateID(identity.grantID) || (identity.role != "provider" && identity.role != "visitor") {
		return pluginAdapterIdentity{}, false
	}
	if rawRunID, exists := identityFields["run_id"]; exists && json.Unmarshal(rawRunID, &identity.runID) != nil {
		return pluginAdapterIdentity{}, false
	}
	if op != "Login" && identity.runID == "" {
		return pluginAdapterIdentity{}, false
	}
	return identity, true
}

func authenticatedPluginCredential(presented string, expected PrivateSecret) bool {
	if !validPrivateSecret(expected) || len(presented) != 64 {
		return false
	}
	presentedBytes, err := hex.DecodeString(presented)
	if err != nil || len(presentedBytes) != 32 {
		return false
	}
	expectedBytes, err := hex.DecodeString(expected.Value)
	if err != nil || len(expectedBytes) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(presentedBytes, expectedBytes) == 1
}

func samePluginAdapterSecretValue(a, b string) bool {
	decodedA, errA := hex.DecodeString(a)
	decodedB, errB := hex.DecodeString(b)
	return errA == nil && errB == nil && len(decodedA) == 32 && len(decodedB) == 32 &&
		subtle.ConstantTimeCompare(decodedA, decodedB) == 1
}

func validPluginAdapterSnapshot(snapshot AuthorizationSnapshot, instanceID, grantID string) bool {
	policy, binding := snapshot.Policy, snapshot.Binding
	for _, credential := range []PrivateSecret{policy.ProviderCredential, policy.VisitorCredential, policy.GrantSecret} {
		if snapshot.PluginCredential.Ref == credential.Ref || samePluginAdapterSecretValue(snapshot.PluginCredential.Value, credential.Value) {
			return false
		}
	}
	return policy.InstanceID == instanceID && policy.GrantID == grantID &&
		binding.GrantID == policy.GrantID && binding.DeviceID == policy.DeviceID &&
		binding.ClientID == policy.ClientID && binding.Epoch == policy.Epoch &&
		validRuntimeBinding(binding) && snapshot.InstanceGeneration > 0 &&
		snapshot.InstanceRevocationEpoch > 0 && strings.TrimSpace(snapshot.OwnerID) != "" &&
		strings.TrimSpace(snapshot.ServiceID) != ""
}

// observePluginRun installs a permanent fence before returning the previously
// observed binding for a teardown request. Map entries are never evicted.
// Saturation latches fail-closed, including for old keys; a later conflict on an
// existing key still becomes fenced before denial. The incoming binding is never
// returned as the teardown target.
func (a *PluginAdapter) observePluginRun(key pluginRunKey, binding ControlBinding) (string, ControlBinding, bool) {
	a.mu.Lock()
	state, exists := a.runs[key]
	if exists && state.fenced {
		a.mu.Unlock()
		return "run_id_fenced", ControlBinding{}, false
	}
	if exists && state.binding != binding {
		observed := state.binding
		state.fenced = true
		a.runs[key] = state
		a.mu.Unlock()
		return pluginAdapterConflictReason, observed, true
	}
	if a.runStateSaturated {
		a.mu.Unlock()
		return "run_state_saturated", ControlBinding{}, false
	}
	if !exists {
		if a.runLimit <= 0 || len(a.runs) >= a.runLimit {
			a.runStateSaturated = true
			a.mu.Unlock()
			return "run_state_saturated", ControlBinding{}, false
		}
		a.runs[key] = pluginRunState{binding: binding}
	}
	a.mu.Unlock()
	return "", ControlBinding{}, false
}

func writePluginAdapterResponse(w http.ResponseWriter, reject bool, reason string) {
	if !reject {
		reason = ""
	}
	_ = json.NewEncoder(w).Encode(pluginAdapterResponse{Reject: reject, RejectReason: reason, Unchange: true})
}
