package privateaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	adapterTestPluginSecret    = "0000000000000000000000000000000000000000000000000000000000000001"
	adapterTestProviderSecret  = "0000000000000000000000000000000000000000000000000000000000000002"
	adapterTestVisitorSecret   = "0000000000000000000000000000000000000000000000000000000000000003"
	adapterTestGrantSecret     = "0000000000000000000000000000000000000000000000000000000000000004"
	adapterTestAdmissionSecret = "0000000000000000000000000000000000000000000000000000000000000005"
	adapterTestAdminSecret     = "0000000000000000000000000000000000000000000000000000000000000006"
	adapterTestRunID           = "sensitive-run-id-must-not-escape"
)

var adapterTestNow = time.Date(2026, time.December, 4, 1, 2, 3, 0, time.UTC)

type adapterLoadCall struct {
	instanceID string
	grantID    string
	now        time.Time
}

type adapterHarness struct {
	fixedNow time.Time

	mu              sync.Mutex
	snapshot        AuthorizationSnapshot
	snapshots       map[string]AuthorizationSnapshot
	instances       map[string]AuthorizationSnapshot
	loadErr         error
	permitErr       error
	permitCheck     func(AuthorizationSnapshot) error
	loads           []adapterLoadCall
	permits         int
	teardowns       []ControlBinding
	teardownReasons []string
	onTeardown      func()

	adapter *PluginAdapter
}

func adapterTestSnapshot() AuthorizationSnapshot {
	policy := Policy{
		Purpose: PrivatePurpose, InstanceID: "instance-a", DeviceID: "device-a",
		ClientID: "client-a", GrantID: "grant-a", Epoch: 8,
		ProviderCredential: PrivateSecret{Ref: "vault:provider-sensitive-ref", Value: adapterTestProviderSecret},
		VisitorCredential:  PrivateSecret{Ref: "vault:visitor-sensitive-ref", Value: adapterTestVisitorSecret},
		GrantSecret:        PrivateSecret{Ref: "vault:grant-sensitive-ref", Value: adapterTestGrantSecret},
		ExpiresAt:          adapterTestNow.Add(time.Hour),
	}
	return AuthorizationSnapshot{
		Policy:                  policy,
		PluginCredential:        PrivateSecret{Ref: "vault:plugin-sensitive-ref", Value: adapterTestPluginSecret},
		Binding:                 Binding{GrantID: "grant-a", ClientID: "client-a", DeviceID: "device-a", Epoch: 8, TargetIP: "192.0.2.10", TargetPort: 443},
		InstanceGeneration:      3,
		InstanceRevocationEpoch: 7,
		OwnerID:                 "owner-sensitive",
		ServiceID:               "service-sensitive",
	}
}

func newAdapterHarness(t *testing.T) *adapterHarness {
	t.Helper()
	h := &adapterHarness{fixedNow: adapterTestNow, snapshot: adapterTestSnapshot()}
	adapter, err := NewPluginAdapter(h.load, h.permit, h.requestTeardown)
	if err != nil {
		t.Fatalf("NewPluginAdapter: %v", err)
	}
	h.adapter = adapter
	h.adapter.now = func() time.Time { return h.fixedNow }
	return h
}

func (h *adapterHarness) load(_ context.Context, instanceID, grantID string, now time.Time) (AuthorizationSnapshot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loads = append(h.loads, adapterLoadCall{instanceID: instanceID, grantID: grantID, now: now})
	if h.loadErr != nil {
		return AuthorizationSnapshot{}, h.loadErr
	}
	if snapshot, ok := h.instances[instanceID]; ok {
		return snapshot, nil
	}
	if snapshot, ok := h.snapshots[grantID]; ok {
		return snapshot, nil
	}
	return h.snapshot, nil
}

func (h *adapterHarness) permit(snapshot AuthorizationSnapshot) error {
	h.mu.Lock()
	h.permits++
	err := h.permitErr
	check := h.permitCheck
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if check != nil {
		return check(snapshot)
	}
	return nil
}

func (h *adapterHarness) requestTeardown(_ context.Context, binding ControlBinding, reason string) {
	h.mu.Lock()
	h.teardowns = append(h.teardowns, binding)
	h.teardownReasons = append(h.teardownReasons, reason)
	h.mu.Unlock()
	if h.onTeardown != nil {
		h.onTeardown()
	}
}

func (h *adapterHarness) setSnapshot(snapshot AuthorizationSnapshot) {
	h.mu.Lock()
	h.snapshot = snapshot
	h.mu.Unlock()
}

func (h *adapterHarness) setPermitError(err error) {
	h.mu.Lock()
	h.permitErr = err
	h.mu.Unlock()
}

func (h *adapterHarness) counts() (loads, permits, teardowns int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.loads), h.permits, len(h.teardowns)
}

func adapterMetas(snapshot AuthorizationSnapshot, role string) map[string]string {
	credential := snapshot.Policy.ProviderCredential.Value
	if role == "visitor" {
		credential = snapshot.Policy.VisitorCredential.Value
	}
	return map[string]string{
		"purpose": PrivatePurpose, "instance_id": snapshot.Policy.InstanceID,
		"device_id": snapshot.Policy.DeviceID, "client_id": snapshot.Policy.ClientID,
		"grant_id": snapshot.Policy.GrantID, "epoch": fmt.Sprint(snapshot.Policy.Epoch),
		"role": role, "credential": credential,
	}
}

func adapterContent(snapshot AuthorizationSnapshot, op, role, runID string) map[string]any {
	user := ProviderUser(snapshot.Policy.DeviceID)
	if role == "visitor" {
		user = VisitorUser(snapshot.Policy.ClientID)
	}
	content := map[string]any{}
	if op == "Login" {
		content["user"] = user
		content["metas"] = adapterMetas(snapshot, role)
		content["run_id"] = runID
	} else {
		content["user"] = map[string]any{"user": user, "metas": adapterMetas(snapshot, role), "run_id": runID}
	}
	proxyName := ProviderUser(snapshot.Policy.DeviceID) + "." + GrantProxyName(snapshot.Policy.GrantID)
	switch op {
	case "NewProxy":
		content["proxy_name"] = proxyName
		content["proxy_type"] = "stcp"
		content["sk"] = snapshot.Policy.GrantSecret.Value
		content["allow_users"] = []string{VisitorUser(snapshot.Policy.ClientID)}
	case "CloseProxy":
		content["proxy_name"] = proxyName
	case "NewUserConn":
		content["proxy_name"] = proxyName
		content["proxy_type"] = "stcp"
	}
	return content
}

func adapterBody(t *testing.T, snapshot AuthorizationSnapshot, op, role, runID string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"version": "0.1.0", "op": op,
		"content": adapterContent(snapshot, op, role, runID),
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return body
}

func (h *adapterHarness) rawRequest(t *testing.T, snapshot AuthorizationSnapshot, op, rawPath, rawQuery string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, rawPath+"?"+rawQuery, bytes.NewReader(body))
	recorder := httptest.NewRecorder()
	h.adapter.ServeHTTP(recorder, request)
	return recorder
}

func (h *adapterHarness) call(t *testing.T, snapshot AuthorizationSnapshot, op, role, runID string) *httptest.ResponseRecorder {
	t.Helper()
	query := url.Values{"version": {"0.1.0"}, "op": {op}}.Encode()
	path := "/private-access/" + snapshot.Policy.InstanceID + "/" + snapshot.PluginCredential.Value
	return h.rawRequest(t, snapshot, op, path, query, adapterBody(t, snapshot, op, role, runID))
}

func decodeAdapterResponse(t *testing.T, recorder *httptest.ResponseRecorder) (map[string]json.RawMessage, bool, string, bool) {
	t.Helper()
	if recorder.Code != http.StatusOK {
		t.Fatalf("HTTP status=%d, want 200", recorder.Code)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(recorder.Body.Bytes(), &fields); err != nil {
		t.Fatalf("response is not one JSON object: %v", err)
	}
	var response struct {
		Reject       bool   `json:"reject"`
		RejectReason string `json:"reject_reason"`
		Unchange     bool   `json:"unchange"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return fields, response.Reject, response.RejectReason, response.Unchange
}

func assertAdapterAllowed(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	fields, reject, reason, unchange := decodeAdapterResponse(t, recorder)
	if reject || reason != "" || !unchange || len(fields) != 2 || fields["reject"] == nil || fields["unchange"] == nil {
		t.Fatalf("response=%s, want only reject=false/unchange=true", recorder.Body.String())
	}
}

func assertAdapterDenied(t *testing.T, recorder *httptest.ResponseRecorder, wantReason string) {
	t.Helper()
	fields, reject, reason, unchange := decodeAdapterResponse(t, recorder)
	if !reject || reason != wantReason || !unchange || len(fields) != 3 {
		t.Fatalf("response=%s, want reject=true/unchange=true/reason=%q", recorder.Body.String(), wantReason)
	}
}

func TestPluginAdapterOfficialQueryAndFreshLoadForSixOperations(t *testing.T) {
	h := newAdapterHarness(t)
	operations := []string{"Login", "NewProxy", "CloseProxy", "Ping", "NewWorkConn", "NewUserConn"}
	for i, op := range operations {
		body := adapterBody(t, h.snapshot, op, "provider", adapterTestRunID)
		query := "version=0.1.0&op=" + op
		if i%2 == 0 {
			query = "op=" + op + "&version=0.1.0"
		}
		path := "/private-access/instance-a/" + adapterTestPluginSecret
		assertAdapterAllowed(t, h.rawRequest(t, h.snapshot, op, path, query, body))
		loads, permits, teardowns := h.counts()
		if loads != i+1 || permits != i+1 || teardowns != 0 {
			t.Fatalf("%s loads/permits/teardowns=%d/%d/%d", op, loads, permits, teardowns)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, call := range h.loads {
		if call.instanceID != "instance-a" || call.grantID != "grant-a" || !call.now.Equal(adapterTestNow) {
			t.Fatalf("load %d received instance/grant/time mismatch", i)
		}
	}
}

func TestPluginAdapterStrictQueryEnvelopeAndBody(t *testing.T) {
	t.Run("query", func(t *testing.T) {
		tests := []struct{ name, query string }{
			{"missing", ""},
			{"missing version", "op=Login"},
			{"missing op", "version=0.1.0"},
			{"unknown", "version=0.1.0&op=Login&unknown=x"},
			{"duplicate op", "version=0.1.0&op=Login&op=Login"},
			{"duplicate version", "version=0.1.0&version=0.1.0&op=Login"},
			{"body mismatch", "version=0.1.0&op=Ping"},
			{"wrong version", "version=0.0.9&op=Login"},
			{"bad escape", "version=0.1.0&op=%zz"},
			{"semicolon", "version=0.1.0;op=Login"},
			{"empty segment", "version=0.1.0&&op=Login"},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				h := newAdapterHarness(t)
				body := adapterBody(t, h.snapshot, "Login", "provider", adapterTestRunID)
				recorder := h.rawRequest(t, h.snapshot, "Login", "/private-access/instance-a/"+adapterTestPluginSecret, test.query, body)
				assertAdapterDenied(t, recorder, "invalid_query")
				_, permits, teardowns := h.counts()
				if permits != 0 || teardowns != 0 || len(h.adapter.runs) != 0 {
					t.Fatal("invalid query reached permit, teardown or run state")
				}
			})
		}
	})

	t.Run("method", func(t *testing.T) {
		h := newAdapterHarness(t)
		request := httptest.NewRequest(http.MethodGet, "/private-access/instance-a/"+adapterTestPluginSecret+"?version=0.1.0&op=Login", nil)
		recorder := httptest.NewRecorder()
		h.adapter.ServeHTTP(recorder, request)
		assertAdapterDenied(t, recorder, "method_not_allowed")
		if loads, permits, teardowns := h.counts(); loads != 0 || permits != 0 || teardowns != 0 {
			t.Fatal("non-POST reached loader, permit or teardown")
		}
	})

	t.Run("envelope and content", func(t *testing.T) {
		loginContent := string(adapterBody(t, adapterTestSnapshot(), "Login", "provider", adapterTestRunID))
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal([]byte(loginContent), &envelope); err != nil {
			t.Fatal(err)
		}
		content := string(envelope["content"])
		tests := []struct {
			name string
			body string
		}{
			{"empty", ""},
			{"invalid json", `{"version":`},
			{"two values", `{"version":"0.1.0","op":"Login","content":{}} {}`},
			{"duplicate top level", `{"version":"0.1.0","op":"Login","op":"Ping","content":` + content + `}`},
			{"duplicate nested", `{"version":"0.1.0","op":"Login","content":{"user":"provider_device-a","user":"provider_device-a","metas":{}}}`},
			{"unknown top level", `{"version":"0.1.0","op":"Login","content":` + content + `,"extra":true}`},
			{"case variant top level", `{"Version":"0.1.0","op":"Login","content":` + content + `}`},
			{"missing content", `{"version":"0.1.0","op":"Login"}`},
			{"null content", `{"version":"0.1.0","op":"Login","content":null}`},
			{"array content", `{"version":"0.1.0","op":"Login","content":[]}`},
			{"nonLogin top-level fallback", `{"version":"0.1.0","op":"Ping","content":` + content + `}`},
			{"unknown operation", `{"version":"0.1.0","op":"NewVisitor","content":{}}`},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				h := newAdapterHarness(t)
				op := "Login"
				if strings.Contains(test.body, `"op":"Ping"`) {
					op = "Ping"
				} else if strings.Contains(test.body, `"op":"NewVisitor"`) {
					op = "NewVisitor"
				}
				query := "version=0.1.0&op=" + op
				recorder := h.rawRequest(t, h.snapshot, op, "/private-access/instance-a/"+adapterTestPluginSecret, query, []byte(test.body))
				want := "invalid_envelope"
				if test.name == "empty" {
					want = "invalid_body"
				} else if test.name == "nonLogin top-level fallback" {
					want = "invalid_identity"
				} else if test.name == "unknown operation" {
					want = "unsupported_operation"
				}
				assertAdapterDenied(t, recorder, want)
				if _, permits, teardowns := h.counts(); permits != 0 || teardowns != 0 || len(h.adapter.runs) != 0 {
					t.Fatal("bad envelope reached permit, teardown or run state")
				}
			})
		}
	})

	t.Run("size boundary", func(t *testing.T) {
		h := newAdapterHarness(t)
		content := adapterContent(h.snapshot, "Login", "provider", adapterTestRunID)
		content["padding"] = ""
		body := adapterBody(t, h.snapshot, "Login", "provider", adapterTestRunID)
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
		decoded["content"] = content
		body, _ = json.Marshal(decoded)
		padding := maxPluginAdapterBodyBytes - len(body)
		content["padding"] = strings.Repeat("x", padding)
		decoded["content"] = content
		body, _ = json.Marshal(decoded)
		if len(body) != maxPluginAdapterBodyBytes {
			t.Fatalf("fixture size=%d, want %d", len(body), maxPluginAdapterBodyBytes)
		}
		query := "version=0.1.0&op=Login"
		path := "/private-access/instance-a/" + adapterTestPluginSecret
		assertAdapterAllowed(t, h.rawRequest(t, h.snapshot, "Login", path, query, body))
		content["padding"] = strings.Repeat("x", padding+1)
		decoded["content"] = content
		tooLarge, _ := json.Marshal(decoded)
		if len(tooLarge) != maxPluginAdapterBodyBytes+1 {
			t.Fatalf("oversize fixture=%d, want %d", len(tooLarge), maxPluginAdapterBodyBytes+1)
		}
		assertAdapterDenied(t, h.rawRequest(t, h.snapshot, "Login", path, query, tooLarge), "invalid_body")
	})
}

func TestPluginAdapterPathAuthenticationAndSecretSubstitution(t *testing.T) {
	validBody := func() []byte { return adapterBody(t, adapterTestSnapshot(), "Login", "provider", adapterTestRunID) }
	tests := []struct {
		name       string
		path       string
		shouldLoad bool
	}{
		{"missing secret", "/private-access/instance-a", false},
		{"trailing slash", "/private-access/instance-a/" + adapterTestPluginSecret + "/", false},
		{"extra segment", "/private-access/instance-a/" + adapterTestPluginSecret + "/extra", false},
		{"short secret", "/private-access/instance-a/abcd", false},
		{"non hex", "/private-access/instance-a/" + strings.Repeat("z", 64), false},
		{"escaped credential", "/private-access/instance-a/%30" + adapterTestPluginSecret[1:], false},
		{"admission token", "/private-access/instance-a/" + adapterTestAdmissionSecret, true},
		{"provider credential", "/private-access/instance-a/" + adapterTestProviderSecret, true},
		{"visitor credential", "/private-access/instance-a/" + adapterTestVisitorSecret, true},
		{"grant secret", "/private-access/instance-a/" + adapterTestGrantSecret, true},
		{"admin secret", "/private-access/instance-a/" + adapterTestAdminSecret, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newAdapterHarness(t)
			h.setPermitError(errors.New("permit must not latch for unauthenticated path"))
			recorder := h.rawRequest(t, h.snapshot, "Login", test.path, "version=0.1.0&op=Login", validBody())
			assertAdapterDenied(t, recorder, "path_authentication_failed")
			loads, permits, teardowns := h.counts()
			if (loads == 1) != test.shouldLoad || permits != 0 || teardowns != 0 || len(h.adapter.runs) != 0 {
				t.Fatalf("loads=%d permits=%d teardowns=%d runs=%d", loads, permits, teardowns, len(h.adapter.runs))
			}
			for _, canary := range []string{adapterTestPluginSecret, adapterTestAdmissionSecret, adapterTestProviderSecret, adapterTestVisitorSecret, adapterTestGrantSecret, adapterTestAdminSecret, adapterTestRunID} {
				if strings.Contains(recorder.Body.String(), canary) {
					t.Fatal("path denial leaked a secret or RunID")
				}
			}
		})
	}

	t.Run("explicit RawPath and fragment", func(t *testing.T) {
		for _, test := range []struct{ name, target string }{
			{"RawPath", "/private-access/instance-a/" + adapterTestPluginSecret + "?version=0.1.0&op=Login"},
			{"fragment", "/private-access/instance-a/" + adapterTestPluginSecret + "?version=0.1.0&op=Login#sensitive-fragment"},
		} {
			t.Run(test.name, func(t *testing.T) {
				h := newAdapterHarness(t)
				request := httptest.NewRequest(http.MethodPost, test.target, bytes.NewReader(validBody()))
				if test.name == "RawPath" {
					request.URL.RawPath = request.URL.Path
				} else {
					request.URL.RawQuery = "version=0.1.0&op=Login"
					request.URL.Fragment = "sensitive-fragment"
				}
				recorder := httptest.NewRecorder()
				h.adapter.ServeHTTP(recorder, request)
				assertAdapterDenied(t, recorder, "path_authentication_failed")
				if loads, permits, teardowns := h.counts(); loads != 0 || permits != 0 || teardowns != 0 {
					t.Fatal("non-canonical URL reached loader, permit or teardown")
				}
			})
		}
	})
}

func TestPluginAdapterNilDependenciesAndPermitDenyAllOperations(t *testing.T) {
	validSnapshot := adapterTestSnapshot()
	load := AuthorizationLoaderFunc(func(context.Context, string, string, time.Time) (AuthorizationSnapshot, error) {
		return validSnapshot, nil
	})
	permit := RuntimePermitFunc(func(AuthorizationSnapshot) error { return nil })
	teardown := RequestTeardownFunc(func(context.Context, ControlBinding, string) {})
	for _, test := range []struct {
		name     string
		load     AuthorizationLoaderFunc
		permit   RuntimePermitFunc
		teardown RequestTeardownFunc
	}{
		{"nil load", nil, permit, teardown},
		{"nil permit", load, nil, teardown},
		{"nil teardown", load, permit, nil},
		{"all nil", nil, nil, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			adapter, err := NewPluginAdapter(test.load, test.permit, test.teardown)
			if adapter != nil || !errors.Is(err, ErrPluginAdapterConfiguration) {
				t.Fatalf("adapter=%v err=%v, want fixed configuration error", adapter, err)
			}
		})
	}

	denials := []string{"process_restarted", "lease_not_issued", "monotonic_deadline_elapsed", "revocation_observed", "permit_withdrawn", "runtime_unavailable"}
	operations := []string{"Login", "NewProxy", "CloseProxy", "Ping", "NewWorkConn", "NewUserConn"}
	for i, op := range operations {
		t.Run(op, func(t *testing.T) {
			h := newAdapterHarness(t)
			h.setPermitError(errors.New(denials[i] + " secret=" + adapterTestPluginSecret + " run=" + adapterTestRunID + " raw=https://invalid.example/private"))
			assertAdapterDenied(t, h.call(t, h.snapshot, op, "provider", adapterTestRunID), "runtime_permit_denied")
			loads, permits, teardowns := h.counts()
			if loads != 1 || permits != 1 || teardowns != 0 || len(h.adapter.runs) != 0 {
				t.Fatalf("loads=%d permits=%d teardowns=%d runs=%d", loads, permits, teardowns, len(h.adapter.runs))
			}
		})
	}

	t.Run("load failure", func(t *testing.T) {
		h := newAdapterHarness(t)
		h.mu.Lock()
		h.loadErr = errors.New("raw=https://invalid.example/private ref=vault:plugin-sensitive-ref secret=" + adapterTestPluginSecret)
		h.mu.Unlock()
		recorder := h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID)
		assertAdapterDenied(t, recorder, "authorization_unavailable")
		if loads, permits, teardowns := h.counts(); loads != 1 || permits != 0 || teardowns != 0 || len(h.adapter.runs) != 0 {
			t.Fatalf("loads=%d permits=%d teardowns=%d runs=%d", loads, permits, teardowns, len(h.adapter.runs))
		}
		if strings.Contains(recorder.Body.String(), "vault:") || strings.Contains(recorder.Body.String(), adapterTestPluginSecret) {
			t.Fatal("load denial exposed internal error details")
		}
	})

	t.Run("permit precedes wall policy", func(t *testing.T) {
		h := newAdapterHarness(t)
		expired := adapterTestSnapshot()
		expired.Policy.ExpiresAt = adapterTestNow
		h.setSnapshot(expired)
		h.setPermitError(errors.New("monotonic runtime unavailable"))
		assertAdapterDenied(t, h.call(t, expired, "Ping", "provider", adapterTestRunID), "runtime_permit_denied")
		if loads, permits, _ := h.counts(); loads != 1 || permits != 1 {
			t.Fatalf("loads=%d permits=%d", loads, permits)
		}
	})
}

func TestPluginAdapterFreshRevocationEpochAndTarget(t *testing.T) {
	t.Run("revocation", func(t *testing.T) {
		h := newAdapterHarness(t)
		assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
		updated := adapterTestSnapshot()
		updated.Policy.Revoked = true
		h.setSnapshot(updated)
		assertAdapterDenied(t, h.call(t, updated, "Ping", "provider", adapterTestRunID), "policy_unavailable")
		if loads, permits, teardowns := h.counts(); loads != 2 || permits != 2 || teardowns != 0 {
			t.Fatalf("loads=%d permits=%d teardowns=%d", loads, permits, teardowns)
		}
	})

	t.Run("grant epoch", func(t *testing.T) {
		h := newAdapterHarness(t)
		assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
		updated := adapterTestSnapshot()
		updated.Policy.Epoch = 9
		updated.Binding.Epoch = 9
		h.setSnapshot(updated)
		assertAdapterDenied(t, h.call(t, updated, "Ping", "provider", adapterTestRunID), "run_identity_conflict")
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.teardowns) != 1 || h.teardownReasons[0] != "run_identity_conflict" {
			t.Fatalf("teardowns=%d reasons=%v", len(h.teardowns), h.teardownReasons)
		}
		binding := h.teardowns[0]
		if binding.Role != "provider" || binding.Binding.Epoch != 8 || binding.InstanceGeneration != 3 || binding.InstanceRevocationEpoch != 7 || binding.OwnerID != "owner-sensitive" || binding.ServiceID != "service-sensitive" {
			t.Fatal("teardown did not preserve the old observed role/epoch/instance counters/ownership")
		}
	})

	t.Run("target", func(t *testing.T) {
		h := newAdapterHarness(t)
		assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
		updated := adapterTestSnapshot()
		updated.Binding.TargetIP = "192.0.2.11"
		h.setSnapshot(updated)
		assertAdapterDenied(t, h.call(t, updated, "NewWorkConn", "provider", adapterTestRunID), "run_identity_conflict")
		if _, _, teardowns := h.counts(); teardowns != 1 {
			t.Fatalf("teardowns=%d", teardowns)
		}
	})

	t.Run("role", func(t *testing.T) {
		h := newAdapterHarness(t)
		assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
		assertAdapterDenied(t, h.call(t, h.snapshot, "Ping", "visitor", adapterTestRunID), "run_identity_conflict")
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.teardowns) != 1 || h.teardowns[0].Role != "provider" {
			t.Fatal("role conflict did not request teardown of the previously observed provider")
		}
	})
}

func TestPluginAdapterConflictTeardownTargetsObservedBinding(t *testing.T) {
	tests := []struct {
		name         string
		incomingRole string
		mutate       func(*AuthorizationSnapshot)
	}{
		{"epoch 8 to 9", "provider", func(s *AuthorizationSnapshot) { s.Policy.Epoch = 9; s.Binding.Epoch = 9 }},
		{"provider to visitor", "visitor", func(*AuthorizationSnapshot) {}},
		{"cross grant", "provider", func(s *AuthorizationSnapshot) { s.Policy.GrantID = "grant-b"; s.Binding.GrantID = "grant-b" }},
		{"target", "provider", func(s *AuthorizationSnapshot) { s.Binding.TargetIP = "192.0.2.11"; s.Binding.TargetPort = 8443 }},
		{"owner", "provider", func(s *AuthorizationSnapshot) { s.OwnerID = "owner-b" }},
		{"service", "provider", func(s *AuthorizationSnapshot) { s.ServiceID = "service-b" }},
		{"instance generation", "provider", func(s *AuthorizationSnapshot) { s.InstanceGeneration = 4 }},
		{"instance revocation epoch", "provider", func(s *AuthorizationSnapshot) { s.InstanceRevocationEpoch = 8 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newAdapterHarness(t)
			original := adapterTestSnapshot()
			assertAdapterAllowed(t, h.call(t, original, "Ping", "provider", adapterTestRunID))
			want := ControlBinding{
				OwnerID: original.OwnerID, ServiceID: original.ServiceID, InstanceID: original.Policy.InstanceID,
				Binding: original.Binding, InstanceGeneration: original.InstanceGeneration,
				InstanceRevocationEpoch: original.InstanceRevocationEpoch, Role: "provider",
			}
			incoming := adapterTestSnapshot()
			test.mutate(&incoming)
			h.setSnapshot(incoming)
			assertAdapterDenied(t, h.call(t, incoming, "Ping", test.incomingRole, adapterTestRunID), "run_identity_conflict")
			h.mu.Lock()
			if len(h.teardowns) != 1 || h.teardownReasons[0] != "run_identity_conflict" {
				h.mu.Unlock()
				t.Fatal("conflict did not make exactly one fixed-reason teardown request")
			}
			got := h.teardowns[0]
			h.mu.Unlock()
			if got != want {
				t.Fatal("teardown did not target the complete previously observed control binding")
			}
			state := h.adapter.runs[pluginRunKey{instanceID: original.Policy.InstanceID, runID: adapterTestRunID}]
			if !state.fenced || state.binding != want {
				t.Fatal("conflict did not retain and fence the original observation")
			}
		})
	}
}

func TestPluginAdapterLoginAndCloseProxyDoNotMutateRunState(t *testing.T) {
	h := newAdapterHarness(t)
	for _, runID := range []string{"", "arbitrary-client-run", adapterTestRunID} {
		assertAdapterAllowed(t, h.call(t, h.snapshot, "Login", "provider", runID))
		if len(h.adapter.runs) != 0 {
			t.Fatal("Login created run state")
		}
	}
	assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
	assertAdapterAllowed(t, h.call(t, h.snapshot, "Login", "provider", "another-arbitrary-run"))
	assertAdapterAllowed(t, h.call(t, h.snapshot, "CloseProxy", "provider", adapterTestRunID))
	if len(h.adapter.runs) != 1 {
		t.Fatalf("runs=%d, Login/CloseProxy changed observation lifecycle", len(h.adapter.runs))
	}
	assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
	if _, _, teardowns := h.counts(); teardowns != 0 {
		t.Fatal("idempotent observation requested teardown")
	}
}

func TestPluginAdapterConflictIsPermanentAndHookIsOutsideLock(t *testing.T) {
	h := newAdapterHarness(t)
	assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
	updated := adapterTestSnapshot()
	updated.Binding.TargetPort = 8443
	h.setSnapshot(updated)
	h.onTeardown = func() {
		// A separate observation reenters the handler synchronously. Holding the
		// observation mutex while invoking this hook would deadlock this test.
		assertAdapterAllowed(t, h.call(t, updated, "NewWorkConn", "provider", "independent-reentrant-run"))
	}
	recorder := h.call(t, updated, "Ping", "provider", adapterTestRunID)
	assertAdapterDenied(t, recorder, "run_identity_conflict")
	for _, canary := range []string{adapterTestRunID, updated.Binding.TargetIP, "8443", updated.OwnerID, updated.ServiceID, adapterTestPluginSecret} {
		if strings.Contains(recorder.Body.String(), canary) {
			t.Fatalf("conflict response leaked %q", canary)
		}
	}
	assertAdapterDenied(t, h.call(t, updated, "CloseProxy", "provider", adapterTestRunID), "run_id_fenced")
	assertAdapterAllowed(t, h.call(t, updated, "Login", "provider", adapterTestRunID))
	assertAdapterDenied(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID), "run_id_fenced")
	assertAdapterDenied(t, h.call(t, updated, "Ping", "provider", adapterTestRunID), "run_id_fenced")
	if _, _, teardowns := h.counts(); teardowns != 1 {
		t.Fatalf("teardowns=%d, fenced requests must not repeat successful ACK or hooks", teardowns)
	}
}

func TestPluginAdapterCrossInstanceRunIDAndConcurrentConflict(t *testing.T) {
	t.Run("cross instance", func(t *testing.T) {
		h := newAdapterHarness(t)
		other := adapterTestSnapshot()
		other.Policy.InstanceID = "instance-b"
		other.PluginCredential = PrivateSecret{Ref: "vault:other-plugin-sensitive-ref", Value: "0000000000000000000000000000000000000000000000000000000000000007"}
		h.mu.Lock()
		h.instances = map[string]AuthorizationSnapshot{"instance-a": h.snapshot, "instance-b": other}
		h.mu.Unlock()
		assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", adapterTestRunID))
		assertAdapterAllowed(t, h.call(t, other, "Ping", "provider", adapterTestRunID))
		if len(h.adapter.runs) != 2 {
			t.Fatalf("runs=%d, same RunID in another instance must be independent", len(h.adapter.runs))
		}
		if _, _, teardowns := h.counts(); teardowns != 0 {
			t.Fatal("cross-instance RunID caused teardown")
		}
	})

	t.Run("concurrent conflict", func(t *testing.T) {
		for round := 0; round < 16; round++ {
			h := newAdapterHarness(t)
			first := adapterTestSnapshot()
			second := adapterTestSnapshot()
			second.Policy.GrantID = "grant-b"
			second.Binding.GrantID = "grant-b"
			second.Policy.GrantSecret = PrivateSecret{Ref: "vault:grant-b-sensitive-ref", Value: "0000000000000000000000000000000000000000000000000000000000000008"}
			h.mu.Lock()
			h.snapshots = map[string]AuthorizationSnapshot{"grant-a": first, "grant-b": second}
			h.mu.Unlock()
			start := make(chan struct{})
			responses := make(chan *httptest.ResponseRecorder, 2)
			var workers sync.WaitGroup
			for _, snapshot := range []AuthorizationSnapshot{first, second} {
				snapshot := snapshot
				workers.Add(1)
				go func() {
					defer workers.Done()
					<-start
					responses <- h.call(t, snapshot, "Ping", "provider", adapterTestRunID)
				}()
			}
			close(start)
			workers.Wait()
			close(responses)
			allowed, denied := 0, 0
			for response := range responses {
				_, reject, reason, _ := decodeAdapterResponse(t, response)
				if !reject {
					allowed++
				} else if reason == "run_identity_conflict" {
					denied++
				} else {
					t.Fatalf("unexpected denial=%q", reason)
				}
			}
			if allowed != 1 || denied != 1 {
				t.Fatalf("round=%d allowed=%d denied=%d", round, allowed, denied)
			}
			assertAdapterDenied(t, h.call(t, first, "Ping", "provider", adapterTestRunID), "run_id_fenced")
			assertAdapterDenied(t, h.call(t, second, "Ping", "provider", adapterTestRunID), "run_id_fenced")
			if _, _, teardowns := h.counts(); teardowns != 1 {
				t.Fatalf("round=%d teardowns=%d", round, teardowns)
			}
		}
	})
}

func TestPluginAdapterRunStateStorageSaturationFailsClosed(t *testing.T) {
	h := newAdapterHarness(t)
	h.adapter.runLimit = 2
	assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", "run-a"))
	assertAdapterAllowed(t, h.call(t, h.snapshot, "Ping", "provider", "run-b"))
	assertAdapterDenied(t, h.call(t, h.snapshot, "Ping", "provider", "run-c"), "run_state_saturated")
	if len(h.adapter.runs) != 2 || !h.adapter.runStateSaturated {
		t.Fatalf("runs=%d saturated=%v", len(h.adapter.runs), h.adapter.runStateSaturated)
	}
	assertAdapterDenied(t, h.call(t, h.snapshot, "Ping", "provider", "run-a"), "run_state_saturated")

	updated := adapterTestSnapshot()
	updated.Binding.TargetPort = 8443
	h.setSnapshot(updated)
	assertAdapterDenied(t, h.call(t, updated, "Ping", "provider", "run-a"), "run_identity_conflict")
	assertAdapterDenied(t, h.call(t, h.snapshot, "Ping", "provider", "run-a"), "run_id_fenced")
	assertAdapterDenied(t, h.call(t, updated, "Ping", "provider", "run-a"), "run_id_fenced")
	h.setSnapshot(adapterTestSnapshot())
	assertAdapterDenied(t, h.call(t, h.snapshot, "Ping", "provider", "run-b"), "run_state_saturated")
	assertAdapterDenied(t, h.call(t, h.snapshot, "Ping", "provider", "run-c"), "run_state_saturated")
	if len(h.adapter.runs) != 2 {
		t.Fatal("saturation evicted or resurrected a run/fence")
	}
	if _, _, teardowns := h.counts(); teardowns != 1 {
		t.Fatalf("teardowns=%d", teardowns)
	}
}

func TestPluginAdapterSnapshotScopeAndBindingFailClosed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*AuthorizationSnapshot)
	}{
		{"wrong instance", func(s *AuthorizationSnapshot) { s.Policy.InstanceID = "instance-b" }},
		{"wrong grant", func(s *AuthorizationSnapshot) { s.Policy.GrantID = "grant-b" }},
		{"binding grant", func(s *AuthorizationSnapshot) { s.Binding.GrantID = "grant-b" }},
		{"binding device", func(s *AuthorizationSnapshot) { s.Binding.DeviceID = "device-b" }},
		{"binding client", func(s *AuthorizationSnapshot) { s.Binding.ClientID = "client-b" }},
		{"binding epoch", func(s *AuthorizationSnapshot) { s.Binding.Epoch = 9 }},
		{"target", func(s *AuthorizationSnapshot) { s.Binding.TargetIP = "not-an-ip" }},
		{"generation", func(s *AuthorizationSnapshot) { s.InstanceGeneration = 0 }},
		{"revocation epoch", func(s *AuthorizationSnapshot) { s.InstanceRevocationEpoch = 0 }},
		{"owner", func(s *AuthorizationSnapshot) { s.OwnerID = "" }},
		{"service", func(s *AuthorizationSnapshot) { s.ServiceID = "" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newAdapterHarness(t)
			snapshot := adapterTestSnapshot()
			test.mutate(&snapshot)
			h.setSnapshot(snapshot)
			bodySnapshot := adapterTestSnapshot()
			assertAdapterDenied(t, h.call(t, bodySnapshot, "Ping", "provider", adapterTestRunID), "authorization_unavailable")
			if _, permits, teardowns := h.counts(); permits != 0 || teardowns != 0 || len(h.adapter.runs) != 0 {
				t.Fatal("invalid snapshot reached permit, teardown or run state")
			}
		})
	}
}

func TestPluginAdapterRejectsPluginCredentialAliases(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*AuthorizationSnapshot)
	}{
		{"provider ref", func(s *AuthorizationSnapshot) { s.PluginCredential.Ref = s.Policy.ProviderCredential.Ref }},
		{"provider value", func(s *AuthorizationSnapshot) { s.PluginCredential.Value = s.Policy.ProviderCredential.Value }},
		{"visitor ref", func(s *AuthorizationSnapshot) { s.PluginCredential.Ref = s.Policy.VisitorCredential.Ref }},
		{"visitor value", func(s *AuthorizationSnapshot) { s.PluginCredential.Value = s.Policy.VisitorCredential.Value }},
		{"grant ref", func(s *AuthorizationSnapshot) { s.PluginCredential.Ref = s.Policy.GrantSecret.Ref }},
		{"grant value", func(s *AuthorizationSnapshot) { s.PluginCredential.Value = s.Policy.GrantSecret.Value }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newAdapterHarness(t)
			aliased := adapterTestSnapshot()
			test.mutate(&aliased)
			h.setSnapshot(aliased)
			// Use the aliased value in the path so this reaches snapshot-scope
			// validation rather than merely failing the wrong-secret check.
			assertAdapterDenied(t, h.call(t, aliased, "Login", "provider", adapterTestRunID), "authorization_unavailable")
			if loads, permits, teardowns := h.counts(); loads != 1 || permits != 0 || teardowns != 0 || len(h.adapter.runs) != 0 {
				t.Fatal("aliased plugin credential reached permit, teardown or run state")
			}
		})
	}

	semanticHex := strings.Repeat("0123456789abcdef", 4)
	for _, role := range []string{"provider", "visitor", "grant"} {
		for _, pluginUpper := range []bool{true, false} {
			direction := "plugin_lower"
			if pluginUpper {
				direction = "plugin_upper"
			}
			t.Run(role+" semantic value "+direction, func(t *testing.T) {
				h := newAdapterHarness(t)
				aliased := adapterTestSnapshot()
				var roleCredential *PrivateSecret
				switch role {
				case "provider":
					roleCredential = &aliased.Policy.ProviderCredential
				case "visitor":
					roleCredential = &aliased.Policy.VisitorCredential
				case "grant":
					roleCredential = &aliased.Policy.GrantSecret
				}
				if pluginUpper {
					roleCredential.Value = semanticHex
					aliased.PluginCredential.Value = strings.ToUpper(semanticHex)
				} else {
					aliased.PluginCredential.Value = semanticHex
					roleCredential.Value = strings.ToUpper(semanticHex)
				}
				h.setSnapshot(aliased)
				assertAdapterDenied(t, h.call(t, aliased, "Login", "provider", adapterTestRunID), "authorization_unavailable")
				if loads, permits, teardowns := h.counts(); loads != 1 || permits != 0 || teardowns != 0 || len(h.adapter.runs) != 0 {
					t.Fatalf("semantic alias produced side effects: loads=%d permits=%d teardowns=%d runs=%d", loads, permits, teardowns, len(h.adapter.runs))
				}
			})
		}
	}

	t.Run("distinct uppercase plugin value", func(t *testing.T) {
		h := newAdapterHarness(t)
		upper := strings.ToUpper(semanticHex)
		distinct := adapterTestSnapshot()
		distinct.PluginCredential.Value = upper
		h.setSnapshot(distinct)
		h.permitCheck = func(snapshot AuthorizationSnapshot) error {
			if snapshot.PluginCredential.Value != upper {
				return errors.New("plugin credential value was unexpectedly normalized")
			}
			return nil
		}
		assertAdapterAllowed(t, h.call(t, distinct, "Login", "provider", adapterTestRunID))
		h.mu.Lock()
		preserved := h.snapshot.PluginCredential.Value
		h.mu.Unlock()
		if preserved != upper {
			t.Fatal("stored plugin credential Value was normalized")
		}
		if loads, permits, teardowns := h.counts(); loads != 1 || permits != 1 || teardowns != 0 || len(h.adapter.runs) != 0 {
			t.Fatalf("distinct uppercase positive side effects: loads=%d permits=%d teardowns=%d runs=%d", loads, permits, teardowns, len(h.adapter.runs))
		}
	})
}

func TestPluginAdapterRuntimePermitOwnsStartupIdentity(t *testing.T) {
	// This fake models the required comparison; it is not a production
	// monotonic permit implementation or evidence of manager/runtime wiring.
	trusted := adapterTestSnapshot()
	check := func(snapshot AuthorizationSnapshot) error {
		if snapshot.OwnerID != trusted.OwnerID || snapshot.ServiceID != trusted.ServiceID ||
			snapshot.Policy.InstanceID != trusted.Policy.InstanceID ||
			snapshot.InstanceGeneration != trusted.InstanceGeneration ||
			snapshot.InstanceRevocationEpoch != trusted.InstanceRevocationEpoch {
			return errors.New("trusted startup identity mismatch")
		}
		return nil
	}
	tests := []struct {
		name   string
		mutate func(*AuthorizationSnapshot)
	}{
		{"owner", func(s *AuthorizationSnapshot) { s.OwnerID = "owner-b" }},
		{"service", func(s *AuthorizationSnapshot) { s.ServiceID = "service-b" }},
		{"generation", func(s *AuthorizationSnapshot) { s.InstanceGeneration = 4 }},
		{"instance revocation epoch", func(s *AuthorizationSnapshot) { s.InstanceRevocationEpoch = 8 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newAdapterHarness(t)
			h.permitCheck = check
			mutated := adapterTestSnapshot()
			test.mutate(&mutated)
			h.setSnapshot(mutated)
			assertAdapterDenied(t, h.call(t, adapterTestSnapshot(), "Ping", "provider", adapterTestRunID), "runtime_permit_denied")
			if loads, permits, teardowns := h.counts(); loads != 1 || permits != 1 || teardowns != 0 || len(h.adapter.runs) != 0 {
				t.Fatalf("loads=%d permits=%d teardowns=%d runs=%d", loads, permits, teardowns, len(h.adapter.runs))
			}
		})
	}
}

func TestPluginAdapterRedaction(t *testing.T) {
	snapshot := adapterTestSnapshot()
	request := pluginAdapterRequest{Version: "0.1.0", Op: "Login", Content: adapterBody(t, snapshot, "Login", "provider", adapterTestRunID)}
	binding := ControlBinding{OwnerID: snapshot.OwnerID, ServiceID: snapshot.ServiceID, InstanceID: snapshot.Policy.InstanceID, Binding: snapshot.Binding, InstanceGeneration: 3, InstanceRevocationEpoch: 7, Role: "provider"}
	key := pluginRunKey{instanceID: snapshot.Policy.InstanceID, runID: adapterTestRunID}
	identity := pluginAdapterIdentity{grantID: snapshot.Policy.GrantID, runID: adapterTestRunID, role: "provider"}
	state := pluginRunState{binding: binding, fenced: true}
	canaries := []string{
		adapterTestPluginSecret, adapterTestProviderSecret, adapterTestVisitorSecret, adapterTestGrantSecret,
		"vault:plugin-sensitive-ref", "vault:provider-sensitive-ref", snapshot.Binding.TargetIP,
		snapshot.OwnerID, snapshot.ServiceID, snapshot.Policy.GrantID, snapshot.Policy.InstanceID, adapterTestRunID, "https://raw.example/private",
	}
	values := []any{request, binding, key, identity, state}
	for _, value := range values {
		printed := fmt.Sprint(value) + fmt.Sprintf("%#v", value)
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal redacted DTO: %v", err)
		}
		printed += string(encoded)
		for _, canary := range canaries {
			if strings.Contains(printed, canary) {
				t.Fatalf("%T printable/JSON form leaked %q: %s", value, canary, printed)
			}
		}
	}

	h := newAdapterHarness(t)
	h.setPermitError(errors.New("https://raw.example/private secret=" + adapterTestPluginSecret + " ref=vault:plugin-sensitive-ref run=" + adapterTestRunID))
	recorder := h.call(t, snapshot, "Ping", "provider", adapterTestRunID)
	assertAdapterDenied(t, recorder, "runtime_permit_denied")
	for _, canary := range canaries {
		if strings.Contains(recorder.Body.String(), canary) {
			t.Fatalf("HTTP error leaked %q", canary)
		}
	}
	if !strings.Contains(ErrPluginAdapterConfiguration.Error(), "requires") || strings.Contains(ErrPluginAdapterConfiguration.Error(), "vault:") {
		t.Fatalf("unsafe construction error=%q", ErrPluginAdapterConfiguration)
	}
}
