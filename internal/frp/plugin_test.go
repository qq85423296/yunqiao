package frp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServerPluginAllowsApprovedOperations(t *testing.T) {
	plugin, policy := testPluginAndPolicy()
	content := pluginContent{
		User:  DeviceUser(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch),
		RunID: "run-a", ProxyName: WireProxyName(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch, policy.Proxies[0].Name), ProxyType: "http",
		CustomDomains: []string{"web.example.test"}, Locations: []string{"/"},
	}
	for _, operation := range []string{"Login", "NewProxy", "Ping", "NewWorkConn", "NewUserConn"} {
		response := callPlugin(t, plugin, policy.RelayInstanceID, operation, content)
		if response.Reject {
			t.Fatalf("%s rejected: %+v", operation, response)
		}
		if !response.Unchange {
			t.Fatalf("%s did not request unchanged content", operation)
		}
	}
	// Unknown official fields are tolerated, while the security fields above are exact.
	raw := map[string]any{"version": "0.1.0", "op": "NewProxy", "content": map[string]any{
		"user": content.User, "proxy_name": content.ProxyName, "proxy_type": "http",
		"remote_port": 0, "custom_domains": content.CustomDomains, "locations": content.Locations,
		"use_encryption": true, "use_compression": false, "headers": map[string]string{"X-Test": "ok"},
	}}
	response := callRawPlugin(t, plugin, policy.RelayInstanceID, raw, "127.0.0.1:45678")
	if response.Reject {
		t.Fatalf("official additional NewProxy fields caused rejection: %+v", response)
	}
	objectIdentity := content
	objectIdentity.User = map[string]any{"user": DeviceUser(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch), "metas": nil, "run_id": "run-a"}
	if response := callPlugin(t, plugin, policy.RelayInstanceID, "NewProxy", objectIdentity); response.Reject {
		t.Fatalf("official object user identity was rejected: %+v", response)
	}
	// NewWorkConn has no proxy fields in v0.72.0; active identity is sufficient.
	if response := callPlugin(t, plugin, policy.RelayInstanceID, "NewWorkConn", pluginContent{User: content.User}); response.Reject {
		t.Fatalf("proxy-less NewWorkConn was rejected: %+v", response)
	}
	if response := callPlugin(t, plugin, policy.RelayInstanceID, "NewUserConn", pluginContent{User: content.User}); !response.Reject {
		t.Fatal("NewUserConn without an approved proxy was allowed")
	}
}

func TestServerPluginFailClosedPolicyChecks(t *testing.T) {
	plugin, policy := testPluginAndPolicy()
	valid := pluginContent{User: DeviceUser(policy.DeviceID, policy.RelayInstanceID, 1), ProxyName: WireProxyName(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch, policy.Proxies[0].Name), ProxyType: "http", CustomDomains: []string{"web.example.test"}, Locations: []string{"/"}}
	tests := []struct {
		name   string
		op     string
		mutate func(*pluginContent)
		reason string
	}{
		{name: "identity", op: "Login", mutate: func(c *pluginContent) { c.User = DeviceUser("dev_other", "relay_a", 1) }, reason: "identity_or_epoch_mismatch"},
		{name: "epoch", op: "Login", mutate: func(c *pluginContent) { c.User = DeviceUser("dev_a", "relay_a", 0) }, reason: "identity_or_epoch_mismatch"},
		{name: "proxy name", op: "NewProxy", mutate: func(c *pluginContent) { c.ProxyName = "dev_a.http.other" }, reason: "proxy_not_approved"},
		{name: "type", op: "NewProxy", mutate: func(c *pluginContent) { c.ProxyType = "tcp" }, reason: "proxy_type_mismatch"},
		{name: "domain", op: "NewProxy", mutate: func(c *pluginContent) { c.CustomDomains = []string{"other.example.test"} }, reason: "http_entry_mismatch"},
		{name: "extra domain", op: "NewProxy", mutate: func(c *pluginContent) { c.CustomDomains = append(c.CustomDomains, "extra.example.test") }, reason: "http_entry_mismatch"},
		{name: "port", op: "NewProxy", mutate: func(c *pluginContent) { c.RemotePort = 37990 }, reason: "remote_port_mismatch"},
		{name: "subdomain bypass", op: "NewProxy", mutate: func(c *pluginContent) { c.Subdomain = "other" }, reason: "http_entry_mismatch"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			content := valid
			content.CustomDomains = append([]string(nil), valid.CustomDomains...)
			test.mutate(&content)
			response := callPlugin(t, plugin, policy.RelayInstanceID, test.op, content)
			if !response.Reject || response.RejectReason != test.reason {
				t.Fatalf("got %+v, expected rejection %s", response, test.reason)
			}
		})
	}
	if response := callPlugin(t, plugin, "missing", "Login", valid); !response.Reject || response.RejectReason != "policy_not_loaded" {
		t.Fatalf("missing policy was not fail-closed: %+v", response)
	}
	if response := callPlugin(t, plugin, policy.RelayInstanceID, "Unknown", valid); !response.Reject {
		t.Fatal("unknown operation was allowed")
	}
}

func TestServerPluginRevocationAndExpiryRejectNewWork(t *testing.T) {
	plugin, policy := testPluginAndPolicy()
	if err := plugin.Revoke(policy.RelayInstanceID, 2); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"Login", "NewProxy", "Ping", "NewWorkConn", "NewUserConn"} {
		content := pluginContent{User: DeviceUser(policy.DeviceID, policy.RelayInstanceID, 1), ProxyName: WireProxyName(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch, policy.Proxies[0].Name), ProxyType: "http", CustomDomains: []string{"web.example.test"}, Locations: []string{"/"}}
		if response := callPlugin(t, plugin, policy.RelayInstanceID, operation, content); !response.Reject {
			t.Fatalf("%s allowed after revocation", operation)
		}
	}
	updated, _ := plugin.Policy(policy.RelayInstanceID)
	if !updated.Revoked || !updated.StartDisabled || updated.RevocationEpoch != 2 {
		t.Fatalf("revocation not cached: %+v", updated)
	}
	// Even the new epoch cannot authenticate a revoked instance.
	content := pluginContent{User: DeviceUser(policy.DeviceID, policy.RelayInstanceID, 2)}
	if response := callPlugin(t, plugin, policy.RelayInstanceID, "Login", content); !response.Reject || response.RejectReason != "instance_not_active" {
		t.Fatalf("revoked new epoch login: %+v", response)
	}

	second, secondPolicy := testPluginAndPolicy()
	secondPolicy.RelayInstanceID = "relay_expiring"
	secondPolicy.DeviceID = "dev_expiring"
	secondPolicy.Proxies[0].Name = CanonicalProxyName(secondPolicy.DeviceID, "web")
	secondPolicy.ExpiresAt = time.Now().Add(-time.Second)
	if err := second.UpdatePolicy(secondPolicy); err != nil {
		t.Fatal(err)
	}
	content = pluginContent{User: DeviceUser(secondPolicy.DeviceID, secondPolicy.RelayInstanceID, 1)}
	if response := callPlugin(t, second, secondPolicy.RelayInstanceID, "Login", content); !response.Reject || response.RejectReason != "policy_expired" {
		t.Fatalf("expired cache was not fail-closed: %+v", response)
	}
}

func TestCloseProxyIsEventOnlyAndLoopbackRequired(t *testing.T) {
	plugin, policy := testPluginAndPolicy()
	before, _ := plugin.Policy(policy.RelayInstanceID)
	content := pluginContent{User: "stale-or-unknown", ProxyName: WireProxyName(policy.DeviceID, policy.RelayInstanceID, policy.RevocationEpoch, policy.Proxies[0].Name), ProxyType: "http"}
	response := callPlugin(t, plugin, policy.RelayInstanceID, "CloseProxy", content)
	if response.Reject {
		t.Fatalf("CloseProxy notification was not acknowledged: %+v", response)
	}
	select {
	case event := <-plugin.Events():
		if event.Operation != "CloseProxy" || event.ProxyName != content.ProxyName {
			t.Fatalf("unexpected event: %+v", event)
		}
	default:
		t.Fatal("CloseProxy did not emit an event")
	}
	after, _ := plugin.Policy(policy.RelayInstanceID)
	if len(after.Proxies) != len(before.Proxies) || after.RevocationEpoch != before.RevocationEpoch {
		t.Fatal("CloseProxy mutated policy ledger")
	}
	raw := map[string]any{"version": "0.1.0", "op": "Login", "content": map[string]any{"user": DeviceUser(policy.DeviceID, policy.RelayInstanceID, 1)}}
	if response := callRawPlugin(t, plugin, policy.RelayInstanceID, raw, "192.0.2.1:1234"); !response.Reject || response.RejectReason != "loopback_required" {
		t.Fatalf("non-loopback call was not rejected: %+v", response)
	}
}

func testPluginAndPolicy() (*ServerPlugin, Policy) {
	plugin := NewServerPlugin(time.Second)
	policy := Policy{
		DeviceID: "dev_a", RelayInstanceID: "relay_a", DesiredState: "active", RevocationEpoch: 1,
		DataTokenFingerprint: TokenFingerprint("test-data-token"), RemotePortRange: PortRange{Start: 37400, End: 37410}, MaxProxies: 1,
		Proxies:   []ProxyPolicy{{Name: CanonicalProxyName("dev_a", "web"), Type: "http", CustomDomains: []string{"web.example.test"}, Locations: []string{"/"}, Enabled: true}},
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := plugin.UpdatePolicy(policy); err != nil {
		panic(err)
	}
	return plugin, policy
}

func callPlugin(t *testing.T, plugin *ServerPlugin, relayID, operation string, content pluginContent) pluginResponse {
	t.Helper()
	raw := map[string]any{"version": "0.1.0", "op": operation, "content": content}
	return callRawPlugin(t, plugin, relayID, raw, "127.0.0.1:45678")
}

func callRawPlugin(t *testing.T, plugin *ServerPlugin, relayID string, value any, remoteAddress string) pluginResponse {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, PluginPath(relayID), bytes.NewReader(body))
	request.RemoteAddr = remoteAddress
	recorder := httptest.NewRecorder()
	plugin.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("plugin HTTP status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response pluginResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode plugin response %q: %v", recorder.Body.String(), err)
	}
	return response
}
