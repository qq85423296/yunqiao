package frp

import (
	"testing"
	"time"
)

func TestPluginAuthorizesExactTCPProxy(t *testing.T) {
	canonical := CanonicalProxyNameForType("dev_a", "tcp", "ch_ssh")
	policy := Policy{
		DeviceID: "dev_a", RelayInstanceID: "relay_a", DesiredState: "active",
		RevocationEpoch: 1, DataTokenFingerprint: TokenFingerprint("test-data-token"),
		RemotePortRange: PortRange{Start: 37400, End: 37410}, MaxProxies: 1,
		Proxies:   []ProxyPolicy{{Name: canonical, Type: "tcp", RemotePort: 37401, Enabled: true}},
		ExpiresAt: time.Now().Add(time.Minute),
	}
	plugin := NewServerPlugin(time.Second)
	if err := plugin.UpdatePolicy(policy); err != nil {
		t.Fatal(err)
	}
	content := pluginContent{
		User:      DeviceUser("dev_a", "relay_a", 1),
		ProxyName: WireProxyName("dev_a", "relay_a", 1, canonical),
		ProxyType: "tcp", RemotePort: 37401,
	}
	if allowed, reason := plugin.authorize("relay_a", "NewProxy", content); !allowed {
		t.Fatalf("exact TCP proxy rejected: %s", reason)
	}
	content.RemotePort++
	if allowed, reason := plugin.authorize("relay_a", "NewProxy", content); allowed || reason != "remote_port_mismatch" {
		t.Fatalf("wrong TCP port accepted: %v %s", allowed, reason)
	}
	content.RemotePort--
	content.CustomDomains = []string{"unexpected.example.test"}
	if allowed, reason := plugin.authorize("relay_a", "NewProxy", content); allowed || reason != "http_entry_mismatch" {
		t.Fatalf("TCP domain was accepted: %v %s", allowed, reason)
	}
}

func TestPolicyRejectsInvalidProtocolEntries(t *testing.T) {
	base := func() Policy {
		return Policy{
			DeviceID: "dev_a", RelayInstanceID: "relay_a", DesiredState: "active",
			DataTokenFingerprint: TokenFingerprint("test-data-token"),
			RemotePortRange:      PortRange{Start: 37400, End: 37410}, MaxProxies: 2,
			ExpiresAt: time.Now().Add(time.Minute),
		}
	}
	tests := []struct {
		name    string
		proxies []ProxyPolicy
	}{
		{name: "TCP without remote port", proxies: []ProxyPolicy{{Name: "dev_a.tcp.one", Type: "tcp", Enabled: true}}},
		{name: "HTTP with remote port", proxies: []ProxyPolicy{{Name: "dev_a.http.one", Type: "http", CustomDomains: []string{"one.example.test"}, RemotePort: 37400, Enabled: true}}},
		{name: "TCP with domain", proxies: []ProxyPolicy{{Name: "dev_a.tcp.one", Type: "tcp", CustomDomains: []string{"one.example.test"}, RemotePort: 37400, Enabled: true}}},
		{name: "duplicate enabled remote port", proxies: []ProxyPolicy{
			{Name: "dev_a.tcp.one", Type: "tcp", RemotePort: 37400, Enabled: true},
			{Name: "dev_a.tcp.two", Type: "tcp", RemotePort: 37400, Enabled: true},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := base()
			policy.Proxies = test.proxies
			if err := NewServerPlugin(time.Second).UpdatePolicy(policy); err == nil {
				t.Fatal("invalid protocol policy was accepted")
			}
		})
	}
}
