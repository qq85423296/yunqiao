package frp

import (
	"strings"
	"testing"
)

func TestRenderFRPCMixedHTTPAndTCP(t *testing.T) {
	candidate := testCandidate("dev_a", "relay_a", 37000, 37003, PortRange{Start: 37100, End: 37110})
	candidate.Tunnels = append(candidate.Tunnels, HTTPTunnel{
		Name: "ssh", Type: "tcp", LocalIP: "::1", LocalPort: 22, RemotePort: 37101,
	})
	rendered, err := RenderFRPC(candidate)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered.TOML)
	for _, expected := range []string{
		`name = "dev_a.http.web"`,
		`name = "dev_a.tcp.ssh"`,
		"type = \"tcp\"",
		`localIP = "::1"`,
		"localPort = 22",
		"remotePort = 37101",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("mixed frpc config missing %q:\n%s", expected, text)
		}
	}
	blocks := strings.Split(text, "[[proxies]]")
	if len(blocks) != 3 {
		t.Fatalf("expected two proxies:\n%s", text)
	}
	for _, block := range blocks[1:] {
		if strings.Contains(block, `dev_a.tcp.ssh`) {
			if strings.Contains(block, "customDomains") {
				t.Fatalf("TCP proxy must not contain customDomains:\n%s", block)
			}
		}
		if strings.Contains(block, `dev_a.http.web`) && strings.Contains(block, "remotePort") {
			t.Fatalf("HTTP proxy must not contain remotePort:\n%s", block)
		}
	}
	names := expectedProxyNames(candidate)
	if len(names) != 2 || names[0] != "dev_a.http.web" || names[1] != "dev_a.tcp.ssh" {
		t.Fatalf("unexpected expected proxy names: %v", names)
	}
	if target := expectedLocalTargets(candidate)["dev_a.tcp.ssh"]; target != "[::1]:22" {
		t.Fatalf("unexpected TCP local target %q", target)
	}
}

func TestRenderFRPCRejectsAmbiguousOrConflictingTCP(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*FRPCCandidate)
	}{
		{name: "unsupported type", mutate: func(c *FRPCCandidate) { c.Tunnels[0].Type = "udp" }},
		{name: "TCP missing remote port", mutate: func(c *FRPCCandidate) {
			c.Tunnels[0] = HTTPTunnel{Name: "ssh", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22}
		}},
		{name: "TCP with domain", mutate: func(c *FRPCCandidate) { c.Tunnels[0].Type = "tcp"; c.Tunnels[0].RemotePort = 37100 }},
		{name: "HTTP with remote port", mutate: func(c *FRPCCandidate) { c.Tunnels[0].RemotePort = 37100 }},
		{name: "duplicate TCP port", mutate: func(c *FRPCCandidate) {
			c.Tunnels = []HTTPTunnel{
				{Name: "one", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 37100},
				{Name: "two", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 23, RemotePort: 37100},
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := testCandidate("dev_a", "relay_a", 37000, 37003, PortRange{Start: 37100, End: 37110})
			test.mutate(&candidate)
			if _, err := RenderFRPC(candidate); err == nil {
				t.Fatal("invalid mixed protocol config was accepted")
			}
		})
	}
}

func TestChangedTCPTargetIsRemovedBeforeReload(t *testing.T) {
	candidate := testCandidate("dev_a", "relay_a", 37000, 37003, PortRange{Start: 37100, End: 37110})
	candidate.Tunnels[0] = HTTPTunnel{Name: "web", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 8080, RemotePort: 37100}
	intermediate, changed := withoutChangedLocalTargets(candidate, map[string]string{"dev_a.tcp.web": "127.0.0.1:8081"})
	if !changed || len(intermediate.Tunnels) != 0 {
		t.Fatalf("changed TCP target was not safely removed: %+v, %v", intermediate.Tunnels, changed)
	}
}
