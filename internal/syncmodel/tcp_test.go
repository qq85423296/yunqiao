package syncmodel

import (
	"encoding/json"
	"strings"
	"testing"
)

func intPointer(value int) *int { return &value }

func TestEnvelopeAcceptsMixedHTTPAndTCP(t *testing.T) {
	envelope := validEnvelope()
	envelope.Tunnels = append(envelope.Tunnels, Tunnel{
		ChannelID: "ch_ssh", Name: "SSH", Type: "tcp", LocalIP: "::1", LocalPort: 22,
		RemotePort: intPointer(37100), Enabled: true,
	})
	hash, err := envelope.Hash()
	if err != nil {
		t.Fatal(err)
	}
	envelope.ConfigHash = hash
	if err := envelope.ValidateHash(); err != nil {
		t.Fatalf("valid mixed envelope rejected: %v", err)
	}
}

func TestEnvelopeRejectsInvalidTCP(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Tunnel)
	}{
		{name: "missing remote port", mutate: func(tunnel *Tunnel) { tunnel.RemotePort = nil }},
		{name: "zero remote port", mutate: func(tunnel *Tunnel) { tunnel.RemotePort = intPointer(0) }},
		{name: "domain", mutate: func(tunnel *Tunnel) { tunnel.CustomDomain = "ssh.example.test" }},
		{name: "route domain", mutate: func(tunnel *Tunnel) { tunnel.RouteDomain = "route.example.test" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			envelope := validEnvelope()
			envelope.Tunnels[0].Type = "tcp"
			envelope.Tunnels[0].CustomDomain = ""
			envelope.Tunnels[0].RemotePort = intPointer(37100)
			test.mutate(&envelope.Tunnels[0])
			if err := envelope.Validate(); err == nil {
				t.Fatal("invalid TCP tunnel was accepted")
			}
		})
	}
}

func TestEnvelopeRejectsDuplicateTCPRemotePort(t *testing.T) {
	envelope := validEnvelope()
	for _, id := range []string{"one", "two"} {
		envelope.Tunnels = append(envelope.Tunnels, Tunnel{
			ChannelID: id, Name: id, Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22,
			RemotePort: intPointer(37100), Enabled: true,
		})
	}
	if err := envelope.Validate(); err == nil {
		t.Fatal("duplicate TCP remote port was accepted")
	}
}

func TestEnvelopeOmitsRemotePortForLegacyHTTP(t *testing.T) {
	encoded, err := json.Marshal(validEnvelope())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"remote_port"`) {
		t.Fatalf("legacy HTTP envelope gained a hash-changing field: %s", encoded)
	}
}
