package syncmodel

import (
	"strings"
	"testing"
	"time"
)

func validEnvelope() ConfigEnvelope {
	return ConfigEnvelope{
		SchemaVersion: SchemaVersion, DeviceID: "dev_one", Revision: 2,
		MinAgentVersion: MinAgentVersion, CreatedAt: time.Unix(1, 0).UTC(),
		ServerAddr: "127.0.0.1", BindPort: 37100, VhostHTTPPort: 37200,
		DataPlane: DataPlane{RelayInstanceID: "relay_one", CredentialEpoch: 1, Token: strings.Repeat("a", 64)},
		Tunnels:   []Tunnel{{ChannelID: "ch_one", Name: "相册", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "photos.example.test", Enabled: true}},
	}
}

func TestEnvelopeHashIsStableAndSensitive(t *testing.T) {
	envelope := validEnvelope()
	hash, err := envelope.Hash()
	if err != nil {
		t.Fatal(err)
	}
	envelope.ConfigHash = hash
	if err := envelope.ValidateHash(); err != nil {
		t.Fatal(err)
	}
	envelope.Tunnels[0].LocalPort++
	if err := envelope.ValidateHash(); err == nil {
		t.Fatal("expected modified content to fail hash validation")
	}
}

func TestEnvelopeRejectsInvalidTunnel(t *testing.T) {
	envelope := validEnvelope()
	envelope.Tunnels[0].Type = "tcp"
	if err := envelope.Validate(); err == nil {
		t.Fatal("expected TCP to be rejected in M1")
	}
	envelope = validEnvelope()
	envelope.Tunnels = append(envelope.Tunnels, envelope.Tunnels[0])
	if err := envelope.Validate(); err == nil {
		t.Fatal("expected duplicate tunnel to be rejected")
	}
}

func TestEnvelopeAcceptsIPAndExplicitPublicPort(t *testing.T) {
	envelope := validEnvelope()
	envelope.Tunnels[0].CustomDomain = "203.0.113.10:37001"
	if err := envelope.Validate(); err != nil {
		t.Fatalf("IP and explicit public port must be accepted: %v", err)
	}
}

func TestAgentCompatible(t *testing.T) {
	if !AgentCompatible("0.1.1", "0.1.0") {
		t.Fatal("newer agent should be compatible")
	}
	if AgentCompatible("0.0.9", "0.1.0") {
		t.Fatal("older agent must be rejected")
	}
}
