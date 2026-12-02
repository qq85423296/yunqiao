package engine

import (
	"strings"
	"testing"
	"time"

	"yunqiao/internal/frp"
	"yunqiao/internal/syncmodel"
)

func TestCandidateConvertsMixedHTTPAndTCP(t *testing.T) {
	remotePort := 37101
	envelope := syncmodel.ConfigEnvelope{
		SchemaVersion: syncmodel.SchemaVersion, DeviceID: "dev_one", Revision: 1,
		MinAgentVersion: syncmodel.MinAgentVersion, CreatedAt: time.Unix(1, 0).UTC(),
		ServerAddr: "127.0.0.1", BindPort: 37100, VhostHTTPPort: 37200,
		FrpcAdminPort: 37300, FrpcAdminUser: "admin", FrpcAdminPassword: strings.Repeat("a", 32),
		DataPlane: syncmodel.DataPlane{RelayInstanceID: "relay_one", CredentialEpoch: 1, Token: strings.Repeat("b", 64)},
		Tunnels: []syncmodel.Tunnel{
			{ChannelID: "ch_web", Name: "web", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "photos.test", RouteDomain: "route.test", Enabled: true},
			{ChannelID: "ch_ssh", Name: "ssh", Type: "tcp", LocalIP: "::1", LocalPort: 22, RemotePort: &remotePort, Enabled: true},
		},
	}
	applier := &ConnectorApplier{workDir: t.TempDir()}
	candidate, err := applier.candidate(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidate.Tunnels) != 2 {
		t.Fatalf("unexpected tunnel count: %d", len(candidate.Tunnels))
	}
	tcp := candidate.Tunnels[1]
	if tcp.Type != "tcp" || tcp.RemotePort != remotePort || tcp.CustomDomain != "" {
		t.Fatalf("TCP conversion lost protocol or port: %+v", tcp)
	}
	rendered, err := frp.RenderFRPC(candidate)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`name = "dev_one.tcp.ch_ssh"`, "remotePort = 37101", `customDomains = ["route.test"]`} {
		if !strings.Contains(string(rendered.TOML), expected) {
			t.Errorf("converted config missing %q:\n%s", expected, rendered.TOML)
		}
	}
}
