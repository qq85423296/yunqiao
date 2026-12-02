package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/frp"
	"yunqiao/internal/syncmodel"
)

func TestCandidateConversionAndSecretSeparation(t *testing.T) {
	envelope := syncmodel.ConfigEnvelope{
		SchemaVersion: syncmodel.SchemaVersion, DeviceID: "dev_one", Revision: 1,
		MinAgentVersion: syncmodel.MinAgentVersion, CreatedAt: time.Now().UTC(),
		ServerAddr: "127.0.0.1", BindPort: 37100, VhostHTTPPort: 37200,
		TLSEnabled: true, TLSServerName: "localhost", TLSCAPEM: "test-ca",
		FrpcAdminPort: 37300, FrpcAdminUser: "admin", FrpcAdminPassword: strings.Repeat("a", 32),
		DataPlane: syncmodel.DataPlane{RelayInstanceID: "relay_one", CredentialEpoch: 1, Token: strings.Repeat("b", 64)},
		Tunnels:   []syncmodel.Tunnel{{ChannelID: "ch_one", Name: "相册", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "photos.test", Enabled: true}},
	}
	hash, err := envelope.Hash()
	if err != nil {
		t.Fatal(err)
	}
	envelope.ConfigHash = hash
	applier := &ConnectorApplier{workDir: t.TempDir()}
	candidate, err := applier.candidate(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.TLS.CAFile == "" || candidate.TLS.UseSystemRoots {
		t.Fatalf("unexpected TLS config %+v", candidate.TLS)
	}
	if candidate.RevocationEpoch != 1 || candidate.ServerPort != 37100 {
		t.Fatalf("unexpected candidate %+v", candidate)
	}
	rendered, err := frp.RenderFRPC(candidate)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered.TOML)
	if strings.Contains(text, envelope.DataPlane.Token) || strings.Contains(text, envelope.FrpcAdminPassword) {
		t.Fatal("secret leaked into rendered TOML")
	}
	if !strings.Contains(text, "photos.test") || !strings.Contains(text, "dev_one@relay_one@1") {
		t.Fatalf("missing proxy or identity in TOML: %s", text)
	}
}

func TestResetForIdentityChangeQuarantinesOldEngine(t *testing.T) {
	binary := "/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64/frpc"
	if _, err := os.Stat(binary); err != nil {
		t.Skip("official frpc is unavailable")
	}
	workDir := filepath.Join(t.TempDir(), "engine")
	applier, err := NewConnectorApplier(binary, workDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "frpc.good.json"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applier.resetForIdentityChange(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(workDir, "frpc.good.json")); !os.IsNotExist(err) {
		t.Fatal("old identity remained active")
	}
	backups, err := filepath.Glob(filepath.Join(filepath.Dir(workDir), "rebind-backups", "engine-*", "frpc.good.json"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("identity backup missing: %v %v", backups, err)
	}
	if err := applier.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCandidateUsesRouteDomainForAdditionalPublicPorts(t *testing.T) {
	envelope := syncmodel.ConfigEnvelope{
		SchemaVersion: syncmodel.SchemaVersion, DeviceID: "dev_one", Revision: 1,
		MinAgentVersion: syncmodel.MinAgentVersion, CreatedAt: time.Now().UTC(),
		ServerAddr: "127.0.0.1", BindPort: 37100, VhostHTTPPort: 37131,
		FrpcAdminPort: 37300, FrpcAdminUser: "admin", FrpcAdminPassword: strings.Repeat("a", 32),
		DataPlane: syncmodel.DataPlane{RelayInstanceID: "relay_one", CredentialEpoch: 1, Token: strings.Repeat("b", 64)},
		Tunnels: []syncmodel.Tunnel{
			{ChannelID: "ch_first", Name: "first", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "127.0.0.1:37131", RouteDomain: "127.0.0.1", Enabled: true},
			{ChannelID: "ch_second", Name: "second", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8081, CustomDomain: "127.0.0.1:37132", RouteDomain: "route-ch-second.yunqiao.local", Enabled: true},
		},
	}
	applier := &ConnectorApplier{workDir: t.TempDir()}
	candidate, err := applier.candidate(envelope)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := frp.RenderFRPC(candidate)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered.TOML)
	if !strings.Contains(text, `customDomains = ["route-ch-second.yunqiao.local"]`) {
		t.Fatalf("additional route domain was not used:\n%s", text)
	}
	if !strings.Contains(text, `hostHeaderRewrite = "127.0.0.1:37132"`) || strings.Count(text, "hostHeaderRewrite") != 1 {
		t.Fatalf("additional route does not restore only its public Host:\n%s", text)
	}
}
