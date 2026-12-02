package frp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOfficialArchiveLocks(t *testing.T) {
	amd64, err := OfficialArchive("linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if amd64.SHA256 != "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804" || amd64.ArchiveName != "frp_0.72.0_linux_amd64.tar.gz" {
		t.Fatalf("unexpected amd64 lock: %+v", amd64)
	}
	arm64, err := OfficialArchive("linux", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if arm64.SHA256 != "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf" {
		t.Fatalf("unexpected arm64 lock: %+v", arm64)
	}
	if _, err := OfficialArchive("darwin", "amd64"); err == nil {
		t.Fatal("unpinned platform was accepted")
	}
}

func TestSafeArchiveMember(t *testing.T) {
	valid := map[string]string{
		"frp_0.72.0_linux_amd64/frpc":   "frp_0.72.0_linux_amd64/frpc",
		"frp_0.72.0_linux_amd64/":       "frp_0.72.0_linux_amd64",
		"./frp_0.72.0_linux_amd64/frps": "frp_0.72.0_linux_amd64/frps",
	}
	for input, expected := range valid {
		actual, err := safeArchiveMember(input)
		if err != nil || actual != expected {
			t.Errorf("safeArchiveMember(%q)=(%q,%v), expected %q", input, actual, err, expected)
		}
	}
	for _, input := range []string{"../frpc", "/tmp/frpc", "root/../../frpc", "root\\..\\frpc", "root//frpc", "root/./frpc", ""} {
		if _, err := safeArchiveMember(input); err == nil {
			t.Errorf("unsafe archive path %q accepted", input)
		}
	}
}

func TestRenderFRPSSeparatesSecrets(t *testing.T) {
	config := testFRPSConfig(t, "dev_a", "relay_a", 37000, 37001, 37002, "127.0.0.1:37003", PortRange{Start: 37100, End: 37110})
	rendered, err := RenderFRPS(config)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered.TOML)
	for _, secret := range []string{config.DataToken, config.Admin.Password} {
		if strings.Contains(text, secret) {
			t.Fatalf("frps TOML contains a secret: %s", text)
		}
	}
	for _, expected := range []string{"auth.token = \"{{ .Envs.YUNQIAO_FRP_DATA_TOKEN }}\"", "webServer.password = \"{{ .Envs.YUNQIAO_FRP_ADMIN_PASSWORD }}\"", "allowPorts = [{ start = 37100, end = 37110 }]", PluginPath("relay_a"), "transport.tls.force = false"} {
		if !strings.Contains(text, expected) {
			t.Errorf("frps TOML missing %q:\n%s", expected, text)
		}
	}
	secrets, err := decodeSecrets(rendered.SecretJSON)
	if err != nil {
		t.Fatal(err)
	}
	if secrets.DataToken != config.DataToken || secrets.AdminPassword != config.Admin.Password {
		t.Fatal("secret round trip changed values")
	}
}

func TestRenderFRPSUsesOfficialCustom404Page(t *testing.T) {
	config := testFRPSConfig(t, "dev_a", "relay_a", 37000, 37001, 37002, "127.0.0.1:37003", PortRange{Start: 37100, End: 37110})
	page := filepath.Join(t.TempDir(), "404.html")
	if err := os.WriteFile(page, []byte("<html>云桥通道未找到</html>"), 0600); err != nil {
		t.Fatal(err)
	}
	config.Custom404Page = page
	rendered, err := RenderFRPS(config)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rendered.TOML), `custom404Page = "`+page+`"`) {
		t.Fatalf("custom404Page missing:\n%s", rendered.TOML)
	}
	config.Custom404Page = filepath.Join(t.TempDir(), "missing.html")
	if _, err := RenderFRPS(config); err == nil {
		t.Fatal("missing custom 404 page accepted")
	}
}

func TestRenderFRPCChangeHashesAndIdentity(t *testing.T) {
	candidate := testCandidate("dev_a", "relay_a", 37000, 37003, PortRange{Start: 37100, End: 37110})
	first, err := RenderFRPC(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(first.TOML), candidate.DataToken) || strings.Contains(string(first.TOML), candidate.Admin.Password) {
		t.Fatal("frpc TOML contains plaintext secrets")
	}
	if !strings.Contains(string(first.TOML), "user = \""+DeviceUser("dev_a", "relay_a", 1)+"\"") {
		t.Fatal("frpc user lacks device/relay/epoch identity")
	}
	if !strings.Contains(string(first.TOML), "name = \""+CanonicalProxyName("dev_a", "web")+"\"") {
		t.Fatal("proxy is not device-namespaced")
	}
	if !strings.Contains(string(first.TOML), "loginFailExit = false") {
		t.Fatal("frpc must keep reconnecting while the assigned relay finishes startup")
	}
	proxyChange := candidate
	proxyChange.Tunnels = append([]HTTPTunnel(nil), candidate.Tunnels...)
	proxyChange.Tunnels[0].LocalPort++
	second, err := RenderFRPC(proxyChange)
	if err != nil {
		t.Fatal(err)
	}
	if second.GlobalHash != first.GlobalHash || second.ProxyHash == first.ProxyHash {
		t.Fatal("proxy-only change was not classified as reloadable")
	}
	globalChange := candidate
	globalChange.RevocationEpoch = 2
	third, err := RenderFRPC(globalChange)
	if err != nil {
		t.Fatal(err)
	}
	if third.GlobalHash == first.GlobalHash || third.ProxyHash != first.ProxyHash {
		t.Fatal("global identity change was not classified as restart")
	}
	secretChange := candidate
	secretChange.DataToken = "another-data-token-that-is-long-enough"
	fourth, err := RenderFRPC(secretChange)
	if err != nil {
		t.Fatal(err)
	}
	if fourth.GlobalHash == first.GlobalHash {
		t.Fatal("token rotation did not force restart")
	}
}

func TestConfigValidationRejectsInjectionAndAmbiguousTLS(t *testing.T) {
	candidate := testCandidate("dev_a", "relay_a", 37000, 37003, PortRange{Start: 37100, End: 37110})
	candidate.Tunnels[0].CustomDomain = "bad.example.test\"\nserverPort=1"
	if _, err := RenderFRPC(candidate); err == nil {
		t.Fatal("TOML/domain injection was accepted")
	}
	candidate = testCandidate("dev_a", "relay_a", 37000, 37003, PortRange{Start: 37100, End: 37110})
	candidate.TLS = FRPCTLSConfig{Enabled: true, ServerName: "localhost", CAFile: "/tmp/ca.pem", UseSystemRoots: true}
	if _, err := RenderFRPC(candidate); err == nil {
		t.Fatal("ambiguous TLS trust was accepted")
	}
	candidate.TLS = FRPCTLSConfig{}
	if _, err := RenderFRPC(candidate); err != nil {
		t.Fatalf("explicit isolated plaintext config should render: %v", err)
	}
}

func TestRevokedOrDisabledInstanceNeverStarts(t *testing.T) {
	supervisor, err := NewSupervisor(SupervisorConfig{FRPSBinary: "/nonexistent/frps"})
	if err != nil {
		t.Fatal(err)
	}
	defer supervisor.Close(context.Background())
	for _, lifecycle := range []Lifecycle{{DesiredState: "revoked", StartDisabled: true, RevocationEpoch: 2}, {DesiredState: "active", StartDisabled: true, RevocationEpoch: 1}, {DesiredState: "stopped"}} {
		config := testFRPSConfig(t, "dev_a", "relay_a", 37000, 37001, 37002, "127.0.0.1:37003", PortRange{Start: 37100, End: 37110})
		config.Lifecycle = lifecycle
		if err := supervisor.Start(context.Background(), config); !errors.Is(err, ErrStartDisabled) {
			t.Fatalf("lifecycle %+v started or returned wrong error: %v", lifecycle, err)
		}
	}
}

func TestFRPCConfigUsesHostWithoutPublicPort(t *testing.T) {
	candidate := testCandidate("dev_a", "relay_a", 37000, 37010, PortRange{Start: 37100, End: 37109})
	candidate.Tunnels[0].CustomDomain = "203.0.113.10:37001"
	rendered, err := RenderFRPC(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rendered.TOML), `customDomains = ["203.0.113.10"]`) {
		t.Fatalf("frp host should exclude the public port:\n%s", rendered.TOML)
	}
	if strings.Contains(string(rendered.TOML), "203.0.113.10:37001") {
		t.Fatalf("public port leaked into frp customDomains:\n%s", rendered.TOML)
	}
}

func TestFRPCConfigRestoresPublicHostAfterAliasRouting(t *testing.T) {
	candidate := testCandidate("dev_a", "relay_a", 37000, 37010, PortRange{Start: 37100, End: 37109})
	candidate.Tunnels[0].CustomDomain = "route-ch-web.yunqiao.local"
	candidate.Tunnels[0].HostHeaderRewrite = "public.example.test:37080"
	rendered, err := RenderFRPC(candidate)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered.TOML)
	for _, expected := range []string{`customDomains = ["route-ch-web.yunqiao.local"]`, `hostHeaderRewrite = "public.example.test:37080"`} {
		if !strings.Contains(text, expected) {
			t.Fatalf("frpc config missing %q:\n%s", expected, text)
		}
	}
	candidate.Tunnels[0].HostHeaderRewrite = "bad.example.test\"\nserverPort=1"
	if _, err := RenderFRPC(candidate); err == nil {
		t.Fatal("Host rewrite injection was accepted")
	}
}

func testFRPSConfig(t *testing.T, deviceID, relayID string, bind, vhost, admin int, pluginAddress string, remoteRange PortRange) FRPSConfig {
	t.Helper()
	return FRPSConfig{
		DeviceID: deviceID, RelayInstanceID: relayID,
		DataToken: "data-token-for-" + deviceID + "-0123456789abcdef",
		BindAddr:  "127.0.0.1", BindPort: bind, VhostHTTPPort: vhost,
		RemotePortRange: remoteRange, MaxPortsPerClient: 4,
		WorkDir:   t.TempDir(),
		Admin:     AdminConfig{Address: "127.0.0.1", Port: admin, Username: "admin-" + deviceID, Password: "admin-password-" + deviceID + "-0123456789", Timeout: time.Second},
		Plugin:    PluginConfig{Address: pluginAddress, Path: PluginPath(relayID)},
		Lifecycle: Lifecycle{DesiredState: "active", RevocationEpoch: 1},
	}
}

func testCandidate(deviceID, relayID string, serverPort, adminPort int, _ PortRange) FRPCCandidate {
	return FRPCCandidate{
		DeviceID: deviceID, RelayInstanceID: relayID, ServerAddr: "127.0.0.1", ServerPort: serverPort,
		DataToken:       "data-token-for-" + deviceID + "-0123456789abcdef",
		Admin:           AdminConfig{Address: "127.0.0.1", Port: adminPort, Username: "admin-" + deviceID, Password: "admin-password-" + deviceID + "-0123456789", Timeout: time.Second},
		TLS:             FRPCTLSConfig{Enabled: true, ServerName: "localhost", CAFile: "/tmp/yunqiao-test-ca.pem"},
		Tunnels:         []HTTPTunnel{{Name: "web", LocalIP: "127.0.0.1", LocalPort: 37010, CustomDomain: "Web.Example.Test"}},
		RevocationEpoch: 1, Revision: 1,
	}
}
