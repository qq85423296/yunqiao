package privateaccess

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func configSecret(t *testing.T, ref string) PrivateSecret {
	t.Helper()
	s, err := NewPrivateSecret(ref)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func privateClientFixture(t *testing.T) PrivateClientConfig {
	return PrivateClientConfig{Purpose: PrivatePurpose, InstanceID: "private_i", DeviceID: "device", ClientID: "client", GrantID: "g1", Role: "provider", Epoch: 1, ServerAddr: "127.0.0.1", ServerPort: 37001, Transport: "tcp", Token: configSecret(t, "token"), Credential: configSecret(t, "credential"), GrantSecret: configSecret(t, "grant"), GateIP: "127.0.0.1", GatePort: 37002, BindIP: "127.0.0.1", BindPort: 37003}
}
func TestPrivateConfigIsolationAndRedaction(t *testing.T) {
	c := privateClientFixture(t)
	for _, role := range []string{"provider", "visitor"} {
		c.Role = role
		r, err := RenderPrivateFRPC(c)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(r.Preview(), "remotePort") || strings.Contains(r.Preview(), "xtcp") || strings.Contains(r.Preview(), "fallback") {
			t.Fatal("unsupported public/xtcp fields")
		}
		encoded, _ := json.Marshal(c)
		rendered, _ := json.Marshal(r)
		for _, s := range []PrivateSecret{c.Token, c.Credential, c.GrantSecret} {
			for _, out := range []string{r.Preview(), fmt.Sprint(r), fmt.Sprintf("%#v", r), fmt.Sprintf("%+v", c), string(encoded), string(rendered)} {
				if strings.Contains(out, s.Value) {
					t.Fatal("secret leaked")
				}
			}
		}
		if role == "provider" && !strings.Contains(r.Preview(), `allowUsers = ["visitor_client"]`) {
			t.Fatal("missing exact allowUsers")
		}
		if role == "visitor" && (!strings.Contains(r.Preview(), `serverUser = "provider_device"`) || !strings.Contains(r.Preview(), `serverName = "grant_g1_s"`)) {
			t.Fatal("invalid visitor target")
		}
	}
	for _, mutate := range []func(*PrivateClientConfig){func(c *PrivateClientConfig) { c.Purpose = "public" }, func(c *PrivateClientConfig) { c.ClientID = "" }, func(c *PrivateClientConfig) { c.Transport = "quic" }, func(c *PrivateClientConfig) { c.Transport = "xtcp" }, func(c *PrivateClientConfig) { c.GateIP = "192.0.2.1" }, func(c *PrivateClientConfig) { c.GatePort = 0 }, func(c *PrivateClientConfig) { c.GrantSecret = c.Token }, func(c *PrivateClientConfig) { c.Role = "visitor"; c.BindPort = 0 }, func(c *PrivateClientConfig) { c.Role = "visitor"; c.BindIP = "0.0.0.0" }} {
		bad := privateClientFixture(t)
		mutate(&bad)
		_, err := RenderPrivateFRPC(bad)
		if err == nil {
			t.Fatal("invalid config accepted")
		}
		if strings.Contains(err.Error(), bad.Token.Value) {
			t.Fatal("error leaked secret")
		}
	}
}

// verify only parses configuration; it never starts a listener. The existing
// official binaries are used, with no download or archive-integrity claim.
func TestPrivateOfficialVerify(t *testing.T) {
	dir := os.Getenv("YQ_FRP_BIN_DIR")
	if dir == "" {
		dir = "/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64"
	}
	c := privateClientFixture(t)
	admin := &PrivateAdmin{Port: 37004, User: "private_admin", Password: configSecret(t, "admin")}
	server, err := RenderPrivateFRPS(PrivateFRPSConfig{Purpose: PrivatePurpose, InstanceID: c.InstanceID, BindPort: c.ServerPort, Token: c.Token, Admin: admin, PluginPort: 37005})
	if err != nil {
		t.Fatal(err)
	}
	c.Admin = admin
	for _, tc := range []struct {
		name, bin string
		render    func() (RenderedConfig, error)
	}{{"server", "frps", func() (RenderedConfig, error) { return server, nil }}, {"provider", "frpc", func() (RenderedConfig, error) { c.Role = "provider"; return RenderPrivateFRPC(c) }}, {"visitor", "frpc", func() (RenderedConfig, error) { c.Role = "visitor"; return RenderPrivateFRPC(c) }}} {
		t.Run(tc.name, func(t *testing.T) {
			bin := filepath.Join(dir, tc.bin)
			if _, err := os.Stat(bin); err != nil {
				t.Skip("not_run: existing official binary unavailable")
			}
			version, err := exec.Command(bin, "--version").Output()
			if err != nil || strings.TrimSpace(string(version)) != "0.72.0" {
				t.Fatal("official binary version mismatch")
			}
			r, err := tc.render()
			if err != nil {
				t.Fatal(err)
			}
			tmp := t.TempDir()
			if err := os.Chmod(tmp, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(tmp, "private.toml")
			secretPath := filepath.Join(tmp, "private-secrets.json")
			if err := os.WriteFile(path, r.TOML, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(secretPath, r.SecretJSON, 0600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(secretPath)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("unsafe secret file")
			}
			var env map[string]string
			if json.Unmarshal(r.SecretJSON, &env) != nil {
				t.Fatal("invalid secret JSON")
			}
			cmd := exec.Command(bin, "verify", "-c", path)
			cmd.Env = os.Environ()
			for k, v := range env {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			// frp error text may contain expanded secrets. Never surface raw output.
			if err := cmd.Run(); err != nil {
				t.Fatal("official verify failed (output suppressed)")
			}
			t.Log("official v0.72.0 verify passed; no listeners started")
		})
	}
}

func TestPrivateServerRequiresIndependentPolicyAndAdmin(t *testing.T) {
	c := privateClientFixture(t)
	s := PrivateFRPSConfig{Purpose: PrivatePurpose, InstanceID: c.InstanceID, BindPort: 37001, Token: c.Token, PluginPort: 37005}
	r, err := RenderPrivateFRPS(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Preview(), `bindAddr = "127.0.0.1"`) || strings.Contains(r.Preview(), "vhostHTTPPort") || strings.Contains(r.Preview(), "webServer") {
		t.Fatal("unexpected listeners")
	}
	for _, mutate := range []func(*PrivateFRPSConfig){func(c *PrivateFRPSConfig) { c.PluginPort = 0 }, func(c *PrivateFRPSConfig) { c.BindPort = 0 }, func(c *PrivateFRPSConfig) { c.Admin = &PrivateAdmin{Port: 37004, User: "admin", Password: c.Token} }} {
		bad := s
		mutate(&bad)
		if _, err := RenderPrivateFRPS(bad); err == nil {
			t.Fatal("unsafe server accepted")
		}
	}
}
