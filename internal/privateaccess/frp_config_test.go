package privateaccess

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"yunqiao/internal/tlsconfig"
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
	server, err := RenderPrivateFRPS(PrivateFRPSConfig{Purpose: PrivatePurpose, InstanceID: c.InstanceID, BindPort: c.ServerPort, Token: c.Token, PluginCredential: configSecret(t, "plugin"), Admin: admin, PluginPort: 37005})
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
			// Preserve the existing 0600 persistence assertion; verify itself uses
			// only the in-memory SecretJSON environment below.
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
			cmd.Env = make([]string, 0, len(env))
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
	s := PrivateFRPSConfig{Purpose: PrivatePurpose, InstanceID: c.InstanceID, BindPort: 37001, Token: c.Token, PluginCredential: configSecret(t, "plugin"), PluginPort: 37005}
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

func TestPrivateServerPluginCredentialIsolation(t *testing.T) {
	s := PrivateFRPSConfig{
		Purpose: PrivatePurpose, InstanceID: "private_i", BindPort: 37001,
		Token: configSecret(t, "token"), PluginCredential: configSecret(t, "plugin"), PluginPort: 37005,
		Admin: &PrivateAdmin{Port: 37004, User: "private_admin", Password: configSecret(t, "admin")},
	}
	r, err := RenderPrivateFRPS(s)
	if err != nil {
		t.Fatal(err)
	}
	const expectedPath = `path = "/private-access/private_i/{{ .Envs.YUNQIAO_PRIVATE_PLUGIN }}"`
	if strings.Count(r.Preview(), expectedPath) != 1 || strings.Contains(r.Preview(), "path = \"/private-access/private_i\"\n") {
		t.Fatal("server plugin path is not the exact instance-scoped environment template")
	}
	var secrets map[string]string
	if err := json.Unmarshal(r.SecretJSON, &secrets); err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 3 || secrets[privateTokenEnv] != s.Token.Value || secrets[privatePluginEnv] != s.PluginCredential.Value || secrets[privateAdminEnv] != s.Admin.Password.Value {
		t.Fatal("frps plugin credential did not retain the exact server secret environment")
	}
	withoutAdmin := s
	withoutAdmin.Admin = nil
	withoutAdminRendered, err := RenderPrivateFRPS(withoutAdmin)
	if err != nil {
		t.Fatal(err)
	}
	secrets = nil
	if err := json.Unmarshal(withoutAdminRendered.SecretJSON, &secrets); err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 2 || secrets[privateTokenEnv] != s.Token.Value || secrets[privatePluginEnv] != s.PluginCredential.Value {
		t.Fatal("frps without admin must contain exactly token and plugin secrets")
	}

	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	renderedJSON, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	outputs := []string{
		r.Preview(), fmt.Sprint(r), fmt.Sprintf("%#v", r),
		fmt.Sprint(s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s),
		fmt.Sprint(s.PluginCredential), fmt.Sprintf("%#v", s.PluginCredential),
		string(encoded), string(renderedJSON),
	}
	for _, secret := range []PrivateSecret{s.Token, s.PluginCredential, s.Admin.Password} {
		for _, output := range outputs {
			if strings.Contains(output, secret.Value) {
				t.Fatal("frps plugin credential or another server secret leaked")
			}
		}
	}

	for _, tc := range []struct {
		name   string
		mutate func(*PrivateFRPSConfig)
	}{
		{name: "missing plugin", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential = PrivateSecret{} }},
		{name: "missing plugin ref", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Ref = "" }},
		{name: "missing plugin value", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Value = "" }},
		{name: "malformed plugin", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Value = "not-hex" }},
		{name: "short plugin", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Value = strings.Repeat("a", 63) }},
		{name: "non hex plugin", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Value = strings.Repeat("x", 64) }},
		{name: "token and plugin equal ref", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Ref = c.Token.Ref }},
		{name: "token and plugin equal value", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Value = c.Token.Value }},
		{name: "admin and token equal ref", mutate: func(c *PrivateFRPSConfig) { c.Admin.Password.Ref = c.Token.Ref }},
		{name: "admin and token equal value", mutate: func(c *PrivateFRPSConfig) { c.Admin.Password.Value = c.Token.Value }},
		{name: "admin and plugin equal ref", mutate: func(c *PrivateFRPSConfig) { c.Admin.Password.Ref = c.PluginCredential.Ref }},
		{name: "admin and plugin equal value", mutate: func(c *PrivateFRPSConfig) { c.Admin.Password.Value = c.PluginCredential.Value }},
		{name: "instance path traversal", mutate: func(c *PrivateFRPSConfig) { c.InstanceID = "../escape" }},
		{name: "instance template injection", mutate: func(c *PrivateFRPSConfig) { c.InstanceID = "private_i/{{ .Envs.YUNQIAO_PRIVATE_PLUGIN }}" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := s
			admin := *s.Admin
			bad.Admin = &admin
			tc.mutate(&bad)
			_, err := RenderPrivateFRPS(bad)
			if err == nil {
				t.Fatal("invalid or reused server plugin credential was accepted")
			}
			for _, secret := range []PrivateSecret{bad.Token, bad.PluginCredential, bad.Admin.Password} {
				if secret.Value != "" && strings.Contains(err.Error(), secret.Value) {
					t.Fatal("server validation error exposed a secret")
				}
			}
		})
	}

	client := privateClientFixture(t)
	clientRendered, err := RenderPrivateFRPC(client)
	if err != nil {
		t.Fatal(err)
	}
	var clientSecrets map[string]string
	if err := json.Unmarshal(clientRendered.SecretJSON, &clientSecrets); err != nil {
		t.Fatal(err)
	}
	if _, present := clientSecrets[privatePluginEnv]; present || strings.Contains(clientRendered.Preview(), privatePluginEnv) {
		t.Fatal("client renderer acquired the server-only plugin secret")
	}
}

func TestPrivateServerCredentialHexCaseAliases(t *testing.T) {
	base := PrivateFRPSConfig{
		Purpose: PrivatePurpose, InstanceID: "private_i", BindPort: 37001, PluginPort: 37005,
		Token:            PrivateSecret{Ref: "token", Value: strings.Repeat("a", 64)},
		PluginCredential: PrivateSecret{Ref: "plugin", Value: strings.Repeat("b", 64)},
		Admin:            &PrivateAdmin{Port: 37004, User: "private_admin", Password: PrivateSecret{Ref: "admin", Value: strings.Repeat("c", 64)}},
	}
	for _, tc := range []struct {
		name   string
		mutate func(*PrivateFRPSConfig)
	}{
		{name: "token plugin alias", mutate: func(c *PrivateFRPSConfig) { c.PluginCredential.Value = strings.ToUpper(c.Token.Value) }},
		{name: "admin plugin alias", mutate: func(c *PrivateFRPSConfig) { c.Admin.Password.Value = strings.ToUpper(c.PluginCredential.Value) }},
		{name: "admin token alias", mutate: func(c *PrivateFRPSConfig) { c.Admin.Password.Value = strings.ToUpper(c.Token.Value) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := base
			admin := *base.Admin
			bad.Admin = &admin
			tc.mutate(&bad)
			if _, err := RenderPrivateFRPS(bad); err == nil {
				t.Fatal("hex case alias of the same server secret was accepted")
			}
		})
	}

	valid := base
	valid.PluginCredential.Value = strings.Repeat("D", 64)
	r, err := RenderPrivateFRPS(valid)
	if err != nil {
		t.Fatal("distinct uppercase server plugin secret was rejected:", err)
	}
	var secrets map[string]string
	if err := json.Unmarshal(r.SecretJSON, &secrets); err != nil {
		t.Fatal(err)
	}
	if secrets[privatePluginEnv] != strings.Repeat("D", 64) {
		t.Fatal("server plugin env rewrote the original uppercase secret")
	}
}

func TestPrivateClientCredentialHexCaseAliases(t *testing.T) {
	base := privateClientFixture(t)
	base.Token = PrivateSecret{Ref: "token", Value: strings.Repeat("a", 64)}
	base.Credential = PrivateSecret{Ref: "credential", Value: strings.Repeat("b", 64)}
	base.GrantSecret = PrivateSecret{Ref: "grant", Value: strings.Repeat("c", 64)}
	base.Admin = &PrivateAdmin{Port: 37004, User: "private_admin", Password: PrivateSecret{Ref: "admin", Value: strings.Repeat("d", 64)}}
	for _, tc := range []struct {
		name   string
		mutate func(*PrivateClientConfig)
	}{
		{name: "token credential alias", mutate: func(c *PrivateClientConfig) { c.Credential.Value = strings.ToUpper(c.Token.Value) }},
		{name: "token grant alias", mutate: func(c *PrivateClientConfig) { c.GrantSecret.Value = strings.ToUpper(c.Token.Value) }},
		{name: "credential grant alias", mutate: func(c *PrivateClientConfig) { c.GrantSecret.Value = strings.ToUpper(c.Credential.Value) }},
		{name: "admin token alias", mutate: func(c *PrivateClientConfig) { c.Admin.Password.Value = strings.ToUpper(c.Token.Value) }},
		{name: "admin credential alias", mutate: func(c *PrivateClientConfig) { c.Admin.Password.Value = strings.ToUpper(c.Credential.Value) }},
		{name: "admin grant alias", mutate: func(c *PrivateClientConfig) { c.Admin.Password.Value = strings.ToUpper(c.GrantSecret.Value) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := base
			admin := *base.Admin
			bad.Admin = &admin
			tc.mutate(&bad)
			if _, err := RenderPrivateFRPC(bad); err == nil {
				t.Fatal("hex case alias of the same client secret was accepted")
			}
		})
	}

	valid := base
	valid.Credential.Value = strings.Repeat("E", 64)
	r, err := RenderPrivateFRPC(valid)
	if err != nil {
		t.Fatal("distinct uppercase client credential was rejected:", err)
	}
	var secrets map[string]string
	if err := json.Unmarshal(r.SecretJSON, &secrets); err != nil {
		t.Fatal(err)
	}
	if secrets[privateCredentialEnv] != strings.Repeat("E", 64) {
		t.Fatal("client credential env rewrote the original uppercase secret")
	}
}

func privateTLSFiles(t *testing.T) tlsconfig.Files {
	t.Helper()
	files, err := tlsconfig.EnsureDevelopmentCertificates(t.TempDir(), []string{"192.0.2.20", "2001:db8::20", "private.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func privateRemoteClientFixture(t *testing.T, files tlsconfig.Files) PrivateClientConfig {
	t.Helper()
	c := privateClientFixture(t)
	c.ServerAddr = "192.0.2.20"
	c.TLS = PrivateFRPCTLSConfig{Enabled: true, ServerName: "private.example.test", CAFile: files.CACertFile}
	return c
}

func TestPrivateRemoteEndpointRequiresExplicitTLS(t *testing.T) {
	files := privateTLSFiles(t)
	for _, endpoint := range []string{"192.0.2.20", "2001:db8::20"} {
		for _, role := range []string{"provider", "visitor"} {
			t.Run(endpoint+"/"+role, func(t *testing.T) {
				c := privateRemoteClientFixture(t, files)
				c.ServerAddr = endpoint
				c.Role = role
				r, err := RenderPrivateFRPC(c)
				if err != nil {
					t.Fatal(err)
				}
				for _, expected := range []string{"serverAddr = " + strconv.Quote(endpoint), "transport.tls.enable = true", "transport.tls.serverName = \"private.example.test\"", "transport.tls.trustedCaFile = " + strconv.Quote(files.CACertFile)} {
					if !strings.Contains(r.Preview(), expected) {
						t.Fatalf("missing explicit remote TLS field %q", expected)
					}
				}
			})
		}
	}

	for _, endpoint := range []string{"127.0.0.1", "::1"} {
		c := privateClientFixture(t)
		c.ServerAddr = endpoint
		r, err := RenderPrivateFRPC(c)
		if err != nil {
			t.Fatalf("legacy loopback endpoint %q rejected: %v", endpoint, err)
		}
		for _, field := range []string{"transport.tls.enable", "transport.tls.serverName", "transport.tls.trustedCaFile"} {
			if strings.Contains(r.Preview(), field) {
				t.Fatalf("legacy loopback emitted explicit TLS override %q", field)
			}
		}
	}

	for _, tc := range []struct {
		name   string
		mutate func(*PrivateClientConfig)
	}{
		{name: "remote without TLS", mutate: func(c *PrivateClientConfig) { c.TLS = PrivateFRPCTLSConfig{} }},
		{name: "DNS destination", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "manager.example.test" }},
		{name: "unspecified IPv4", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "0.0.0.0" }},
		{name: "unspecified IPv6", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "::" }},
		{name: "link local IPv4", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "169.254.10.20" }},
		{name: "link local IPv6", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "fe80::20" }},
		{name: "IPv6 zone", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "fe80::20%eth0" }},
		{name: "multicast IPv4", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "224.0.0.20" }},
		{name: "multicast IPv6", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "ff02::20" }},
		{name: "broadcast", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "255.255.255.255" }},
		{name: "missing server name", mutate: func(c *PrivateClientConfig) { c.TLS.ServerName = "" }},
		{name: "missing CA", mutate: func(c *PrivateClientConfig) { c.TLS.CAFile = "" }},
		{name: "relative CA", mutate: func(c *PrivateClientConfig) { c.TLS.CAFile = "ca.pem" }},
		{name: "CA quote injection", mutate: func(c *PrivateClientConfig) { c.TLS.CAFile = files.CACertFile + "\"\nserverPort = 1" }},
		{name: "server name CRLF", mutate: func(c *PrivateClientConfig) { c.TLS.ServerName = "private.example.test\r\nserverPort = 1" }},
		{name: "disabled TLS with trust", mutate: func(c *PrivateClientConfig) { c.ServerAddr = "127.0.0.1"; c.TLS.Enabled = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := privateRemoteClientFixture(t, files)
			tc.mutate(&c)
			if _, err := RenderPrivateFRPC(c); err == nil {
				t.Fatal("unsafe remote endpoint or TLS configuration accepted")
			} else if strings.Contains(err.Error(), c.Token.Value) {
				t.Fatal("error leaked secret")
			}
		})
	}
}

func TestPrivateServerBindAddressRequiresTLSBeyondLoopback(t *testing.T) {
	files := privateTLSFiles(t)
	base := PrivateFRPSConfig{Purpose: PrivatePurpose, InstanceID: "private_i", BindPort: 37001, Token: configSecret(t, "token"), PluginCredential: configSecret(t, "plugin"), PluginPort: 37005}
	for _, tc := range []struct {
		name, addr string
		tls        bool
	}{
		{name: "default loopback", addr: "127.0.0.1"},
		{name: "explicit IPv4 loopback", addr: "127.0.0.1"},
		{name: "IPv6 loopback", addr: "::1"},
		{name: "unspecified IPv4", addr: "0.0.0.0", tls: true},
		{name: "unspecified IPv6", addr: "::", tls: true},
		{name: "specific non-loopback", addr: "192.0.2.20", tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			if tc.name != "default loopback" {
				c.BindAddr = tc.addr
			}
			if tc.tls {
				c.TLS = PrivateFRPSTLSConfig{Enabled: true, CertFile: files.ServerCertFile, KeyFile: files.ServerKeyFile}
			}
			r, err := RenderPrivateFRPS(c)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(r.Preview(), "bindAddr = "+strconv.Quote(tc.addr)) {
				t.Fatal("bind address mismatch")
			}
			if strings.Contains(r.Preview(), "vhostHTTPPort") || strings.Contains(r.Preview(), "vhostHTTPSPort") || strings.Contains(r.Preview(), "remotePort") || strings.Contains(r.Preview(), "allowPorts") {
				t.Fatal("public listener configuration emitted")
			}
			if tc.tls {
				for _, expected := range []string{"transport.tls.force = true", "transport.tls.certFile = " + strconv.Quote(files.ServerCertFile), "transport.tls.keyFile = " + strconv.Quote(files.ServerKeyFile)} {
					if !strings.Contains(r.Preview(), expected) {
						t.Fatalf("missing server TLS field %q", expected)
					}
				}
			} else if !strings.Contains(r.Preview(), "transport.tls.force = false") || strings.Contains(r.Preview(), "transport.tls.certFile") || strings.Contains(r.Preview(), "transport.tls.keyFile") {
				t.Fatal("ambiguous loopback TLS configuration")
			}
		})
	}

	for _, tc := range []struct {
		name   string
		mutate func(*PrivateFRPSConfig)
	}{
		{name: "wildcard without TLS", mutate: func(c *PrivateFRPSConfig) { c.BindAddr = "0.0.0.0" }},
		{name: "non-loopback without TLS", mutate: func(c *PrivateFRPSConfig) { c.BindAddr = "192.0.2.20" }},
		{name: "DNS bind", mutate: func(c *PrivateFRPSConfig) {
			c.BindAddr = "manager.example.test"
			c.TLS = PrivateFRPSTLSConfig{Enabled: true, CertFile: files.ServerCertFile, KeyFile: files.ServerKeyFile}
		}},
		{name: "multicast bind", mutate: func(c *PrivateFRPSConfig) {
			c.BindAddr = "224.0.0.20"
			c.TLS = PrivateFRPSTLSConfig{Enabled: true, CertFile: files.ServerCertFile, KeyFile: files.ServerKeyFile}
		}},
		{name: "missing certificate", mutate: func(c *PrivateFRPSConfig) {
			c.BindAddr = "0.0.0.0"
			c.TLS = PrivateFRPSTLSConfig{Enabled: true, KeyFile: files.ServerKeyFile}
		}},
		{name: "missing key", mutate: func(c *PrivateFRPSConfig) {
			c.BindAddr = "0.0.0.0"
			c.TLS = PrivateFRPSTLSConfig{Enabled: true, CertFile: files.ServerCertFile}
		}},
		{name: "relative certificate", mutate: func(c *PrivateFRPSConfig) {
			c.BindAddr = "0.0.0.0"
			c.TLS = PrivateFRPSTLSConfig{Enabled: true, CertFile: "server.pem", KeyFile: files.ServerKeyFile}
		}},
		{name: "key CRLF injection", mutate: func(c *PrivateFRPSConfig) {
			c.BindAddr = "0.0.0.0"
			c.TLS = PrivateFRPSTLSConfig{Enabled: true, CertFile: files.ServerCertFile, KeyFile: files.ServerKeyFile + "\r\nbindPort = 1"}
		}},
		{name: "disabled TLS with paths", mutate: func(c *PrivateFRPSConfig) { c.TLS = PrivateFRPSTLSConfig{CertFile: files.ServerCertFile} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mutate(&c)
			if _, err := RenderPrivateFRPS(c); err == nil {
				t.Fatal("unsafe server bind or TLS configuration accepted")
			}
		})
	}
}

func verifyPrivateTLSOfficial(t *testing.T, binary string, r RenderedConfig) {
	t.Helper()
	dir := os.Getenv("YQ_FRP_BIN_DIR")
	if dir == "" {
		dir = "/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64"
	}
	bin := filepath.Join(dir, binary)
	if _, err := os.Stat(bin); err != nil {
		t.Skip("not_run: existing official binary unavailable")
	}
	version, err := exec.Command(bin, "--version").Output()
	if err != nil || strings.TrimSpace(string(version)) != "0.72.0" {
		t.Fatal("official binary version mismatch")
	}
	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tmp, "private.toml")
	if err := os.WriteFile(path, r.TOML, 0600); err != nil {
		t.Fatal(err)
	}
	var env map[string]string
	if json.Unmarshal(r.SecretJSON, &env) != nil {
		t.Fatal("invalid secret JSON")
	}
	cmd := exec.Command(bin, "verify", "--strict-config=true", "-c", path)
	cmd.Env = make([]string, 0, len(env))
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	// frp error text may contain expanded secrets. Never surface raw output.
	if err := cmd.Run(); err != nil {
		t.Fatal("official verify failed (output suppressed)")
	}
	t.Log("official v0.72.0 accepted TLS fields; no listeners or TLS handshake started")
}

func TestPrivateOfficialVerifyTLSAndSecretIsolation(t *testing.T) {
	files := privateTLSFiles(t)
	c := privateRemoteClientFixture(t, files)
	admin := &PrivateAdmin{Port: 37004, User: "private_admin", Password: configSecret(t, "tls_admin")}
	serverConfig := PrivateFRPSConfig{Purpose: PrivatePurpose, InstanceID: c.InstanceID, BindAddr: "0.0.0.0", BindPort: c.ServerPort, Token: c.Token, PluginCredential: configSecret(t, "plugin"), Admin: admin, PluginPort: 37005, TLS: PrivateFRPSTLSConfig{Enabled: true, CertFile: files.ServerCertFile, KeyFile: files.ServerKeyFile}}
	server, err := RenderPrivateFRPS(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	verifyPrivateTLSOfficial(t, "frps", server)
	encodedServer, err := json.Marshal(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	renderedServer, err := json.Marshal(server)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []PrivateSecret{c.Token, serverConfig.PluginCredential, admin.Password} {
		for _, output := range []string{server.Preview(), fmt.Sprint(server), fmt.Sprintf("%#v", server), fmt.Sprintf("%+v", serverConfig), string(encodedServer), string(renderedServer)} {
			if strings.Contains(output, secret.Value) {
				t.Fatal("frps secret leaked")
			}
		}
	}
	var serverSecrets map[string]string
	if err := json.Unmarshal(server.SecretJSON, &serverSecrets); err != nil {
		t.Fatal(err)
	}
	if len(serverSecrets) != 3 || serverSecrets[privateTokenEnv] != c.Token.Value || serverSecrets[privatePluginEnv] != serverConfig.PluginCredential.Value || serverSecrets[privateAdminEnv] != admin.Password.Value {
		t.Fatal("frps secret environment is not independently scoped")
	}

	c.Admin = admin
	for _, role := range []string{"provider", "visitor"} {
		t.Run(role, func(t *testing.T) {
			c.Role = role
			r, err := RenderPrivateFRPC(c)
			if err != nil {
				t.Fatal(err)
			}
			verifyPrivateTLSOfficial(t, "frpc", r)
			encoded, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			rendered, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []PrivateSecret{c.Token, c.Credential, c.GrantSecret, admin.Password} {
				for _, output := range []string{r.Preview(), fmt.Sprint(r), fmt.Sprintf("%#v", r), fmt.Sprintf("%+v", c), string(encoded), string(rendered)} {
					if strings.Contains(output, secret.Value) {
						t.Fatal("frpc secret leaked")
					}
				}
			}
			var secrets map[string]string
			if err := json.Unmarshal(r.SecretJSON, &secrets); err != nil {
				t.Fatal(err)
			}
			if len(secrets) != 4 || secrets[privateTokenEnv] != c.Token.Value || secrets[privateCredentialEnv] != c.Credential.Value || secrets[privateGrantEnv] != c.GrantSecret.Value || secrets[privateAdminEnv] != admin.Password.Value {
				t.Fatal("frpc credential classes are not independently scoped")
			}
			if role == "provider" && (strings.Count(r.Preview(), "allowUsers =") != 1 || !strings.Contains(r.Preview(), `allowUsers = ["visitor_client"]`) || strings.Contains(r.Preview(), `allowUsers = ["*"]`)) {
				t.Fatal("provider does not have one exact visitor allow rule")
			}
		})
	}
}
