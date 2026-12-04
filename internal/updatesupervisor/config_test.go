package updatesupervisor

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestConfigJSONUsesExplicitDurationsAndDefaults(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("supervisor configuration is supported on Linux only")
	}
	dir := newConfigTestDir(t)
	path := filepath.Join(dir, "config.json")
	key := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	uid, gid := testChildIdentity()
	raw := `{
		"root":"` + filepath.Join(dir, "root") + `",
		"role":"manager",
		"data_dir":"` + filepath.Join(dir, "data") + `",
		"public_key":"` + key + `",
		"health_timeout":"2.5s",
		"stop_timeout":"3s",
		"child_uid":` + itoa(uid) + `,
		"child_gid":` + itoa(gid) + `,
		"args":["-test.run=TestUpdateSupervisorHelper","--","{release}","{data}"]
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.CheckInterval != 6*time.Hour || cfg.HealthTimeout != 2500*time.Millisecond || cfg.StopTimeout != 3*time.Second {
		t.Fatalf("unexpected durations: %+v", cfg)
	}
	if _, err := cfg.key(); err != nil {
		t.Fatalf("public key: %v", err)
	}
	if len(cfg.PublicKey) != 43 || strings.Contains(cfg.PublicKey, "=") {
		t.Fatalf("public key is not canonical unpadded RawStdEncoding: %q", cfg.PublicKey)
	}
	if err := cfg.validateIdentity(os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("identity: %v", err)
	}
}

func TestConfigRejectsUnsafeLayoutAndArguments(t *testing.T) {
	dir := newConfigTestDir(t)
	valid := Config{
		Root: filepath.Join(dir, "root"), Role: "manager", DataDir: filepath.Join(dir, "data"),
		PublicKey:     base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
		CheckInterval: 6 * time.Hour, HealthTimeout: time.Second, StopTimeout: time.Second,
		ChildUID: os.Getuid(), ChildGID: os.Getgid(), Args: []string{"{release}", "{data}"},
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "role", mutate: func(c *Config) { c.Role = "other" }},
		{name: "relative root", mutate: func(c *Config) { c.Root = "root" }},
		{name: "relative data", mutate: func(c *Config) { c.DataDir = "data" }},
		{name: "nested data", mutate: func(c *Config) { c.DataDir = filepath.Join(c.Root, "data") }},
		{name: "nested root", mutate: func(c *Config) { c.Root = filepath.Join(c.DataDir, "root") }},
		{name: "short interval", mutate: func(c *Config) { c.CheckInterval = 59 * time.Second }},
		{name: "missing key", mutate: func(c *Config) { c.PublicKey = "" }},
		{name: "padded key", mutate: func(c *Config) { c.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) }},
		{name: "unknown placeholder", mutate: func(c *Config) { c.Args = []string{"{data}", "{root}"} }},
		{name: "missing external data", mutate: func(c *Config) { c.Args = []string{"{release}"} }},
		{name: "NUL argument", mutate: func(c *Config) { c.Args = []string{"ok\x00bad"} }},
		{name: "binary override", mutate: func(c *Config) { c.Args = []string{"{release}/bin/yunqiao-connector"} }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid
			cfg.Args = append([]string(nil), valid.Args...)
			test.mutate(&cfg)
			if err := cfg.validate(); err == nil {
				t.Fatal("accepted unsafe config")
			}
		})
	}
}

func TestConfigIdentityFailsClosed(t *testing.T) {
	cfg := Config{ChildUID: 1001, ChildGID: 1001}
	if os.Getuid() == 0 {
		if err := cfg.validateIdentity(0, 0); err != nil {
			t.Fatalf("valid non-root child identity rejected: %v", err)
		}
		cfg.ChildUID = 0
		if err := cfg.validateIdentity(0, 0); err == nil {
			t.Fatal("root accepted a root child")
		}
	} else if err := cfg.validateIdentity(os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("non-root accepted different child identity")
	}
}

func TestLoadConfigRejectsSymlinkUnknownAndNonStringDuration(t *testing.T) {
	dir := newConfigTestDir(t)
	target := filepath.Join(dir, "target.json")
	key := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	uid, gid := testChildIdentity()
	base := `{"root":"` + filepath.Join(dir, "root") + `","role":"connector","data_dir":"` + filepath.Join(dir, "data") + `","public_key":"` + key + `","child_uid":` + itoa(uid) + `,"child_gid":` + itoa(gid) + ``
	if err := os.WriteFile(target, []byte(base+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(link); err == nil {
		t.Fatal("accepted symlink config")
	}
	for name, suffix := range map[string]string{
		"unknown":          `,"unexpected":true}`,
		"numeric duration": `,"check_interval":60}`,
		"bad duration":     `,"check_interval":"six hours"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(base+suffix), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func itoa(value int) string {
	// Avoid fmt in every test table and keep JSON integer formatting unambiguous.
	if value == 0 {
		return "0"
	}
	var buf [32]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}
