package manager

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigDefaultsAndValidation(t *testing.T) {
	config := Config{DBSecret: strings.Repeat("d", 32), WorkDir: t.TempDir(), SkipEngineStart: true}
	config.ApplyDefaults()
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	if config.PublicURL != "http://127.0.0.1:37000" {
		t.Fatalf("unexpected URL %s", config.PublicURL)
	}
	if config.DBPath != filepath.Join(config.WorkDir, "yunqiao.db") {
		t.Fatalf("unexpected DB path %s", config.DBPath)
	}
}

func TestConfigRejectsMissingSecretAndPublicHTTP(t *testing.T) {
	config := Config{SkipEngineStart: true}
	config.ApplyDefaults()
	if err := config.Validate(); err == nil {
		t.Fatal("expected missing DB secret to fail")
	}
	config.DBSecret = strings.Repeat("x", 32)
	config.Addr = "0.0.0.0:37000"
	config.PublicURL = "http://example.com"
	if err := config.Validate(); err == nil {
		t.Fatal("expected public HTTP to fail")
	}
}

func TestConfigDevInsecureHTTPRequiresExplicitFlag(t *testing.T) {
	config := Config{DBSecret: strings.Repeat("x", 32), WorkDir: t.TempDir(), SkipEngineStart: true}
	config.ApplyDefaults()
	config.Addr = "0.0.0.0:37000"
	config.PublicURL = "http://192.0.2.10:37000"
	if err := config.Validate(); err == nil {
		t.Fatal("public HTTP must still be rejected without the explicit development flag")
	}
	config.DevInsecure = true
	if err := config.Validate(); err != nil {
		t.Fatalf("explicit development mode should allow the HTTP test listener: %v", err)
	}
}

func TestConfigRequiresVerifiedEngineUnlessSkipped(t *testing.T) {
	config := Config{DBSecret: strings.Repeat("d", 32), WorkDir: t.TempDir()}
	config.ApplyDefaults()
	if err := config.Validate(); err == nil {
		t.Fatal("expected missing engine to fail")
	}
	binary := filepath.Join(t.TempDir(), "frps")
	if err := os.WriteFile(binary, []byte("test"), 0755); err != nil {
		t.Fatal(err)
	}
	config.FRPSBinary = binary
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
}
