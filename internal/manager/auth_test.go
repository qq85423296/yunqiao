package manager

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPasswordAuthFirstSetupAndLogin(t *testing.T) {
	dir := t.TempDir()
	auth, err := LoadPasswordAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !auth.SetupRequired() {
		t.Fatal("new installation did not require setup")
	}
	if _, err := os.Stat(filepath.Join(dir, "setup-bootstrap")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("new installation still creates a random setup link")
	}
	if err := auth.Setup("", "http://127.0.0.1:37000", "127.0.0.1"); err == nil {
		t.Fatal("empty password accepted")
	}
	password := "correct horse 2026"
	if err := auth.Setup(password, "http://127.0.0.1:37000", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if auth.SetupRequired() || !auth.Verify(password) || auth.Verify("wrong-password") {
		t.Fatal("password verification state is wrong")
	}
	if err := auth.Setup(password, "http://127.0.0.1:37000", "127.0.0.1"); !errors.Is(err, errSetupAlreadyComplete) {
		t.Fatalf("second setup error = %v", err)
	}
	encoded, err := os.ReadFile(filepath.Join(dir, "admin-password.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), password) || !strings.Contains(string(encoded), "$2") {
		t.Fatal("password file is not a bcrypt hash")
	}
	info, err := os.Stat(filepath.Join(dir, "admin-password.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("password file mode = %v %v", info.Mode(), err)
	}
	restarted, err := LoadPasswordAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.SetupRequired() || !restarted.Verify(password) || restarted.PublicURL != "http://127.0.0.1:37000" || restarted.RelayAddr != "127.0.0.1" {
		t.Fatal("password or public endpoint did not survive restart")
	}
}

func TestPasswordAuthAcceptsUserChosenPasswords(t *testing.T) {
	for _, password := range []string{"x", "中文密码", "🔑", "  ", strings.Repeat("长", 100)} {
		auth, err := LoadPasswordAuth(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := auth.Setup(password, "http://127.0.0.1:37000", "127.0.0.1"); err != nil {
			t.Fatalf("user password %q rejected: %v", password, err)
		}
		if !auth.Verify(password) {
			t.Fatalf("user password %q did not verify", password)
		}
	}
}

func TestNormalizePublicEndpoint(t *testing.T) {
	url, relay, err := normalizePublicEndpoint("http://203.0.113.10:37000/")
	if err != nil || url != "http://203.0.113.10:37000" || relay != "203.0.113.10" {
		t.Fatalf("endpoint = %q %q %v", url, relay, err)
	}
	for _, invalid := range []string{"http://example.com:37000", "http://203.0.113.10", "ftp://203.0.113.10:37000", "http://203.0.113.10:37000/path"} {
		if _, _, err := normalizePublicEndpoint(invalid); err == nil {
			t.Fatalf("invalid endpoint accepted: %s", invalid)
		}
	}
}

func TestPasswordAuthRejectsCorruptFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "admin-password.json"), []byte("not-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPasswordAuth(dir); err == nil {
		t.Fatal("corrupt password file accepted")
	}
}
