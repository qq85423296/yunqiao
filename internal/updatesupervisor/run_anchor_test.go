package updatesupervisor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnchoredRunOperationsRejectParentSymlinkReplacementWithoutTouchingOutside(t *testing.T) {
	cfg := newTestConfig(t)
	if err := ensureChildDirectory(cfg.DataDir, cfg, true); err != nil {
		t.Fatal(err)
	}
	if err := ensureChildDirectory(filepath.Join(cfg.DataDir, "run"), cfg, true); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(outside, "do-not-touch")
	if err := os.WriteFile(marker, []byte("outside decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(outside)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := openDataAnchor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	if err := os.Rename(filepath.Join(cfg.DataDir, "run"), filepath.Join(cfg.DataDir, "run-original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(cfg.DataDir, "run")); err != nil {
		t.Fatal(err)
	}
	if err := createAnchoredRunDir(anchor, filepath.Join("run", "l-attack"), cfg); err == nil {
		t.Fatal("anchored mkdir/chown accepted escaping parent symlink")
	}
	if err := removeAnchoredRunDir(anchor, filepath.Join("run", "l-attack")); err == nil {
		t.Fatal("anchored RemoveAll accepted escaping parent symlink")
	}
	after, err := os.Lstat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if fileUID(after) != fileUID(before) || fileGID(after) != fileGID(before) || after.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("outside decoy ownership/mode changed: before=%v after=%v", before, after)
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "outside decoy" {
		t.Fatalf("outside decoy content changed: %q %v", raw, err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "l-attack")); !os.IsNotExist(err) {
		t.Fatalf("escaping run directory was created outside: %v", err)
	}
}
