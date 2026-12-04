package updatesupervisor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func assertOutsideDecoyUnchanged(t *testing.T, outside, marker string, before os.FileInfo) {
	t.Helper()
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

func newOutsideRunDecoy(t *testing.T) (outside, marker string, before os.FileInfo) {
	t.Helper()
	outside = t.TempDir()
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	marker = filepath.Join(outside, "do-not-touch")
	if err := os.WriteFile(marker, []byte("outside decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(outside)
	if err != nil {
		t.Fatal(err)
	}
	return outside, marker, before
}

func TestInitRejectsBootstrapRunSymlinkWithoutTouchingOutside(t *testing.T) {
	cfg := newTestConfig(t)
	release := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	if err := ensureChildDirectory(cfg.DataDir, cfg, true); err != nil {
		t.Fatal(err)
	}
	outside, marker, before := newOutsideRunDecoy(t)
	if err := os.Symlink(outside, filepath.Join(cfg.DataDir, "run")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	signaturePath := filepath.Join(dir, "manifest.sig")
	if err := os.WriteFile(manifestPath, release.raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, release.signature, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(context.Background(), cfg, InitOptions{
		ManifestPath: manifestPath, SignaturePath: signaturePath, PackagePath: release.packagePath,
		Now: func() time.Time { return supervisorTestNow },
	}); err == nil {
		t.Fatal("bootstrap accepted symlink run base")
	}
	assertOutsideDecoyUnchanged(t, outside, marker, before)
	if _, err := os.Lstat(filepath.Join(cfg.Root, "current")); !os.IsNotExist(err) {
		t.Fatalf("failed bootstrap published current: %v", err)
	}
}

func TestBootstrapAnchoredRunRejectsParentAndLeafSymlinks(t *testing.T) {
	for _, test := range []struct {
		name   string
		attack func(t *testing.T, cfg Config, outside string)
	}{
		{name: "parent replaced after anchor open", attack: func(t *testing.T, cfg Config, outside string) {
			if err := os.Rename(filepath.Join(cfg.DataDir, "run"), filepath.Join(cfg.DataDir, "run-original")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(cfg.DataDir, "run")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "existing leaf symlink", attack: func(t *testing.T, cfg Config, outside string) {
			if err := os.Symlink(outside, filepath.Join(cfg.DataDir, "run", "l-attack")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := newTestConfig(t)
			if err := ensureChildDirectory(cfg.DataDir, cfg, true); err != nil {
				t.Fatal(err)
			}
			anchor, err := openDataAnchorWithoutRun(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer anchor.Close()
			if err := ensureAnchoredRunBase(anchor, cfg); err != nil {
				t.Fatal(err)
			}
			outside, marker, before := newOutsideRunDecoy(t)
			test.attack(t, cfg, outside)
			if err := createAnchoredRunDir(anchor, filepath.Join("run", "l-attack"), cfg); err == nil {
				t.Fatal("bootstrap-anchored launch creation accepted symlink attack")
			}
			assertOutsideDecoyUnchanged(t, outside, marker, before)
		})
	}
}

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
