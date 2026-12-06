package updatesupervisor

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func assertInstalledReleaseIntegrity(t *testing.T, cfg Config, release testRelease, record Release) {
	t.Helper()
	id := release.manifest.Version + "-" + release.candidate.ManifestSHA256[:16]
	if record.ID != id || record.ManifestSHA256 != release.candidate.ManifestSHA256 {
		t.Fatalf("release identity mismatch: %+v", record)
	}
	directory := filepath.Join(cfg.Root, "releases", id)
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o555 {
		t.Fatalf("published release is not immutable 0555: %v %v", info, err)
	}
	raw, err := os.ReadFile(filepath.Join(directory, "update-manifest.json"))
	if err != nil || !bytes.Equal(raw, release.raw) {
		t.Fatalf("signed manifest bytes changed: %v", err)
	}
	signature, err := os.ReadFile(filepath.Join(directory, "update-manifest.sig"))
	if err != nil || !bytes.Equal(signature, release.signature) {
		t.Fatalf("detached signature bytes changed: %v", err)
	}
	version, err := os.ReadFile(filepath.Join(directory, "yunqiao-version"))
	if err != nil || string(version) != release.manifest.Version+"\n" {
		t.Fatalf("signed version file changed: %q %v", version, err)
	}
	appHash, err := hashRegularExecutable(filepath.Join(directory, "bin", "yunqiao-"+cfg.Role))
	if err != nil || appHash != record.AppSHA256 {
		t.Fatalf("published app hash changed: %s vs %s, %v", appHash, record.AppSHA256, err)
	}
	engineName := "frps"
	if cfg.Role == "connector" {
		engineName = "frpc"
	}
	engineHash, err := hashRegularExecutable(filepath.Join(directory, "bin", engineName))
	if err != nil || engineHash != record.EngineSHA256 {
		t.Fatalf("published engine hash changed: %s vs %s, %v", engineHash, record.EngineSHA256, err)
	}
}

func TestNonRootPublishOnStandardLinuxTmpPreservesSignedContent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("non-root regression")
	}
	cfg := newTestConfig(t)
	if filepath.Dir(cfg.Root) != "/tmp" {
		t.Fatalf("regression root is %s, want direct /tmp child", cfg.Root)
	}
	if err := ensureChildDirectory(cfg.DataDir, cfg, true); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(cfg.DataDir, "existing-revocation-ledger")
	original := []byte("existing data must not change\x00\xff")
	if err := os.WriteFile(sentinel, original, 0o600); err != nil {
		t.Fatal(err)
	}
	release := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, release)
	state := readTestState(t, cfg.Root)
	assertInstalledReleaseIntegrity(t, cfg, release, state.Current)
	if got := currentTestRelease(t, cfg.Root); got != state.Current.ID {
		t.Fatalf("current = %s, want %s", got, state.Current.ID)
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("existing DataDir content changed: %q %v", got, err)
	}
}

type publishFixture struct {
	root        string
	releases    string
	destination string
	final       string
	staging     string
	oldID       string
	newID       string
	dataFile    string
	manifest    []byte
	signature   []byte
}

func newPublishFixture(t *testing.T) publishFixture {
	t.Helper()
	root := t.TempDir()
	oldID := "v1.0.0-0123456789abcdef"
	newID := "v1.1.0-abcdef0123456789"
	releases := filepath.Join(root, "releases")
	old := filepath.Join(releases, oldID)
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "old-binary"), []byte("old signed A"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(old, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", oldID), filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(root, ".staging", "candidate")
	destination := filepath.Join(staging, "release")
	if err := os.MkdirAll(destination, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(staging, 0o711); err != nil {
		t.Fatal(err)
	}
	fixture := publishFixture{
		root: root, releases: releases, destination: destination, final: filepath.Join(releases, newID),
		staging: staging, oldID: oldID, newID: newID,
		dataFile: filepath.Join(t.TempDir(), "revocation-ledger"),
		manifest: []byte("exact signed manifest bytes"), signature: []byte("exact binary signature"),
	}
	if err := os.WriteFile(filepath.Join(destination, "update-manifest.json"), fixture.manifest, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(destination, "update-manifest.sig"), fixture.signature, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(destination, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.dataFile, []byte("new revocation must survive"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = removeTree(root) })
	return fixture
}

func realPublishOperations() publishOperations {
	return publishOperations{chmod: os.Chmod, rename: os.Rename, fsyncDir: fsyncDir}
}

func (f publishFixture) assertOldReleaseAndData(t *testing.T) {
	t.Helper()
	oldRaw, err := os.ReadFile(filepath.Join(f.releases, f.oldID, "old-binary"))
	if err != nil || string(oldRaw) != "old signed A" {
		t.Fatalf("old release content changed: %q %v", oldRaw, err)
	}
	data, err := os.ReadFile(f.dataFile)
	if err != nil || string(data) != "new revocation must survive" {
		t.Fatalf("data changed during publication: %q %v", data, err)
	}
}

func (f publishFixture) assertOldCurrentAndData(t *testing.T) {
	t.Helper()
	target, err := os.Readlink(filepath.Join(f.root, "current"))
	if err != nil || target != filepath.Join("releases", f.oldID) {
		t.Fatalf("old current changed: %q %v", target, err)
	}
	f.assertOldReleaseAndData(t)
}

func TestPublishReleaseDirectoryPostRenameFaultsRemoveUncommittedFinal(t *testing.T) {
	for _, test := range []struct {
		name string
		wrap func(*publishOperations, string, string, error)
	}{
		{name: "rename", wrap: func(ops *publishOperations, final, releases string, sentinel error) {
			ops.rename = func(string, string) error { return sentinel }
		}},
		{name: "post-rename chmod", wrap: func(ops *publishOperations, final, releases string, sentinel error) {
			ops.chmod = func(path string, mode os.FileMode) error {
				if path == final && mode == 0o555 {
					return sentinel
				}
				return os.Chmod(path, mode)
			}
		}},
		{name: "post-rename final fsync", wrap: func(ops *publishOperations, final, releases string, sentinel error) {
			ops.fsyncDir = func(path string) error {
				if path == final {
					return sentinel
				}
				return fsyncDir(path)
			}
		}},
		{name: "post-rename releases fsync", wrap: func(ops *publishOperations, final, releases string, sentinel error) {
			finalSynced := false
			failed := false
			ops.fsyncDir = func(path string) error {
				if path == final {
					finalSynced = true
					return fsyncDir(path)
				}
				if path == releases && finalSynced && !failed {
					failed = true
					return sentinel
				}
				return fsyncDir(path)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPublishFixture(t)
			sentinel := errors.New("injected publish " + test.name)
			ops := realPublishOperations()
			test.wrap(&ops, fixture.final, fixture.releases, sentinel)
			err := publishReleaseDirectory(fixture.destination, fixture.final, ops)
			if !errors.Is(err, sentinel) {
				t.Fatalf("publish error = %v, want injected sentinel", err)
			}
			if _, statErr := os.Lstat(fixture.final); !os.IsNotExist(statErr) {
				t.Fatalf("uncommitted final remains adoptable: %v", statErr)
			}
			fixture.assertOldCurrentAndData(t)
			if test.name == "rename" {
				if _, statErr := os.Lstat(fixture.destination); statErr != nil {
					t.Fatalf("rename fault unexpectedly moved source: %v", statErr)
				}
			}
			_ = removeTree(fixture.staging)
		})
	}
}

func TestPublishReleaseDirectorySuccessRestores0555BeforeCurrentSwitch(t *testing.T) {
	fixture := newPublishFixture(t)
	if err := publishReleaseDirectory(fixture.destination, fixture.final, realPublishOperations()); err != nil {
		t.Fatalf("publish: %v", err)
	}
	info, err := os.Lstat(fixture.final)
	if err != nil || info.Mode().Perm() != 0o555 {
		t.Fatalf("final mode after publish = %v, %v", info, err)
	}
	manifest, err := os.ReadFile(filepath.Join(fixture.final, "update-manifest.json"))
	if err != nil || !bytes.Equal(manifest, fixture.manifest) {
		t.Fatalf("manifest bytes changed: %v", err)
	}
	signature, err := os.ReadFile(filepath.Join(fixture.final, "update-manifest.sig"))
	if err != nil || !bytes.Equal(signature, fixture.signature) {
		t.Fatalf("signature bytes changed: %v", err)
	}
	// installCandidate only switches current after this helper has succeeded.
	fixture.assertOldCurrentAndData(t)
	if err := switchCurrent(fixture.root, fixture.newID); err != nil {
		t.Fatal(err)
	}
	if got := currentTestRelease(t, fixture.root); got != fixture.newID {
		t.Fatalf("current = %s, want %s", got, fixture.newID)
	}
	fixture.assertOldReleaseAndData(t)
}
