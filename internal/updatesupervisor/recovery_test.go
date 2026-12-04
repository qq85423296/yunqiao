package updatesupervisor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"yunqiao/internal/autoupdate"
)

func stageCrashedTestRelease(t *testing.T, cfg Config, release testRelease) Release {
	t.Helper()
	id := release.manifest.Version + "-" + release.candidate.ManifestSHA256[:16]
	destination := filepath.Join(cfg.Root, "releases", id)
	packageRoot := "yunqiao-" + cfg.Role + "-linux-" + runtime.GOARCH
	if err := autoupdate.ExtractPackage(release.packagePath, destination, packageRoot); err != nil {
		t.Fatalf("stage crash release: %v", err)
	}
	if err := os.Chmod(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileSync(filepath.Join(destination, "update-manifest.json"), release.raw, 0o444, true); err != nil {
		t.Fatal(err)
	}
	if err := writeFileSync(filepath.Join(destination, "update-manifest.sig"), release.signature, 0o444, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(destination, 0o555); err != nil {
		t.Fatal(err)
	}
	return Release{
		ID: id, Version: release.manifest.Version, ManifestSHA256: release.candidate.ManifestSHA256,
		ReleaseSeq: release.manifest.ReleaseSeq, Commit: release.manifest.Commit, DataSchema: release.asset.DataSchema,
	}
}

func pointCurrentForCrash(t *testing.T, cfg Config, record Release) {
	t.Helper()
	current := filepath.Join(cfg.Root, "current")
	if err := os.Remove(current); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", record.ID), current); err != nil {
		t.Fatal(err)
	}
}

func writeCrashJournal(t *testing.T, cfg Config, journal Journal) {
	t.Helper()
	raw, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileSync(filepath.Join(cfg.Root, "journal.json"), raw, 0o600, true); err != nil {
		t.Fatal(err)
	}
}

func TestCrashRecoveryWithUncommittedJournalUsesCurrentAsTruth(t *testing.T) {
	for _, test := range []struct {
		name        string
		currentB    bool
		badHealth   bool
		wantVersion string
	}{
		{name: "current A starts A and never executes staged B", wantVersion: "v1.0.0"},
		{name: "current B healthy commits B", currentB: true, wantVersion: "v1.1.0"},
		{name: "current B bad identity returns to A", currentB: true, badHealth: true, wantVersion: "v1.0.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := newTestConfig(t)
			a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
			initTestRelease(t, a)
			var behavior *helperHealthBehavior
			if test.badHealth {
				behavior = &helperHealthBehavior{WrongLaunchID: true}
			}
			b := newTestRelease(t, cfg, "v1.1.0", 11, behavior)
			bRecord := stageCrashedTestRelease(t, cfg, b)
			state := readTestState(t, cfg.Root)
			aRecord := state.Current
			state.HighestSeq = 11
			state.HighestDigest = b.candidate.ManifestSHA256
			state.Seen[b.manifest.Version] = b.candidate.ManifestSHA256
			rawState, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(cfg.Root, "state.json"), rawState, 0o600); err != nil {
				t.Fatal(err)
			}
			if test.currentB {
				pointCurrentForCrash(t, cfg, bRecord)
			}
			writeCrashJournal(t, cfg, Journal{Schema: 1, Phase: "staged", From: aRecord, To: bRecord})
			client := &fakeUpdateClient{}
			cancel, done, _ := newRunningSupervisor(t, cfg, client)
			defer func() { stopRunningSupervisor(t, cancel, done) }()
			waitForChecks(t, client, 1, done)
			waitForCondition(t, "crash recovery state", func() bool {
				return readTestState(t, cfg.Root).Current.Version == test.wantVersion && processAlive(readPIDFile(t, cfg, test.wantVersion))
			})
			if test.badHealth {
				if !readTestState(t, cfg.Root).FailedDigests[b.candidate.ManifestSHA256] {
					t.Fatal("bad current B was not recorded as failed")
				}
			}
			if _, err := os.Lstat(filepath.Join(cfg.Root, "journal.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("journal not resolved: %v", err)
			}
			if _, err := os.Stat(filepath.Join(cfg.DataDir, "helper-pid-v1.1.0")); !test.currentB && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("staged B executed while current was A")
			}
		})
	}
}
