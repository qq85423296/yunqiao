package updatesupervisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"yunqiao/internal/autoupdate"
)

func TestInitRejectsBadSignatureAndNeverOverwritesExistingState(t *testing.T) {
	cfg := newTestConfig(t)
	release := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	signaturePath := filepath.Join(dir, "manifest.sig")
	if err := os.WriteFile(manifestPath, release.raw, 0o600); err != nil {
		t.Fatal(err)
	}
	badSignature := append([]byte(nil), release.signature...)
	badSignature[0] ^= 0xff
	if err := os.WriteFile(signaturePath, badSignature, 0o600); err != nil {
		t.Fatal(err)
	}
	options := InitOptions{ManifestPath: manifestPath, SignaturePath: signaturePath, PackagePath: release.packagePath, Now: func() time.Time { return supervisorTestNow }}
	if err := Init(context.Background(), cfg, options); err == nil {
		t.Fatal("accepted bad signature")
	}
	if _, err := os.Lstat(filepath.Join(cfg.Root, "current")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bad init created current: %v", err)
	}

	initTestRelease(t, release)
	current := currentTestRelease(t, cfg.Root)
	if err := Init(context.Background(), cfg, InitOptions{ManifestPath: manifestPath, SignaturePath: signaturePath, PackagePath: release.packagePath}); err == nil {
		t.Fatal("overwrote existing initialized state")
	}
	if got := currentTestRelease(t, cfg.Root); got != current {
		t.Fatalf("current changed from %s to %s", current, got)
	}
}

func TestInitAllowsTrustedLibexecButRejectsSymlinkLayout(t *testing.T) {
	cfg := newTestConfig(t)
	libexec := filepath.Join(cfg.Root, "libexec")
	if err := os.MkdirAll(libexec, 0o755); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(libexec, "yunqiao-supervisor"), binary, 0o555); err != nil {
		t.Fatal(err)
	}
	release := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, release)
	if _, err := os.Stat(filepath.Join(libexec, "yunqiao-supervisor")); err != nil {
		t.Fatalf("init removed trusted supervisor: %v", err)
	}

	other := newTestConfig(t)
	if err := os.MkdirAll(filepath.Dir(other.Root), 0o755); err != nil {
		t.Fatal(err)
	}
	target := other.Root + "-target"
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(other.Root); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, other.Root); err != nil {
		t.Fatal(err)
	}
	otherRelease := newTestRelease(t, other, "v1.0.0", 10, nil)
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	signaturePath := filepath.Join(dir, "manifest.sig")
	_ = os.WriteFile(manifestPath, otherRelease.raw, 0o600)
	_ = os.WriteFile(signaturePath, otherRelease.signature, 0o600)
	if err := Init(context.Background(), other, InitOptions{ManifestPath: manifestPath, SignaturePath: signaturePath, PackagePath: otherRelease.packagePath}); err == nil {
		t.Fatal("accepted symlink root")
	}
}

func TestExpiredInstalledReleaseStillStartsButRemoteChecksAreIndependent(t *testing.T) {
	cfg := newTestConfig(t)
	release := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, release)
	client := &fakeUpdateClient{releases: map[string]testRelease{}}
	supervisor, err := New(cfg, Dependencies{Client: client, Now: func() time.Time { return supervisorTestNow.Add(48 * time.Hour) }, Ticks: make(chan time.Time)})
	if err != nil {
		t.Fatal(err)
	}
	supervisor.healthPoll = 2 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	waitForChecks(t, client, 1, done)
	if got := currentTestRelease(t, cfg.Root); got != release.candidate.Manifest.Version+"-"+release.candidate.ManifestSHA256[:16] {
		t.Fatalf("unexpected current %s", got)
	}
	stopRunningSupervisor(t, cancel, done)
}

func TestCandidateSignatureFailureDoesNotStopA(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	b := newTestRelease(t, cfg, "v1.1.0", 11, nil)
	client := &fakeUpdateClient{
		releases: map[string]testRelease{b.candidate.ManifestSHA256: b}, badSig: true,
		outcomes: []fakeCheck{{candidate: b.candidate}},
	}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForChecks(t, client, 1, done)
	_, downloads := client.count()
	if downloads != 0 {
		t.Fatalf("downloaded package despite bad detached signature: %d", downloads)
	}
	pid := readPIDFile(t, cfg, "v1.0.0")
	if !processAlive(pid) {
		t.Fatal("A stopped after signature failure")
	}
	if got := currentTestRelease(t, cfg.Root); got != a.candidate.Manifest.Version+"-"+a.candidate.ManifestSHA256[:16] {
		t.Fatalf("current changed to %s", got)
	}
}

func TestInvalidSignedManifestDoesNotStopA(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*testRelease)
	}{
		{name: "expired", mutate: func(r *testRelease) { r.manifest.ExpiresAt = supervisorTestNow }},
		{name: "schema", mutate: func(r *testRelease) { r.manifest.Schema = 2 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := newTestConfig(t)
			a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
			initTestRelease(t, a)
			b := newTestRelease(t, cfg, "v1.1.0", 11, nil)
			test.mutate(&b)
			resignTestRelease(t, &b)
			client := &fakeUpdateClient{releases: map[string]testRelease{b.candidate.ManifestSHA256: b}, outcomes: []fakeCheck{{candidate: b.candidate}}}
			cancel, done, _ := newRunningSupervisor(t, cfg, client)
			defer func() { stopRunningSupervisor(t, cancel, done) }()
			waitForChecks(t, client, 1, done)
			pid := readPIDFile(t, cfg, "v1.0.0")
			if !processAlive(pid) {
				t.Fatal("invalid manifest stopped A")
			}
			_, downloads := client.count()
			if downloads != 0 {
				t.Fatal("invalid manifest reached package download")
			}
		})
	}
}

func TestNetworkErrorKeepsAOnline(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	client := &fakeUpdateClient{outcomes: []fakeCheck{{err: errors.New("temporary network failure")}}}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForChecks(t, client, 1, done)
	pid := readPIDFile(t, cfg, "v1.0.0")
	if !processAlive(pid) {
		t.Fatal("network error stopped A")
	}
	select {
	case err := <-done:
		t.Fatalf("network error terminated supervisor: %v", err)
	default:
	}
}

func TestNoUpdateSentinelIsNotAnIncident(t *testing.T) {
	if !isNoUpdate(autoupdate.ErrNoUpdate) {
		t.Fatal("test helper lost ErrNoUpdate semantics")
	}
}
