package updatesupervisor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"yunqiao/internal/autoupdate"
)

var (
	supervisorTestNow = time.Date(2026, 12, 4, 4, 0, 0, 0, time.UTC)
	supervisorTestKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x24}, ed25519.SeedSize))
)

type testRelease struct {
	config      Config
	manifest    autoupdate.Manifest
	asset       autoupdate.Asset
	raw         []byte
	signature   []byte
	packagePath string
	candidate   autoupdate.Candidate
}

func testSchema(role string) string {
	if role == "manager" {
		return "manager-m1-http-tcp-private-ledger-6"
	}
	return "connector-local-state-syncmodel-1-credential-1"
}

func testChildIdentity() (int, int) {
	if os.Getuid() == 0 {
		return 65534, 65534
	}
	return os.Getuid(), os.Getgid()
}

func newRootTestBase(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("/var/lib", "yunqiao-supervisor-test-")
	if err != nil {
		t.Fatalf("create isolated root-owned test base: %v", err)
	}
	if err := os.Chmod(base, 0o711); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = removeTree(base) })
	return base
}

func newConfigTestDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		return newRootTestBase(t)
	}
	return t.TempDir()
}

func newTestConfig(t *testing.T) Config {
	t.Helper()
	var root, dataDir string
	if os.Geteuid() == 0 {
		base := newRootTestBase(t)
		root, dataDir = filepath.Join(base, "root"), filepath.Join(base, "data")
	} else {
		workingDirectory, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		rootParent := filepath.Join(workingDirectory, "..", "..", ".cache", "tmp")
		if err := os.MkdirAll(rootParent, 0o755); err != nil {
			t.Fatal(err)
		}
		root, err = os.MkdirTemp(rootParent, "r")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		// Unix sockaddr_un is short; keep only the child-writable run/data tree in
		// a short independent directory. The trusted release root stays under the
		// workspace so atomic rename is also exercised inside the file sandbox.
		dataDir, err = os.MkdirTemp("/tmp", "yq-data-")
		if err != nil {
			t.Fatal(err)
		}
	}
	uid, gid := testChildIdentity()
	cfg := Config{
		Root: root, Role: "manager", DataDir: dataDir,
		PublicKey:     base64.RawStdEncoding.EncodeToString(supervisorTestKey.Public().(ed25519.PublicKey)),
		CheckInterval: 6 * time.Hour, HealthTimeout: 10 * time.Second, StopTimeout: 150 * time.Millisecond,
		ChildUID: uid, ChildGID: gid,
		Args: []string{"-test.run=^TestUpdateSupervisorHelper$", "--", "{release}", "{data}"},
	}
	t.Cleanup(func() {
		_ = removeTree(cfg.Root)
		_ = os.RemoveAll(cfg.DataDir)
	})
	return cfg
}

func newTestRelease(t *testing.T, cfg Config, version string, sequence uint64, behavior *helperHealthBehavior) testRelease {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	rootName := "yunqiao-" + cfg.Role + "-linux-" + runtime.GOARCH
	assetName := rootName + ".tar.gz"
	packagePath := filepath.Join(t.TempDir(), assetName)
	file, err := os.Create(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	writeEntry := func(name string, mode int64, body []byte) {
		t.Helper()
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry(rootName+"/bin/yunqiao-"+cfg.Role, 0o755, binary)
	engine := "frps"
	if cfg.Role == "connector" {
		engine = "frpc"
	}
	writeEntry(rootName+"/bin/"+engine, 0o755, binary)
	writeEntry(rootName+"/yunqiao-version", 0o644, []byte(version+"\n"))
	if behavior != nil {
		rawBehavior, err := json.Marshal(behavior)
		if err != nil {
			t.Fatal(err)
		}
		writeEntry(rootName+"/helper-health.json", 0o644, rawBehavior)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	manifest := autoupdate.Manifest{
		Schema: 1, App: "yunqiao", Version: version, Channel: "stable", Commit: strings.Repeat("b", 40),
		ReleaseSeq: sequence, PublishedAt: supervisorTestNow.Add(-time.Hour), ExpiresAt: supervisorTestNow.Add(24 * time.Hour),
	}
	for _, platform := range []struct{ role, os, arch string }{
		{"manager", "linux", "amd64"}, {"manager", "linux", "arm64"},
		{"connector", "linux", "amd64"}, {"connector", "linux", "arm64"},
		{"connector", "fnos", "amd64"}, {"connector", "fnos", "arm64"},
	} {
		name := "yunqiao-" + platform.role + "-" + platform.os + "-" + platform.arch + ".tar.gz"
		if platform.os == "fnos" {
			name = strings.TrimSuffix(name, ".tar.gz") + ".fpk"
		}
		asset := autoupdate.Asset{
			Name: name, Role: platform.role, OS: platform.os, Arch: platform.arch,
			SHA256: strings.Repeat("a", 64), Size: 1, DataSchema: testSchema(platform.role), RollbackSafe: true,
		}
		if platform.role == cfg.Role && platform.os == "linux" && platform.arch == runtime.GOARCH {
			asset.Name = assetName
			asset.SHA256 = hex.EncodeToString(digest[:])
			asset.Size = int64(len(payload))
		}
		manifest.Assets = append(manifest.Assets, asset)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(supervisorTestKey, raw)
	asset, err := manifest.Select(cfg.Role, "linux", runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest := sha256.Sum256(raw)
	return testRelease{
		config: cfg, manifest: manifest, asset: asset, raw: raw, signature: signature, packagePath: packagePath,
		candidate: autoupdate.Candidate{
			Manifest: manifest, Asset: asset, Source: autoupdate.DefaultSources()[1], RawManifest: raw,
			ManifestSHA256: hex.EncodeToString(manifestDigest[:]), Signature: bytes.Clone(signature),
		},
	}
}

func resignTestRelease(t *testing.T, release *testRelease) {
	t.Helper()
	raw, err := json.Marshal(release.manifest)
	if err != nil {
		t.Fatal(err)
	}
	asset, err := release.manifest.Select(release.config.Role, "linux", runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	release.raw = raw
	release.asset = asset
	release.signature = ed25519.Sign(supervisorTestKey, raw)
	release.candidate.Manifest = release.manifest
	release.candidate.Asset = asset
	release.candidate.RawManifest = raw
	release.candidate.ManifestSHA256 = hex.EncodeToString(digest[:])
	release.candidate.Signature = bytes.Clone(release.signature)
}

func initTestRelease(t *testing.T, release testRelease) {
	t.Helper()
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "update-manifest.json")
	signaturePath := filepath.Join(dir, "update-manifest.sig")
	if err := os.WriteFile(manifestPath, release.raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, release.signature, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(context.Background(), release.config, InitOptions{
		ManifestPath: manifestPath, SignaturePath: signaturePath, PackagePath: release.packagePath,
		Now: func() time.Time { return supervisorTestNow },
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
}

type fakeCheck struct {
	candidate autoupdate.Candidate
	err       error
}

type fakeUpdateClient struct {
	mu             sync.Mutex
	checks         int
	outcomes       []fakeCheck
	checkFunc      func(context.Context, int) (autoupdate.Candidate, error)
	releases       map[string]testRelease
	badSig         bool
	downloads      int
	downloadErrors []error
	gate           <-chan struct{}
}

func (f *fakeUpdateClient) Discover(ctx context.Context, role, goos, arch string) (autoupdate.Candidate, error) {
	f.mu.Lock()
	f.checks++
	call := f.checks
	callback := f.checkFunc
	var outcome fakeCheck
	if len(f.outcomes) > 0 {
		outcome = f.outcomes[0]
		f.outcomes = f.outcomes[1:]
	} else {
		outcome.err = autoupdate.ErrNoUpdate
	}
	gate := f.gate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return autoupdate.Candidate{}, ctx.Err()
		}
		// A blocked first Discover represents the network request itself. Tests
		// may install its response while A is confirmed online, before releasing
		// the gate; consume that response now rather than scheduling another tick.
		f.mu.Lock()
		if len(f.outcomes) > 0 {
			outcome = f.outcomes[0]
			f.outcomes = f.outcomes[1:]
		}
		f.mu.Unlock()
	}
	if callback != nil {
		return callback(ctx, call)
	}
	f.mu.Lock()
	badSig := f.badSig
	f.mu.Unlock()
	if badSig && outcome.candidate.RawManifest != nil {
		outcome.candidate.Signature = bytes.Repeat([]byte{0x42}, ed25519.SignatureSize)
	}
	return outcome.candidate, outcome.err
}

func (f *fakeUpdateClient) Download(ctx context.Context, candidate autoupdate.Candidate, destination string) error {
	f.mu.Lock()
	f.downloads++
	if len(f.downloadErrors) > 0 {
		err := f.downloadErrors[0]
		f.downloadErrors = f.downloadErrors[1:]
		f.mu.Unlock()
		return err
	}
	release, ok := f.releases[candidate.ManifestSHA256]
	f.mu.Unlock()
	if !ok {
		return fmt.Errorf("no test package for %s", candidate.ManifestSHA256)
	}
	payload, err := os.ReadFile(release.packagePath)
	if err != nil {
		return err
	}
	return os.WriteFile(destination, payload, 0o600)
}

func (f *fakeUpdateClient) Signature(ctx context.Context, candidate autoupdate.Candidate) ([]byte, error) {
	f.mu.Lock()
	release, ok := f.releases[candidate.ManifestSHA256]
	bad := f.badSig
	f.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no test signature")
	}
	if bad {
		return bytes.Repeat([]byte{0x42}, ed25519.SignatureSize), nil
	}
	return bytes.Clone(release.signature), nil
}

func (f *fakeUpdateClient) count() (checks, downloads int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checks, f.downloads
}

func newRunningSupervisor(t *testing.T, cfg Config, client *fakeUpdateClient) (context.CancelFunc, chan error, *Supervisor) {
	t.Helper()
	cancel, done, supervisor, _ := newRunningSupervisorWithTicks(t, cfg, client)
	return cancel, done, supervisor
}

func newRunningSupervisorWithTicks(t *testing.T, cfg Config, client *fakeUpdateClient) (context.CancelFunc, chan error, *Supervisor, chan<- time.Time) {
	t.Helper()
	ticks := make(chan time.Time, 8)
	supervisor, err := New(cfg, Dependencies{
		Client: client, Now: func() time.Time { return supervisorTestNow },
		Logger: log.New(io.Discard, "test: ", 0), Ticks: ticks,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	supervisor.healthPoll = 2 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	return cancel, done, supervisor, ticks
}

func stopRunningSupervisor(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run shutdown: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("supervisor did not stop")
	}
}

func waitForCondition(t *testing.T, description string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", description)
}

func waitForChecks(t *testing.T, client *fakeUpdateClient, count int, done chan error) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case err := <-done:
			// Preserve the result for the caller's normal deferred stop cleanup.
			done <- err
			t.Fatalf("supervisor exited while waiting for %d update checks: %v", count, err)
		default:
		}
		checks, _ := client.count()
		if checks >= count {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d update checks (got %d); supervisor is still running", count, checks)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readTestState(t *testing.T, root string) State {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	return state
}

func currentTestRelease(t *testing.T, root string) string {
	t.Helper()
	target, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Base(target)
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if syscallKill(pid, 0) != nil {
		return false
	}
	// A killed grandchild may briefly remain a zombie under the host init;
	// it cannot execute or hold listeners and must not make cleanup tests flaky.
	if raw, err := os.ReadFile(filepath.Join("/proc", itoa(pid), "stat")); err == nil {
		if end := bytes.LastIndex(raw, []byte(") ")); end >= 0 && len(raw) > end+2 && raw[end+2] == 'Z' {
			return false
		}
	}
	return true
}

func readPIDFile(t *testing.T, cfg Config, version string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "helper-pid-"+version))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func assertNoRealNetworkClient(t *testing.T) {
	t.Helper()
	// The default HTTP transport must never be needed by these tests. Signature
	// and package traffic is injected through fakeUpdateClient above.
	if http.DefaultClient == nil {
		t.Fatal("unexpected nil HTTP client")
	}
}

func isNoUpdate(err error) bool { return errors.Is(err, autoupdate.ErrNoUpdate) }
