package updatesupervisor

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/autoupdate"
)

func TestRunHasSingleOwnerAndStopsOnlyOwnedChild(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	decoy := exec.Command("sleep", "300")
	if err := decoy.Start(); err != nil {
		t.Skipf("sleep helper unavailable: %v", err)
	}
	defer func() {
		_ = decoy.Process.Kill()
		_, _ = decoy.Process.Wait()
	}()
	client := &fakeUpdateClient{}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	waitForChecks(t, client, 1, done)
	childPID := readPIDFile(t, cfg, "v1.0.0")
	if os.Getuid() == 0 {
		status, err := os.ReadFile(filepath.Join("/proc", itoa(childPID), "status"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(status), "Uid:\t"+itoa(cfg.ChildUID)+"\t") || !strings.Contains(string(status), "Gid:\t"+itoa(cfg.ChildGID)+"\t") {
			t.Fatalf("root helper did not really drop to configured child identity")
		}
	}
	second, err := New(cfg, Dependencies{Client: &fakeUpdateClient{}, Ticks: make(chan time.Time)})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Run(context.Background()); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second Run = %v, want ErrAlreadyRunning", err)
	}
	if !processAlive(childPID) || !processAlive(decoy.Process.Pid) {
		t.Fatal("lock attempt killed a process")
	}
	stopRunningSupervisor(t, cancel, done)
	waitForCondition(t, "owned child exit", func() bool { return !processAlive(childPID) })
	if !processAlive(decoy.Process.Pid) {
		t.Fatal("supervisor killed a process other than its owned child/group")
	}
}

func TestInjectedTickDrivesAutomaticLoopWithoutRealIntervalSleep(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	b := newTestRelease(t, cfg, "v1.2.0", 12, nil)
	client := &fakeUpdateClient{releases: map[string]testRelease{b.candidate.ManifestSHA256: b}}
	cancel, done, _, ticks := newRunningSupervisorWithTicks(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForChecks(t, client, 1, done)
	if readTestState(t, cfg.Root).Current.Version != "v1.0.0" {
		t.Fatal("unexpected update before injected tick")
	}
	client.mu.Lock()
	client.outcomes = []fakeCheck{{candidate: b.candidate}}
	client.mu.Unlock()
	ticks <- time.Now()
	waitForCondition(t, "tick-driven B update", func() bool {
		return readTestState(t, cfg.Root).Current.Version == "v1.2.0" && processAlive(readPIDFile(t, cfg, "v1.2.0"))
	})
	checks, _ := client.count()
	if checks < 2 {
		t.Fatal("injected tick did not invoke Discover")
	}
}

func TestSuccessfulUpdatePersistsHighWaterAndPreservesDataAcrossRestart(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	sentinel := filepath.Join(cfg.DataDir, "revocation-and-ledger.db")
	original := []byte("new revocation created after A started must survive\x00\xff")
	if err := os.WriteFile(sentinel, original, 0o600); err != nil {
		t.Fatal(err)
	}
	b := newTestRelease(t, cfg, "v1.1.0", 11, nil)
	client := &fakeUpdateClient{
		releases: map[string]testRelease{b.candidate.ManifestSHA256: b},
		outcomes: []fakeCheck{{candidate: b.candidate}},
	}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	running := true
	defer func() {
		if running {
			stopRunningSupervisor(t, cancel, done)
		}
	}()
	waitForCondition(t, "healthy B commit", func() bool {
		state := readTestState(t, cfg.Root)
		_, err := os.Stat(filepath.Join(cfg.DataDir, "helper-pid-v1.1.0"))
		return state.Current.Version == "v1.1.0" && err == nil && processAlive(readPIDFile(t, cfg, "v1.1.0"))
	})
	state := readTestState(t, cfg.Root)
	if state.Previous == nil || state.Previous.Version != "v1.0.0" || state.HighestSeq != 11 || state.HighestDigest != b.candidate.ManifestSHA256 {
		t.Fatalf("unexpected committed state: %+v", state)
	}
	if state.Seen["v1.1.0"] != b.candidate.ManifestSHA256 || b.candidate.Source.Name != "github" {
		t.Fatalf("seen/source contract not exercised: %+v", state)
	}
	assertInstalledReleaseIntegrity(t, cfg, a, *state.Previous)
	assertInstalledReleaseIntegrity(t, cfg, b, state.Current)
	got, err := os.ReadFile(sentinel)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("DataDir changed during update: %q, %v", got, err)
	}
	stopRunningSupervisor(t, cancel, done)
	running = false

	// A lower-seq, lower-version replay after restart must not lower the water
	// mark or execute the old current/staged package.
	replay := &fakeUpdateClient{outcomes: []fakeCheck{{candidate: a.candidate}}}
	cancel, done, _ = newRunningSupervisor(t, cfg, replay)
	running = true
	waitForChecks(t, replay, 1, done)
	_, downloads := replay.count()
	if downloads != 0 {
		t.Fatal("downloaded a replayed release")
	}
	state = readTestState(t, cfg.Root)
	if state.Current.Version != "v1.1.0" || state.HighestSeq != 11 {
		t.Fatalf("high water regressed after restart: %+v", state)
	}
	got, err = os.ReadFile(sentinel)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("DataDir changed after restart: %q, %v", got, err)
	}
	stopRunningSupervisor(t, cancel, done)
	running = false
}

func TestHealthWrongIdentityRollsBackBinaryAndRestartsAWithNewLaunch(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	gate := make(chan struct{})
	client := &fakeUpdateClient{gate: gate}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForChecks(t, client, 1, done)
	oldPID := readPIDFile(t, cfg, "v1.0.0")

	b := newTestRelease(t, cfg, "v1.1.0", 11, &helperHealthBehavior{WrongVersion: true})
	client.mu.Lock()
	client.releases = map[string]testRelease{b.candidate.ManifestSHA256: b}
	client.outcomes = []fakeCheck{{candidate: b.candidate}}
	client.gate = nil
	client.mu.Unlock()
	close(gate)
	waitForCondition(t, "failed digest and A restart", func() bool {
		state := readTestState(t, cfg.Root)
		return state.FailedDigests[b.candidate.ManifestSHA256] && readPIDFile(t, cfg, "v1.0.0") != oldPID
	})
	newPID := readPIDFile(t, cfg, "v1.0.0")
	if !processAlive(newPID) || processAlive(oldPID) {
		t.Fatalf("wrong identity rollback processes: old=%d alive=%v new=%d alive=%v", oldPID, processAlive(oldPID), newPID, processAlive(newPID))
	}
	if got := currentTestRelease(t, cfg.Root); got != a.candidate.Manifest.Version+"-"+a.candidate.ManifestSHA256[:16] {
		t.Fatalf("current changed after failed health: %s", got)
	}
	state := readTestState(t, cfg.Root)
	if state.Current.Version != "v1.0.0" || state.HighestSeq != 11 {
		t.Fatalf("rollback lowered persistent high water: %+v", state)
	}
}

func TestPreflightFailureDoesNotStopA(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	gate := make(chan struct{})
	client := &fakeUpdateClient{gate: gate}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForChecks(t, client, 1, done)
	pid := readPIDFile(t, cfg, "v1.0.0")
	b := newTestRelease(t, cfg, "v1.1.0", 11, &helperHealthBehavior{PreflightWrongVersion: true})
	client.mu.Lock()
	client.releases = map[string]testRelease{b.candidate.ManifestSHA256: b}
	client.outcomes = []fakeCheck{{candidate: b.candidate}}
	client.gate = nil
	client.mu.Unlock()
	close(gate)
	waitForCondition(t, "failed preflight recording", func() bool {
		return readTestState(t, cfg.Root).FailedDigests[b.candidate.ManifestSHA256]
	})
	if !processAlive(pid) || readPIDFile(t, cfg, "v1.0.0") != pid {
		t.Fatal("preflight failure stopped or restarted A")
	}
	if got := currentTestRelease(t, cfg.Root); got != a.candidate.Manifest.Version+"-"+a.candidate.ManifestSHA256[:16] {
		t.Fatalf("current changed after preflight failure: %s", got)
	}
}

func TestIncompatibleSchemaAndUnsafeRollbackWarnWithoutStoppingA(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*testRelease)
	}{
		{name: "schema", mutate: func(r *testRelease) {
			r.manifest.Assets[0].DataSchema = "manager-future-schema"
		}},
		{name: "rollback unsafe", mutate: func(r *testRelease) {
			r.manifest.Assets[0].RollbackSafe = false
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := newTestConfig(t)
			a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
			initTestRelease(t, a)
			b := newTestRelease(t, cfg, "v1.1.0", 11, nil)
			test.mutate(&b)
			resignTestRelease(t, &b)
			client := &fakeUpdateClient{
				releases: map[string]testRelease{b.candidate.ManifestSHA256: b},
				outcomes: []fakeCheck{{candidate: b.candidate}},
			}
			var logs bytes.Buffer
			supervisor, err := New(cfg, Dependencies{Client: client, Now: func() time.Time { return supervisorTestNow }, Ticks: make(chan time.Time), Logger: log.New(&logs, "", 0)})
			if err != nil {
				t.Fatal(err)
			}
			supervisor.healthPoll = 2 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- supervisor.Run(ctx) }()
			defer func() { stopRunningSupervisor(t, cancel, done) }()
			waitForChecks(t, client, 1, done)
			waitForCondition(t, "compatibility warning", func() bool { return strings.Contains(logs.String(), "INCOMPATIBLE UPDATE") })
			_, downloads := client.count()
			if downloads != 0 {
				t.Fatal("downloaded incompatible update")
			}
			pid := readPIDFile(t, cfg, "v1.0.0")
			if !processAlive(pid) || readTestState(t, cfg.Root).Current.Version != "v1.0.0" {
				t.Fatal("incompatible candidate interrupted A")
			}
		})
	}
}

func TestSameTagDifferentDigestIsRejectedBeforeDownload(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	conflict := newTestRelease(t, cfg, "v1.0.0", 11, &helperHealthBehavior{NotReady: true})
	client := &fakeUpdateClient{
		releases: map[string]testRelease{conflict.candidate.ManifestSHA256: conflict},
		outcomes: []fakeCheck{{candidate: conflict.candidate}},
	}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForChecks(t, client, 1, done)
	_, downloads := client.count()
	if downloads != 0 {
		t.Fatal("same-tag digest replacement reached download")
	}
	pid := readPIDFile(t, cfg, "v1.0.0")
	if !processAlive(pid) || readTestState(t, cfg.Root).Seen["v1.0.0"] != a.candidate.ManifestSHA256 {
		t.Fatal("same-tag conflict modified current trust state")
	}
}

func TestRunCancellationRemovesPrivateRunSocket(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	client := &fakeUpdateClient{}
	cancel, done, supervisor := newRunningSupervisor(t, cfg, client)
	waitForChecks(t, client, 1, done)
	supervisor.mu.Lock()
	runDir := supervisor.activeRunDir
	supervisor.mu.Unlock()
	if runDir == "" {
		t.Fatal("no active private run directory")
	}
	if info, err := os.Stat(runDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("run dir mode: %v %v", info, err)
	}
	socketInfo, err := os.Lstat(filepath.Join(runDir, "health.sock"))
	if err != nil || socketInfo.Mode()&os.ModeSocket == 0 || socketInfo.Mode().Perm() != 0o600 || fileUID(socketInfo) != cfg.ChildUID {
		t.Fatalf("unsafe helper health socket: %v %v", socketInfo, err)
	}
	stopRunningSupervisor(t, cancel, done)
	if _, err := os.Lstat(runDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private run directory remains after stop: %v", err)
	}
}

func TestSupervisorDoesNotUsePublicHealthProbe(t *testing.T) {
	// This guard keeps the fake client and helper from accidentally regressing
	// to TCP: the only listener in helper_test.go is net.Listen("unix", ...).
	raw, err := os.ReadFile("helper_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `net.Listen("tcp"`) || !strings.Contains(string(raw), `net.Listen("unix"`) {
		t.Fatal("helper health contract is not Unix-only")
	}
}

func TestPreflightEnvironmentDoesNotInheritBusinessSecrets(t *testing.T) {
	t.Setenv("YUNQIAO_DB_SECRET", "must-not-enter-preflight")
	t.Setenv("UNRELATED_SECRET", "must-not-enter-child")
	preflight := strings.Join(minimalChildEnvironment("", ""), "\n")
	runtimeEnvironment := strings.Join(minimalChildEnvironment("/tmp/health.sock", strings.Repeat("a", 64)), "\n")
	if strings.Contains(preflight, "must-not-enter-preflight") || strings.Contains(preflight, "UNRELATED_SECRET") {
		t.Fatal("candidate --version inherited secrets")
	}
	if !strings.Contains(runtimeEnvironment, "YUNQIAO_DB_SECRET=must-not-enter-preflight") || strings.Contains(runtimeEnvironment, "UNRELATED_SECRET") {
		t.Fatal("business child environment allowlist is incorrect")
	}
}

func TestDefaultDependenciesUsePinnedSources(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	supervisor, err := New(cfg, Dependencies{})
	if err != nil {
		t.Fatalf("New secure defaults: %v", err)
	}
	client, ok := supervisor.client.(*autoupdate.Client)
	if !ok {
		t.Fatalf("default client type %T", supervisor.client)
	}
	sources := client.Sources
	if len(sources) != 2 || sources[0].Name != "gitee" || sources[1].Name != "github" {
		t.Fatalf("default sources are not pinned Gitee/GitHub: %+v", sources)
	}
	if len(client.PublicKey) != 32 {
		t.Fatal("default client did not use independently configured public key")
	}
}
