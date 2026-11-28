package connector

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

type fakeApplier struct {
	mu         sync.Mutex
	applyCalls []ApplyOptions
	envelopes  []syncmodel.ConfigEnvelope
	applyFunc  func(context.Context, syncmodel.ConfigEnvelope, ApplyOptions) (ApplyOutcome, error)
	stopCalls  int
	adminCalls int
}

func (f *fakeApplier) Apply(ctx context.Context, envelope syncmodel.ConfigEnvelope, options ApplyOptions) (ApplyOutcome, error) {
	f.mu.Lock()
	f.applyCalls = append(f.applyCalls, options)
	f.envelopes = append(f.envelopes, envelope)
	f.mu.Unlock()
	if f.applyFunc != nil {
		return f.applyFunc(ctx, envelope, options)
	}
	return ApplyOutcome{FrpcBootID: "frpc-boot", EffectiveHash: envelope.ConfigHash, ApplyState: "applied"}, nil
}

func (f *fakeApplier) Stop(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	return nil
}

func (f *fakeApplier) ObserveFrpcAdmin(context.Context, syncmodel.DiagnosticTask) ([]syncmodel.Check, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adminCalls++
	return []syncmodel.Check{{Stage: 2, Source: "frpc_admin", Status: "pass"}}, nil
}

func (f *fakeApplier) counts() (apply, stop, admin int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applyCalls), f.stopCalls, f.adminCalls
}

type fakeSyncClient struct {
	mu           sync.Mutex
	pollFunc     func(context.Context, LongPollRequest) (LongPollResult, error)
	reportFunc   func(context.Context, syncmodel.ApplyReport) error
	diagnoseFunc func(context.Context, syncmodel.DiagnosticResult) error
	pollRequests []LongPollRequest
	reports      []syncmodel.ApplyReport
	results      []syncmodel.DiagnosticResult
}

func (f *fakeSyncClient) LongPoll(ctx context.Context, request LongPollRequest) (LongPollResult, error) {
	f.mu.Lock()
	f.pollRequests = append(f.pollRequests, request)
	f.mu.Unlock()
	if f.pollFunc != nil {
		return f.pollFunc(ctx, request)
	}
	<-ctx.Done()
	return LongPollResult{}, ctx.Err()
}

func (f *fakeSyncClient) Report(ctx context.Context, report syncmodel.ApplyReport) error {
	f.mu.Lock()
	f.reports = append(f.reports, report)
	f.mu.Unlock()
	if f.reportFunc != nil {
		return f.reportFunc(ctx, report)
	}
	return nil
}

func (f *fakeSyncClient) SendDiagnosticResult(ctx context.Context, result syncmodel.DiagnosticResult) error {
	f.mu.Lock()
	f.results = append(f.results, result)
	f.mu.Unlock()
	if f.diagnoseFunc != nil {
		return f.diagnoseFunc(ctx, result)
	}
	return nil
}

func (f *fakeSyncClient) snapshotReports() []syncmodel.ApplyReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]syncmodel.ApplyReport(nil), f.reports...)
}

func newRunnerForTest(t *testing.T, dataDir string, client SyncTransport, applier Applier) *Runner {
	t.Helper()
	runner, err := NewRunner(RunnerConfig{
		DataDir: dataDir, Credentials: validCredentials(), AgentVersion: "0.1.0",
		Client: client, Applier: applier,
		Backoff:     BackoffConfig{Initial: time.Millisecond, Max: 4 * time.Millisecond},
		Sleep:       func(context.Context, time.Duration) error { return nil },
		RandFloat64: func() float64 { return 0.5 },
		Now:         func() time.Time { return time.Unix(1700000100, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func TestRunnerRestoresLastGoodBeforePolling(t *testing.T) {
	dataDir := t.TempDir()
	seed := newRunnerForTest(t, dataDir, &fakeSyncClient{}, &fakeApplier{})
	if err := seed.processEnvelope(context.Background(), connectorTestEnvelope(validCredentials().DeviceID, 1)); err != nil {
		t.Fatal(err)
	}
	applier := &fakeApplier{}
	runner := newRunnerForTest(t, dataDir, &fakeSyncClient{}, applier)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		calls, _, _ := applier.counts()
		if calls > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cached last-good config was not restored before polling")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	status := runner.Status()
	if status.EngineState != "running" || !effectiveApplyState(status.ApplyState) || len(status.Channels) == 0 {
		t.Fatalf("restored runner status = %+v", status)
	}
}

func TestRunnerRejectsEnvelopeFromAnotherIdentity(t *testing.T) {
	applier := &fakeApplier{}
	client := &fakeSyncClient{}
	runner := newRunnerForTest(t, t.TempDir(), client, applier)
	candidate := connectorTestEnvelope(validCredentials().DeviceID, 1)
	candidate.DeviceID = "dev_other"
	hash, err := candidate.Hash()
	if err != nil {
		t.Fatal(err)
	}
	candidate.ConfigHash = hash
	if err := runner.processEnvelope(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	calls, _, _ := applier.counts()
	if calls != 0 {
		t.Fatal("another identity reached the engine")
	}
	reports := client.snapshotReports()
	last := reports[len(reports)-1]
	if last.LastErrorCode != "identity_mismatch" {
		t.Fatalf("identity report = %+v", last)
	}
}

func TestRunnerRejectsHashAndIncompatibleVersionWithoutOverwritingLastGood(t *testing.T) {
	for _, test := range []struct {
		name      string
		mutate    func(*syncmodel.ConfigEnvelope)
		wantState string
	}{
		{name: "hash", mutate: func(envelope *syncmodel.ConfigEnvelope) { envelope.FrpcTOML += "# tampered\n" }, wantState: "verify_failed"},
		{name: "incompatible agent", mutate: func(envelope *syncmodel.ConfigEnvelope) {
			envelope.MinAgentVersion = "99.0.0"
			hash, err := envelope.Hash()
			if err != nil {
				t.Fatal(err)
			}
			envelope.ConfigHash = hash
		}, wantState: "blocked_incompatible_agent"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dataDir := t.TempDir()
			client := &fakeSyncClient{}
			applier := &fakeApplier{}
			runner := newRunnerForTest(t, dataDir, client, applier)
			good := connectorTestEnvelope(validCredentials().DeviceID, 1)
			if err := runner.processEnvelope(context.Background(), good); err != nil {
				t.Fatal(err)
			}
			cachePath := filepath.Join(dataDir, lastGoodConfigFilename)
			before, err := os.ReadFile(cachePath)
			if err != nil {
				t.Fatal(err)
			}
			candidate := connectorTestEnvelope(validCredentials().DeviceID, 2)
			test.mutate(&candidate)
			if err := runner.processEnvelope(context.Background(), candidate); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(cachePath)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Fatal("rejected candidate replaced the last good configuration")
			}
			applyCalls, _, _ := applier.counts()
			if applyCalls != 1 {
				t.Fatalf("Apply calls = %d, want only the initial good apply", applyCalls)
			}
			reports := client.snapshotReports()
			last := reports[len(reports)-1]
			if last.ApplyState != test.wantState || last.ObservedRevision != 1 || last.EffectiveHash != good.ConfigHash {
				t.Fatalf("unsafe observed report: %+v", last)
			}
			if last.DesiredRevision != 2 || last.AttemptID == "" {
				t.Fatalf("rejected revision lacks durable identity: %+v", last)
			}
		})
	}
}

func TestRunnerReusesAttemptAndReportsActualFailure(t *testing.T) {
	client := &fakeSyncClient{}
	applier := &fakeApplier{}
	var fail bool = true
	applier.applyFunc = func(_ context.Context, envelope syncmodel.ConfigEnvelope, _ ApplyOptions) (ApplyOutcome, error) {
		if fail {
			return ApplyOutcome{FrpcBootID: "old-frpc", EffectiveHash: "sha256:still-old", ApplyState: "applied", LocalChecks: []syncmodel.Check{{Stage: 2, Status: "fail"}}}, errors.New("injected apply failure")
		}
		return ApplyOutcome{FrpcBootID: "new-frpc", EffectiveHash: envelope.ConfigHash, ApplyState: "applied"}, nil
	}
	dataDir := t.TempDir()
	runner := newRunnerForTest(t, dataDir, client, applier)
	envelope := connectorTestEnvelope(validCredentials().DeviceID, 4)
	if err := runner.processEnvelope(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	firstReports := client.snapshotReports()
	failed := firstReports[len(firstReports)-1]
	if failed.ApplyState != "apply_failed" || failed.ObservedRevision != 0 || failed.EffectiveHash != "sha256:still-old" {
		t.Fatalf("failure report copied desired or lost actual state: %+v", failed)
	}
	if len(failed.LocalChecks) != 1 || failed.LastErrorCode != "apply_failed" {
		t.Fatalf("failure evidence missing: %+v", failed)
	}
	runner = newRunnerForTest(t, dataDir, client, applier)
	fail = false
	if err := runner.processEnvelope(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	applier.mu.Lock()
	firstOptions, secondOptions := applier.applyCalls[0], applier.applyCalls[1]
	applier.mu.Unlock()
	if firstOptions.AttemptID == "" || firstOptions.AttemptID != secondOptions.AttemptID || secondOptions.ReportSeq <= firstOptions.ReportSeq {
		t.Fatalf("attempt/report identity was not stable across retry: first=%+v second=%+v", firstOptions, secondOptions)
	}
	reports := client.snapshotReports()
	if reports[0].AttemptID != reports[1].AttemptID || reports[1].ObservedRevision != 4 {
		t.Fatalf("retry report identity/state is wrong: %+v", reports)
	}
	next := connectorTestEnvelope(validCredentials().DeviceID, 5)
	if err := runner.processEnvelope(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	applier.mu.Lock()
	thirdOptions := applier.applyCalls[2]
	applier.mu.Unlock()
	if thirdOptions.AttemptID == secondOptions.AttemptID {
		t.Fatal("a new revision reused the previous revision's attempt")
	}
}

func TestRunnerPersistsReportSeqAcrossProcessBoot(t *testing.T) {
	dataDir := t.TempDir()
	client := &fakeSyncClient{}
	first := newRunnerForTest(t, dataDir, client, &fakeApplier{})
	if err := first.processEnvelope(context.Background(), connectorTestEnvelope(validCredentials().DeviceID, 1)); err != nil {
		t.Fatal(err)
	}
	firstBoot := first.Status().AgentBootID
	second := newRunnerForTest(t, dataDir, client, &fakeApplier{})
	if second.Status().AgentBootID == firstBoot {
		t.Fatal("agent boot ID was reused by a new Runner process")
	}
	if err := second.processEnvelope(context.Background(), connectorTestEnvelope(validCredentials().DeviceID, 2)); err != nil {
		t.Fatal(err)
	}
	reports := client.snapshotReports()
	if len(reports) != 2 || reports[0].ReportSeq != 1 || reports[1].ReportSeq != 2 {
		t.Fatalf("report sequence was not persisted: %+v", reports)
	}
	store, err := NewStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.LoadSyncState()
	if err != nil {
		t.Fatal(err)
	}
	if state.ReportSeq != 2 || state.AgentBootID != second.Status().AgentBootID || state.CurrentRevision != 2 {
		t.Fatalf("unexpected persisted sync state: %+v", state)
	}
	info, err := os.Stat(filepath.Join(dataDir, syncStateFilename))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("sync-state mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestRunnerRetriesSameReportWithFullJitterBackoff(t *testing.T) {
	client := &fakeSyncClient{}
	var mu sync.Mutex
	attempts := 0
	client.reportFunc = func(context.Context, syncmodel.ApplyReport) error {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		if attempts < 3 {
			return errors.New("temporary manager outage")
		}
		return nil
	}
	var sleeps []time.Duration
	runner, err := NewRunner(RunnerConfig{
		DataDir: t.TempDir(), Credentials: validCredentials(), AgentVersion: "0.1.0",
		Client: client, Applier: &fakeApplier{},
		Backoff:     BackoffConfig{Initial: 10 * time.Millisecond, Max: 40 * time.Millisecond},
		RandFloat64: func() float64 { return 0.5 },
		Sleep: func(_ context.Context, delay time.Duration) error {
			sleeps = append(sleeps, delay)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.processEnvelope(context.Background(), connectorTestEnvelope(validCredentials().DeviceID, 1)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sleeps, []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}) {
		t.Fatalf("full-jitter retry delays = %v, want [5ms 10ms]", sleeps)
	}
	reports := client.snapshotReports()
	if len(reports) != 3 || reports[0].ReportSeq != 1 || reports[1].ReportSeq != 1 || reports[2].ReportSeq != 1 {
		t.Fatalf("retries did not reuse one persisted report sequence: %+v", reports)
	}
	if !runner.Status().ManagementConnected {
		t.Fatal("successful retry did not restore management-online status")
	}
}

func TestRunnerManagementOutageKeepsLastGoodConfiguration(t *testing.T) {
	dataDir := t.TempDir()
	client := &fakeSyncClient{}
	applier := &fakeApplier{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pollCalls := 0
	client.pollFunc = func(context.Context, LongPollRequest) (LongPollResult, error) {
		pollCalls++
		if pollCalls == 1 {
			envelope := connectorTestEnvelope(validCredentials().DeviceID, 1)
			return LongPollResult{Envelope: &envelope}, nil
		}
		return LongPollResult{}, errors.New("manager unavailable")
	}
	runner, err := NewRunner(RunnerConfig{
		DataDir: dataDir, Credentials: validCredentials(), AgentVersion: "0.1.0",
		Client: client, Applier: applier,
		Backoff:     BackoffConfig{Initial: time.Millisecond, Max: time.Millisecond},
		RandFloat64: func() float64 { return 1 },
		Sleep: func(context.Context, time.Duration) error {
			cancel()
			return context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	status := runner.Status()
	if status.ManagementConnected || status.ManagementState != "offline" || status.ObservedRevision != 1 {
		t.Fatalf("outage status is wrong: %+v", status)
	}
	applyCalls, stopCalls, _ := applier.counts()
	if applyCalls != 1 || stopCalls != 0 {
		t.Fatalf("management outage disturbed the data plane: apply=%d stop=%d", applyCalls, stopCalls)
	}
	if _, err := os.Stat(filepath.Join(dataDir, lastGoodConfigFilename)); err != nil {
		t.Fatalf("last good configuration was not retained: %v", err)
	}
}

func TestRunnerDiagnosticsTCPAdminAndPersistentDedup(t *testing.T) {
	dataDir := t.TempDir()
	client := &fakeSyncClient{}
	applier := &fakeApplier{}
	runner := newRunnerForTest(t, dataDir, client, applier)
	runner.dialContext = func(context.Context, string, string) (net.Conn, error) {
		local, remote := net.Pipe()
		_ = remote.Close()
		return local, nil
	}
	if err := runner.processEnvelope(context.Background(), connectorTestEnvelope(validCredentials().DeviceID, 1)); err != nil {
		t.Fatal(err)
	}
	task := syncmodel.DiagnosticTask{
		TaskID: "diag-persistent", Type: "channel_path", DeviceID: validCredentials().DeviceID,
		ChannelID: "channel-one", Attempt: 1, TimeoutSeconds: 1,
		LeaseExpiresAt: time.Unix(1700000200, 0).UTC(),
	}
	if err := runner.processDiagnostic(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	if err := runner.processDiagnostic(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	restarted := newRunnerForTest(t, dataDir, client, applier)
	if err := restarted.processDiagnostic(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	results := append([]syncmodel.DiagnosticResult(nil), client.results...)
	client.mu.Unlock()
	if len(results) != 1 || len(results[0].Checks) != 2 {
		t.Fatalf("diagnostic dedup/results = %+v", results)
	}
	if results[0].Late || results[0].Checks[0].Stage != 1 || results[0].Checks[0].Status != "pass" || results[0].Checks[1].Stage != 2 {
		t.Fatalf("diagnostic evidence is wrong: %+v", results[0])
	}
	_, _, adminCalls := applier.counts()
	if adminCalls != 1 {
		t.Fatalf("frpc Admin observations = %d, want 1", adminCalls)
	}
}

func TestSyncStateCorruptionErrorDoesNotLeakContents(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("e", 64)
	for _, contents := range []string{
		`{"agent_boot_id":"` + secret + `"}`,
		`{"` + secret + `":true}`,
	} {
		if err := os.WriteFile(filepath.Join(store.dir, syncStateFilename), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		_, err = store.LoadSyncState()
		if err == nil {
			t.Fatal("corrupt sync state was accepted")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("corruption error leaked file contents: %v", err)
		}
	}
}

func TestChannelsFromEnvelopeExposeLocalTargetAndPublicURL(t *testing.T) {
	envelope := syncmodel.ConfigEnvelope{VhostHTTPPort: 37001, Tunnels: []syncmodel.Tunnel{
		{ChannelID: "ch_ip", Name: "相册", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "203.0.113.10:37002", Enabled: true},
		{ChannelID: "ch_domain", Name: "备份", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8081, CustomDomain: "backup.example.test", Enabled: true},
	}}
	channels := channelsFromEnvelope(envelope, "running")
	if len(channels) != 2 || channels[0].LocalIP != "127.0.0.1" || channels[0].LocalPort != 8080 || channels[0].PublicURL != "http://203.0.113.10:37002" {
		t.Fatalf("custom public channel projection = %+v", channels)
	}
	if channels[1].PublicURL != "http://backup.example.test:37001" || channels[1].LocalPort != 8081 {
		t.Fatalf("default public channel projection = %+v", channels[1])
	}
}
