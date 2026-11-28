package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"yunqiao/internal/protocol"
)

type sequenceExchanger struct {
	mu        sync.Mutex
	responses []protocol.ExchangeResponse
	errors    []error
	calls     int
}

func (f *sequenceExchanger) Exchange(context.Context, ExchangeParams) (protocol.ExchangeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	index := f.calls
	f.calls++
	if index < len(f.errors) && f.errors[index] != nil {
		return protocol.ExchangeResponse{}, f.errors[index]
	}
	if index < len(f.responses) {
		return f.responses[index], nil
	}
	return protocol.ExchangeResponse{}, errors.New("no fake exchange response")
}

func blockingSyncClient(started chan<- struct{}) *fakeSyncClient {
	var once sync.Once
	return &fakeSyncClient{pollFunc: func(ctx context.Context, _ LongPollRequest) (LongPollResult, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		return LongPollResult{}, ctx.Err()
	}}
}

func TestUnboundAgentServesPairAndStartsRunnerOnlyAfterExchange(t *testing.T) {
	started := make(chan struct{})
	exchanger := &sequenceExchanger{responses: []protocol.ExchangeResponse{fakeExchangeResponse()}}
	agent, err := NewAgent(AgentConfig{
		DataDir: t.TempDir(), Exchanger: exchanger, Version: "0.1.0",
		Applier: &fakeApplier{}, SyncClient: blockingSyncClient(started),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close(context.Background())
	if err := agent.Start(context.Background()); err != nil {
		t.Fatalf("unbound Start() error = %v", err)
	}
	statusRecorder := httptest.NewRecorder()
	agent.Handler().ServeHTTP(statusRecorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if statusRecorder.Code != http.StatusOK || strings.Contains(statusRecorder.Body.String(), "control") {
		t.Fatalf("unbound status = %d %s", statusRecorder.Code, statusRecorder.Body.String())
	}
	var status map[string]interface{}
	if err := json.Unmarshal(statusRecorder.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["bound"] != false || status["managementState"] != "unbound" {
		t.Fatalf("unexpected unbound status: %v", status)
	}
	select {
	case <-started:
		t.Fatal("Runner started before credentials existed")
	default:
	}
	body := []byte(`{"managerURL":"http://127.0.0.1:37000","enrollmentID":"enrollment-local","secret":"` + strings.Repeat("c", 64) + `","name":"local-nas","attemptID":"pair-local-attempt"}`)
	recorder := httptest.NewRecorder()
	agent.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/pair", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("pair = %d %s", recorder.Code, recorder.Body.String())
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Runner did not start after credentials were saved")
	}
	if strings.Contains(recorder.Body.String(), strings.Repeat("c", 64)) || strings.Contains(recorder.Body.String(), fakeExchangeResponse().ControlToken) {
		t.Fatal("pair response exposed a secret")
	}
}

func TestRebindStopsAndBacksUpWithoutAutomaticRecovery(t *testing.T) {
	dataDir := t.TempDir()
	store, err := NewStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	oldCredentials := validCredentials()
	if err := store.SaveCredentials(oldCredentials); err != nil {
		t.Fatal(err)
	}
	newCredentials := validCredentials()
	newCredentials.DeviceID = "dev_new"
	newCredentials.ControlToken = strings.Repeat("f", 64)
	newCredentials.DataToken = strings.Repeat("1", 64)
	newCredentials.RelayInstance.RelayInstanceID = "relay_new"
	exchanger := &sequenceExchanger{
		responses: []protocol.ExchangeResponse{{}, newCredentials.toExchangeResponse()},
		errors:    []error{errors.New("new manager rejected pairing"), nil},
	}
	started := make(chan struct{}, 4)
	client := &fakeSyncClient{pollFunc: func(ctx context.Context, _ LongPollRequest) (LongPollResult, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return LongPollResult{}, ctx.Err()
	}}
	applier := &fakeApplier{}
	agent, err := NewAgent(AgentConfig{
		DataDir: dataDir, Exchanger: exchanger, Version: "0.1.0",
		Applier: applier, SyncClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close(context.Background())
	if err := agent.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("existing credentials did not immediately restore the Runner")
	}
	requestBody := []byte(`{"manager_url":"http://127.0.0.1:37000","enrollment_id":"enrollment-new","secret":"` + strings.Repeat("c", 64) + `","attempt_id":"rebind-new-attempt"}`)
	failed := httptest.NewRecorder()
	agent.Handler().ServeHTTP(failed, httptest.NewRequest(http.MethodPost, "/api/rebind", bytes.NewReader(requestBody)))
	if failed.Code == http.StatusOK {
		t.Fatalf("failed rebind unexpectedly succeeded: %s", failed.Body.String())
	}
	_, stopCalls, _ := applier.counts()
	if stopCalls != 1 {
		t.Fatalf("Applier.Stop calls = %d, want 1 before new exchange", stopCalls)
	}
	if _, err := os.Stat(filepath.Join(dataDir, credentialsFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old credentials remain active after failed rebind: %v", err)
	}
	backups, err := filepath.Glob(filepath.Join(dataDir, rebindBackupDirectory, "*", credentialsFilename))
	if err != nil || len(backups) != 1 {
		t.Fatalf("rebind credential backup = %v, %v", backups, err)
	}
	backedUp, err := os.ReadFile(backups[0])
	if err != nil || !strings.Contains(string(backedUp), oldCredentials.DeviceID) {
		t.Fatalf("old credentials were not preserved: %v", err)
	}
	statusRecorder := httptest.NewRecorder()
	agent.Handler().ServeHTTP(statusRecorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if !strings.Contains(statusRecorder.Body.String(), `"bound":false`) {
		t.Fatalf("failed rebind restored old binding: %s", statusRecorder.Body.String())
	}

	restarted, err := NewAgent(AgentConfig{DataDir: dataDir, Version: "0.1.0", Applier: &fakeApplier{}, SyncClient: &fakeSyncClient{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	restarted.mu.RLock()
	restartedBound := restarted.bound
	restarted.mu.RUnlock()
	if restartedBound {
		t.Fatal("a fresh process automatically recovered the old data-plane identity")
	}

	succeeded := httptest.NewRecorder()
	agent.Handler().ServeHTTP(succeeded, httptest.NewRequest(http.MethodPost, "/api/rebind", bytes.NewReader(requestBody)))
	if succeeded.Code != http.StatusOK {
		t.Fatalf("rebind retry = %d %s", succeeded.Code, succeeded.Body.String())
	}
	agent.mu.RLock()
	boundDevice := agent.credentials.DeviceID
	agent.mu.RUnlock()
	if boundDevice != newCredentials.DeviceID {
		t.Fatalf("active device = %q, want %q", boundDevice, newCredentials.DeviceID)
	}
}

func TestManagerURLAcceptsHTTPAndHTTPS(t *testing.T) {
	for _, test := range []struct {
		url     string
		wantErr bool
	}{
		{url: "https://manager.example.com"},
		{url: "http://manager.example.com"},
		{url: "http://127.0.0.1:37000"},
		{url: "http://localhost:37000"},
		{url: "http://[::1]:37000"},
		{url: "http://192.168.1.2:37000"},
		{url: "ftp://manager.example.com", wantErr: true},
		{url: "http://manager.example.com/path?q=1", wantErr: true},
	} {
		t.Run(test.url, func(t *testing.T) {
			_, err := normalizeManagerURL(test.url)
			if (err != nil) != test.wantErr {
				t.Fatalf("normalizeManagerURL(%q) error = %v, wantErr=%v", test.url, err, test.wantErr)
			}
		})
	}
}

func TestUnbindStopsEngineAndQuarantinesCredentials(t *testing.T) {
	dataDir := t.TempDir()
	applier := &fakeApplier{}
	started := make(chan struct{})
	exchanger := &sequenceExchanger{responses: []protocol.ExchangeResponse{fakeExchangeResponse()}}
	agent, err := NewAgent(AgentConfig{DataDir: dataDir, Exchanger: exchanger, Applier: applier, SyncClient: blockingSyncClient(started)})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close(context.Background())
	if err := agent.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"manager_url":"http://127.0.0.1:37000","enrollment_id":"enrollment-unbind","secret":"` + strings.Repeat("c", 64) + `"}`)
	pair := httptest.NewRecorder()
	agent.Handler().ServeHTTP(pair, httptest.NewRequest(http.MethodPost, "/api/pair", bytes.NewReader(body)))
	if pair.Code != http.StatusOK {
		t.Fatalf("pair = %d %s", pair.Code, pair.Body.String())
	}
	unbind := httptest.NewRecorder()
	agent.Handler().ServeHTTP(unbind, httptest.NewRequest(http.MethodPost, "/api/unbind", nil))
	if unbind.Code != http.StatusOK {
		t.Fatalf("unbind = %d %s", unbind.Code, unbind.Body.String())
	}
	var status map[string]interface{}
	if err := json.Unmarshal(unbind.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["bound"] != false {
		t.Fatalf("unbind status = %v", status)
	}
	if _, err := os.Stat(filepath.Join(dataDir, credentialsFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active credentials still exist: %v", err)
	}
	backups, err := filepath.Glob(filepath.Join(dataDir, rebindBackupDirectory, "*"))
	if err != nil || len(backups) == 0 {
		t.Fatalf("no quarantine backup: %v %v", backups, err)
	}
	_, stops, _ := applier.counts()
	if stops == 0 {
		t.Fatal("unbind did not stop managed engine")
	}
}

func (c Credentials) toExchangeResponse() protocol.ExchangeResponse {
	return protocol.ExchangeResponse{
		DeviceID: c.DeviceID, ControlToken: c.ControlToken, DataToken: c.DataToken,
		RelayInstance: c.RelayInstance, DesiredRevision: c.DesiredRevision,
		ObservedRevision: c.ObservedRevision, ManagerURL: c.ManagerURL,
	}
}
