package connector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRevocationPersistsAndPreventsLastGoodRecovery(t *testing.T) {
	applier := &fakeApplier{}
	client := &fakeSyncClient{pollFunc: func(context.Context, LongPollRequest) (LongPollResult, error) {
		return LongPollResult{}, &SyncHTTPError{Operation: "long-poll", Status: http.StatusUnauthorized, Code: "device_unauthorized"}
	}}
	directory := t.TempDir()
	runner, err := NewRunner(RunnerConfig{DataDir: directory, Credentials: validCredentials(), AgentVersion: CurrentAgentVersion, Applier: applier, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runner.Status().NetworkPhase != "revoked" || runner.Status().EngineState != "stopped" {
		t.Fatalf("revocation state missing: %+v", runner.Status())
	}
	_, stops, _ := applier.counts()
	if stops != 1 {
		t.Fatalf("revocation stop calls = %d", stops)
	}
	restarted, err := NewRunner(RunnerConfig{DataDir: directory, Credentials: validCredentials(), AgentVersion: CurrentAgentVersion, Applier: applier, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if restarted.Status().NetworkPhase != "revoked" {
		t.Fatal("revoked state was not restored")
	}
	_, stops, _ = applier.counts()
	if stops != 1 {
		t.Fatal("revoked restart reactivated the applier")
	}
}

func TestNetworkNotificationWakesRetry(t *testing.T) {
	runner, err := NewRunner(RunnerConfig{DataDir: t.TempDir(), Credentials: validCredentials(), AgentVersion: CurrentAgentVersion})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- runner.waitRetry(context.Background(), time.Minute) }()
	time.Sleep(10 * time.Millisecond)
	runner.NotifyNetworkChange()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("network change did not wake retry")
	}
}

func TestDiagnosticsExportScansSecrets(t *testing.T) {
	agent, err := NewAgent(AgentConfig{DataDir: t.TempDir(), Version: CurrentAgentVersion})
	if err != nil {
		t.Fatal(err)
	}
	agent.credentials = validCredentials()
	agent.bound = true
	agent.lastError = "failed with " + agent.credentials.ControlToken + " and " + agent.credentials.DataToken + " " + agent.repairToken
	request := httptest.NewRequest(http.MethodGet, "/api/v1/local/connector/diagnostics/export", nil)
	request.RemoteAddr = "127.0.0.1:37100"
	request.Host = "127.0.0.1:37001"
	request.Header.Set("X-Yunqiao-Local-Token", agent.repairToken)
	response := httptest.NewRecorder()
	agent.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("diagnostic export response: %d %s", response.Code, response.Body.String())
	}
	for _, secret := range []string{agent.credentials.ControlToken, agent.credentials.DataToken, agent.repairToken} {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatal("diagnostic export contains a secret")
		}
	}
	if !strings.Contains(response.Body.String(), "[REDACTED]") || !strings.Contains(response.Body.String(), `"network_phase"`) {
		t.Fatalf("diagnostic export lacks redaction or network state: %s", response.Body.String())
	}
	unauthorized := httptest.NewRecorder()
	agent.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/diagnostics/export", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized diagnostic export status=%d", unauthorized.Code)
	}
}
