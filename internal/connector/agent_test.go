package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/controlplane"
	"yunqiao/internal/protocol"
)

type fakeExchanger struct {
	attempts []string
	response protocol.ExchangeResponse
	err      error
}

func (f *fakeExchanger) Exchange(_ context.Context, params ExchangeParams) (protocol.ExchangeResponse, error) {
	f.attempts = append(f.attempts, params.AttemptID)
	if f.err != nil {
		return protocol.ExchangeResponse{}, f.err
	}
	return f.response, nil
}

func TestAgentRetriesCredentialSaveFailureWithSameAttempt(t *testing.T) {
	dataDir := t.TempDir()
	exchanger := &fakeExchanger{response: fakeExchangeResponse()}
	config := AgentConfig{
		DataDir:          dataDir,
		ManagerURL:       "http://127.0.0.1:37000",
		EnrollmentID:     "enr_test",
		EnrollmentSecret: strings.Repeat("c", 64),
		Name:             "home-nas",
		Platform:         "fnos",
		Arch:             "amd64",
		Version:          "test-version",
		Exchanger:        exchanger,
	}
	firstAgent, err := NewAgent(config)
	if err != nil {
		t.Fatal(err)
	}
	firstAgent.saveCredentials = func(Credentials) error {
		return errors.New("injected credential save failure")
	}
	if err := firstAgent.Start(context.Background()); err == nil {
		t.Fatal("Start() succeeded despite injected credential save failure")
	}
	if len(exchanger.attempts) != 1 {
		t.Fatalf("exchange calls = %d, want 1", len(exchanger.attempts))
	}

	secondAgent, err := NewAgent(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := secondAgent.Start(context.Background()); err != nil {
		t.Fatalf("recovery Start() error = %v", err)
	}
	if len(exchanger.attempts) != 2 || exchanger.attempts[0] != exchanger.attempts[1] {
		t.Fatalf("recovery did not reuse attempt: %v", exchanger.attempts)
	}
	store, err := NewStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := store.LoadCredentials()
	if err != nil {
		t.Fatalf("recovered credentials were not saved: %v", err)
	}
	if credentials.DeviceID != exchanger.response.DeviceID {
		t.Fatal("recovered credentials contain a different device")
	}
}

func TestAgentLoadsExistingCredentialsWithoutExchange(t *testing.T) {
	dataDir := t.TempDir()
	store, err := NewStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCredentials(validCredentials()); err != nil {
		t.Fatal(err)
	}
	exchanger := &fakeExchanger{err: errors.New("exchange must not be called")}
	agent, err := NewAgent(AgentConfig{DataDir: dataDir, Version: "test-version", Exchanger: exchanger})
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if len(exchanger.attempts) != 0 {
		t.Fatal("Agent exchanged despite valid existing credentials")
	}
}

func TestAgentLocalAPIContainsNoSecrets(t *testing.T) {
	exchanger := &fakeExchanger{response: fakeExchangeResponse()}
	secret := strings.Repeat("c", 64)
	agent, err := NewAgent(AgentConfig{
		DataDir:          t.TempDir(),
		ManagerURL:       "http://127.0.0.1:37000",
		EnrollmentID:     "enr_test",
		EnrollmentSecret: secret,
		Exchanger:        exchanger,
		Version:          "test-version",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	agent.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status returned %d: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, forbidden := range []string{exchanger.response.ControlToken, exchanger.response.DataToken, secret} {
		if strings.Contains(body, forbidden) {
			t.Fatal("local status exposed a secret")
		}
	}
	if !strings.Contains(body, `"managerUrl":"http://127.0.0.1:37000"`) {
		t.Fatal("local status omitted the user-visible manager URL")
	}
	var status map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["bound"] != true || status["deviceId"] != exchanger.response.DeviceID {
		t.Fatalf("unexpected binding status: %s", body)
	}
	if status["frpConnected"] != false || status["engineState"] != "not_started" || status["version"] != "test-version" {
		t.Fatalf("local API misrepresents engine state: %s", body)
	}
	healthRecorder := httptest.NewRecorder()
	agent.Handler().ServeHTTP(healthRecorder, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if !strings.Contains(healthRecorder.Body.String(), `"role":"connector"`) {
		t.Fatalf("health role missing: %s", healthRecorder.Body.String())
	}
}

func TestRealHTTPExchangeClosedLoopWithoutListener(t *testing.T) {
	manager, err := controlplane.NewService(controlplane.ServiceConfig{
		PublicURL: "https://manager.test",
		Allocator: controlplane.AllocatorConfig{
			BindPortStart:      37500,
			VhostHTTPPortStart: 37600,
			RemotePortStart:    37700,
			RemoteRangeSize:    10,
			MaxInstances:       5,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := manager.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	managerHandler := controlplane.NewHandler(manager, "admin-test-token")
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			recorder := httptest.NewRecorder()
			managerHandler.ServeHTTP(recorder, request)
			return recorder.Result(), nil
		}),
	}
	dataDir := t.TempDir()
	agent, err := NewAgent(AgentConfig{
		DataDir:          dataDir,
		ManagerURL:       "https://manager.test",
		EnrollmentID:     enrollment.EnrollmentID,
		EnrollmentSecret: enrollment.Secret,
		AttemptID:        "attempt-integration",
		Name:             "integration-nas",
		Platform:         "linux",
		Arch:             "amd64",
		Exchanger:        NewHTTPExchanger(client),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(context.Background()); err != nil {
		t.Fatalf("real HTTP closed-loop Start() error = %v", err)
	}
	if manager.DeviceCount() != 1 {
		t.Fatalf("manager device count = %d, want 1", manager.DeviceCount())
	}
	store, err := NewStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := store.LoadCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if credentials.DeviceID != manager.Devices()[0].DeviceID || credentials.ManagerURL != "https://manager.test" {
		t.Fatalf("saved identity does not match manager: device=%q managerURL=%q", credentials.DeviceID, credentials.ManagerURL)
	}
	if credentials.ControlToken == "" || credentials.DataToken == "" {
		t.Fatal("empty credentials were saved")
	}
}

func TestHTTPExchangerRequiresTimeoutAndHTTPURL(t *testing.T) {
	if NewHTTPExchanger(nil).client.Timeout <= 0 {
		t.Fatal("default exchange client has no timeout")
	}
	exchanger := NewHTTPExchanger(&http.Client{Timeout: time.Second})
	_, err := exchanger.Exchange(context.Background(), ExchangeParams{ManagerURL: "ftp://manager.test"})
	if err == nil {
		t.Fatal("Exchange() accepted a non-HTTP manager URL")
	}
}

func TestAgentRunningEngineDoesNotProveFRPConnection(t *testing.T) {
	dataDir := t.TempDir()
	agent, err := NewAgent(AgentConfig{DataDir: dataDir, Version: "test-version"})
	if err != nil {
		t.Fatal(err)
	}
	runner := newRunnerForTest(t, dataDir, &fakeSyncClient{}, &fakeApplier{})
	if err := runner.processEnvelope(context.Background(), connectorTestEnvelope(validCredentials().DeviceID, 1)); err != nil {
		t.Fatal(err)
	}
	runner.setManagement(true, nil)
	agent.credentials = validCredentials()
	agent.bound = true
	agent.runner = runner

	recorder := httptest.NewRecorder()
	agent.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status returned %d: %s", recorder.Code, recorder.Body.String())
	}
	var status map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["frpConnected"] != false || status["frpConnectionState"] != "unverified" {
		t.Fatalf("running process was presented as verified frp connectivity: %s", recorder.Body.String())
	}
	if status["engineState"] != "running" {
		t.Fatalf("engine process state was not preserved: %s", recorder.Body.String())
	}
	if status["managementConnected"] != true || status["managementState"] != "online" {
		t.Fatalf("management state must remain independent: %s", recorder.Body.String())
	}

	healthRecorder := httptest.NewRecorder()
	agent.Handler().ServeHTTP(healthRecorder, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if healthRecorder.Code != http.StatusOK {
		t.Fatalf("health returned %d: %s", healthRecorder.Code, healthRecorder.Body.String())
	}
	var health map[string]interface{}
	if err := json.Unmarshal(healthRecorder.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["frpConnected"] != false || health["frpConnectionState"] != "unverified" || health["engineState"] != "running" {
		t.Fatalf("health did not preserve independent process and unverified frp states: %s", healthRecorder.Body.String())
	}
}
