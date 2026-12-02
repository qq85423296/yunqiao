package connector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func repairRequest(agent *Agent, token, origin, remoteAddr string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/local/connector/service/repair", nil)
	request.RemoteAddr = remoteAddr
	request.Host = "127.0.0.1:37001"
	request.Header.Set("X-Yunqiao-Local-Token", token)
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	recorder := httptest.NewRecorder()
	agent.Handler().ServeHTTP(recorder, request)
	return recorder
}

func TestLocalRepairAuthorizationAndSecretSeparation(t *testing.T) {
	directory := t.TempDir()
	agent, err := NewAgent(AgentConfig{DataDir: directory, Version: CurrentAgentVersion})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close(context.Background())
	if len(agent.repairToken) != 64 {
		t.Fatal("repair token is not 256-bit hexadecimal")
	}
	stored, err := os.ReadFile(filepath.Join(directory, repairTokenFilename))
	if err != nil || strings.TrimSpace(string(stored)) != agent.repairToken {
		t.Fatalf("repair token was not persisted: %v", err)
	}
	info, err := os.Stat(filepath.Join(directory, repairTokenFilename))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("repair token permissions = %v, %v", info.Mode(), err)
	}
	status := httptest.NewRecorder()
	agent.Handler().ServeHTTP(status, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if strings.Contains(status.Body.String(), agent.repairToken) || !strings.Contains(status.Body.String(), `"service_state":"running"`) {
		t.Fatalf("status leaked token or omitted service state: %s", status.Body.String())
	}
	for _, test := range []struct {
		name   string
		token  string
		origin string
		remote string
	}{
		{name: "missing token", remote: "127.0.0.1:37100"},
		{name: "wrong token", token: strings.Repeat("0", 64), remote: "127.0.0.1:37100"},
		{name: "non-loopback client", token: agent.repairToken, remote: "192.0.2.1:37100"},
		{name: "cross-site origin", token: agent.repairToken, origin: "https://evil.example", remote: "127.0.0.1:37100"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := repairRequest(agent, test.token, test.origin, test.remote)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("unsafe repair status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	unbound := repairRequest(agent, agent.repairToken, "http://127.0.0.1:37001", "127.0.0.1:37100")
	if unbound.Code != http.StatusConflict {
		t.Fatalf("authorized but unbound repair status=%d", unbound.Code)
	}
}

func TestLocalRepairRestartsBoundRunner(t *testing.T) {
	applier := &fakeApplier{}
	client := &fakeSyncClient{pollFunc: func(ctx context.Context, _ LongPollRequest) (LongPollResult, error) {
		<-ctx.Done()
		return LongPollResult{}, ctx.Err()
	}}
	agent, err := NewAgent(AgentConfig{DataDir: t.TempDir(), Version: CurrentAgentVersion, Applier: applier, SyncClient: client})
	if err != nil {
		t.Fatal(err)
	}
	agent.credentials = validCredentials()
	agent.bound = true
	defer agent.Close(context.Background())
	response := repairRequest(agent, agent.repairToken, "http://127.0.0.1:37001", "127.0.0.1:37100")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"repair":"started"`) {
		t.Fatalf("repair response: %d %s", response.Code, response.Body.String())
	}
	_, stops, _ := applier.counts()
	if stops != 1 {
		t.Fatalf("repair stop calls = %d", stops)
	}
	deadline := time.Now().Add(time.Second)
	for {
		client.mu.Lock()
		count := len(client.pollRequests)
		if count > 0 {
			poll := client.pollRequests[0]
			client.mu.Unlock()
			if len(poll.Capabilities) != 2 || poll.ServiceState != "running" || poll.AgentVersion != CurrentAgentVersion {
				t.Fatalf("runner metadata missing: %+v", poll)
			}
			break
		}
		client.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("repaired runner did not send a capability-bearing poll")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
