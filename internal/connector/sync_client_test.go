package connector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

func connectorTestEnvelope(deviceID string, revision uint64) syncmodel.ConfigEnvelope {
	envelope := syncmodel.ConfigEnvelope{
		SchemaVersion:   syncmodel.SchemaVersion,
		DeviceID:        deviceID,
		Revision:        revision,
		MinAgentVersion: syncmodel.MinAgentVersion,
		CreatedAt:       time.Unix(1700000000, 0).UTC(),
		ServerAddr:      "127.0.0.1",
		BindPort:        37100,
		VhostHTTPPort:   37200,
		Tunnels: []syncmodel.Tunnel{{
			ChannelID: "channel-one", Name: "photos", Type: "http",
			LocalIP: "127.0.0.1", LocalPort: 38080,
			CustomDomain: "photos.example.test", Enabled: true,
		}},
		DataPlane: syncmodel.DataPlane{
			RelayInstanceID: validCredentials().RelayInstance.RelayInstanceID, CredentialEpoch: 1,
			Token: strings.Repeat("d", 64),
		},
		FrpcTOML: "serverAddr = \"127.0.0.1\"\n",
	}
	hash, err := envelope.Hash()
	if err != nil {
		panic(err)
	}
	envelope.ConfigHash = hash
	return envelope
}

func TestSyncClientUsesControlTokenAndContract(t *testing.T) {
	credentials := validCredentials()
	credentials.ManagerURL = "https://manager.test"
	envelope := connectorTestEnvelope(credentials.DeviceID, 7)
	task := syncmodel.DiagnosticTask{TaskID: "diag-one", DeviceID: credentials.DeviceID, ChannelID: "channel-one"}
	var mu sync.Mutex
	var paths []string
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Authorization") != "Bearer "+credentials.ControlToken {
			t.Errorf("authorization = %q", request.Header.Get("Authorization"))
		}
		if request.Header.Get("Authorization") != "" && request.Header.Get("Authorization") != "Bearer "+credentials.ControlToken {
			t.Error("request did not use the control token")
		}
		if _, hasDeadline := request.Context().Deadline(); !hasDeadline {
			t.Error("outbound request has no deadline")
		}
		mu.Lock()
		paths = append(paths, request.URL.Path)
		mu.Unlock()
		recorder := httptest.NewRecorder()
		switch request.URL.Path {
		case "/api/v1/devices/dev_test/sync/long-poll":
			var body map[string]interface{}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"agentVersion", "agentBootID", "observedRevision", "effectiveHash", "maxWaitSeconds"} {
				if _, exists := body[key]; !exists {
					t.Errorf("long-poll body lacks %s: %v", key, body)
				}
			}
			if body["agentVersion"] != "0.1.0" || body["agentBootID"] != "boot-one" || body["maxWaitSeconds"] != float64(23) {
				t.Errorf("unexpected long-poll body: %v", body)
			}
			recorder.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(recorder).Encode(struct {
				syncmodel.ConfigEnvelope
				DiagnosticTasks []syncmodel.DiagnosticTask `json:"diagnostic_tasks,omitempty"`
			}{ConfigEnvelope: envelope, DiagnosticTasks: []syncmodel.DiagnosticTask{task}})
		case "/api/v1/devices/dev_test/report":
			var report syncmodel.ApplyReport
			if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
				t.Fatal(err)
			}
			if report.ReportSeq != 9 || report.DeviceID != credentials.DeviceID {
				t.Errorf("unexpected report: %+v", report)
			}
			recorder.WriteHeader(http.StatusNoContent)
		case "/api/v1/devices/dev_test/diagnostics/result":
			var result syncmodel.DiagnosticResult
			if err := json.NewDecoder(request.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
			if result.TaskID != task.TaskID {
				t.Errorf("unexpected diagnostic result: %+v", result)
			}
			recorder.WriteHeader(http.StatusAccepted)
		default:
			recorder.WriteHeader(http.StatusNotFound)
		}
		return recorder.Result(), nil
	})
	client, err := NewSyncClient(credentials, &http.Client{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	poll, err := client.LongPoll(context.Background(), LongPollRequest{
		AgentVersion: "0.1.0", AgentBootID: "boot-one", ObservedRevision: 6,
		EffectiveHash: "sha256:old", MaxWaitSeconds: 23,
	})
	if err != nil {
		t.Fatal(err)
	}
	if poll.Envelope == nil || poll.Envelope.Revision != 7 || len(poll.DiagnosticTasks) != 1 {
		t.Fatalf("unexpected poll response: %+v", poll)
	}
	if err := client.Report(context.Background(), syncmodel.ApplyReport{DeviceID: credentials.DeviceID, ReportSeq: 9}); err != nil {
		t.Fatal(err)
	}
	if err := client.SendDiagnosticResult(context.Background(), syncmodel.DiagnosticResult{TaskID: task.TaskID}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 3 {
		t.Fatalf("request paths = %v", paths)
	}
}

func TestSyncClientNoChange(t *testing.T) {
	credentials := validCredentials()
	client, err := NewSyncClient(credentials, &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		recorder.WriteHeader(http.StatusNoContent)
		return recorder.Result(), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	poll, err := client.LongPoll(context.Background(), LongPollRequest{MaxWaitSeconds: 1})
	if err != nil {
		t.Fatal(err)
	}
	if poll.Envelope != nil || len(poll.DiagnosticTasks) != 0 {
		t.Fatalf("204 returned work: %+v", poll)
	}
}
