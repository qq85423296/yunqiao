package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"time"

	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

const syncResponseLimit = 4 * 1024 * 1024

// LongPollRequest is the connector's secret-free synchronization session view.
type LongPollRequest struct {
	AgentVersion         string   `json:"agentVersion"`
	AgentBootID          string   `json:"agentBootID"`
	ObservedRevision     uint64   `json:"observedRevision"`
	EffectiveHash        string   `json:"effectiveHash"`
	MaxWaitSeconds       int      `json:"maxWaitSeconds"`
	Capabilities         []string `json:"capabilities,omitempty"`
	ServiceState         string   `json:"service_state,omitempty"`
	PlatformCapabilities []string `json:"platform_capabilities,omitempty"`
	NetworkPhase         string   `json:"network_phase,omitempty"`
}

// LongPollResult contains optional desired configuration and diagnostic leases.
// A diagnostics-only 200 response has a nil Envelope.
type LongPollResult struct {
	Envelope        *syncmodel.ConfigEnvelope
	DiagnosticTasks []syncmodel.DiagnosticTask
}

// SyncTransport permits deterministic recorder-backed tests of the Runner.
type SyncTransport interface {
	LongPoll(context.Context, LongPollRequest) (LongPollResult, error)
	Report(context.Context, syncmodel.ApplyReport) error
	SendDiagnosticResult(context.Context, syncmodel.DiagnosticResult) error
}

// SyncClient is the outbound HTTP(S) control-plane client for one bound device.
type SyncClient struct {
	managerURL     string
	deviceID       string
	controlToken   string
	client         *http.Client
	requestTimeout time.Duration
}

// SyncHTTPError contains only safe HTTP metadata from a failed control request.
type SyncHTTPError struct {
	Operation string
	Status    int
	Code      string
}

func (e *SyncHTTPError) Error() string {
	return fmt.Sprintf("manager %s failed with HTTP %d and code %s", e.Operation, e.Status, e.Code)
}

// NewSyncClient validates the established credentials and installs a bounded client.
func NewSyncClient(credentials Credentials, client *http.Client) (*SyncClient, error) {
	if err := credentials.Validate(); err != nil {
		return nil, fmt.Errorf("validate sync credentials: %w", err)
	}
	managerURL, err := normalizeManagerURL(credentials.ManagerURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{}
	}
	return &SyncClient{
		managerURL: managerURL, deviceID: credentials.DeviceID,
		controlToken: credentials.ControlToken, client: client,
		requestTimeout: 15 * time.Second,
	}, nil
}

type longPollWireResponse struct {
	syncmodel.ConfigEnvelope
	DiagnosticTasks []syncmodel.DiagnosticTask `json:"diagnostic_tasks,omitempty"`
	Diagnostics     []syncmodel.DiagnosticTask `json:"diagnostics,omitempty"`
}

// LongPoll returns 200 work or a 204 no-change result. Its deadline covers the
// manager's requested hold plus network and shutdown headroom.
func (c *SyncClient) LongPoll(ctx context.Context, request LongPollRequest) (LongPollResult, error) {
	if request.MaxWaitSeconds <= 0 {
		request.MaxWaitSeconds = 30
	}
	if request.MaxWaitSeconds > 120 {
		request.MaxWaitSeconds = 120
	}
	timeout := time.Duration(request.MaxWaitSeconds)*time.Second + 15*time.Second
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var wire longPollWireResponse
	if err := c.doJSON(requestCtx, http.MethodPost, "/sync/long-poll", "long-poll", request, &wire, http.StatusOK, http.StatusNoContent); err != nil {
		return LongPollResult{}, err
	}
	if wire.SchemaVersion == 0 && reflect.DeepEqual(wire.ConfigEnvelope, syncmodel.ConfigEnvelope{}) {
		return LongPollResult{DiagnosticTasks: append(wire.DiagnosticTasks, wire.Diagnostics...)}, nil
	}
	envelope := wire.ConfigEnvelope
	if envelope.DeviceID != c.deviceID {
		return LongPollResult{}, fmt.Errorf("manager long-poll returned configuration for a different device")
	}
	return LongPollResult{Envelope: &envelope, DiagnosticTasks: append(wire.DiagnosticTasks, wire.Diagnostics...)}, nil
}

// Report uploads one immutable observed report. The caller owns retry identity.
func (c *SyncClient) Report(ctx context.Context, report syncmodel.ApplyReport) error {
	requestCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	return c.doJSON(requestCtx, http.MethodPost, "/report", "report", report, nil)
}

// SendDiagnosticResult uploads one idempotent local observation bundle.
func (c *SyncClient) SendDiagnosticResult(ctx context.Context, result syncmodel.DiagnosticResult) error {
	requestCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	return c.doJSON(requestCtx, http.MethodPost, "/diagnostics/result", "diagnostic result", result, nil)
}

func (c *SyncClient) doJSON(ctx context.Context, method, suffix, operation string, input, output interface{}, allowed ...int) error {
	encoded, err := json.Marshal(input)
	if err != nil {
		return fmt.Errorf("encode manager %s request: %w", operation, err)
	}
	path := "/api/v1/devices/" + url.PathEscape(c.deviceID) + suffix
	request, err := http.NewRequestWithContext(ctx, method, c.managerURL+path, bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("create manager %s request: %w", operation, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.controlToken)
	response, err := c.client.Do(request)
	if err != nil {
		return fmt.Errorf("perform manager %s request: %w", operation, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, syncResponseLimit+1))
	if err != nil {
		return fmt.Errorf("read manager %s response: %w", operation, err)
	}
	if len(body) > syncResponseLimit {
		return fmt.Errorf("manager %s response exceeds the size limit", operation)
	}
	statusAllowed := len(allowed) == 0 && response.StatusCode >= 200 && response.StatusCode < 300
	for _, status := range allowed {
		if response.StatusCode == status {
			statusAllowed = true
			break
		}
	}
	if !statusAllowed {
		remoteError := &SyncHTTPError{Operation: operation, Status: response.StatusCode, Code: "http_error"}
		var errorBody protocol.ErrorBody
		if json.Unmarshal(body, &errorBody) == nil && validCredentialText(errorBody.Error.Code, 1, 128) {
			remoteError.Code = errorBody.Error.Code
		}
		return remoteError
	}
	if output == nil || response.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return fmt.Errorf("decode manager %s response: %w", operation, err)
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode manager %s response: trailing JSON data", operation)
	}
	return nil
}
