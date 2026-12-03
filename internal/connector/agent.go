package connector

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"yunqiao/internal/protocol"
)

// CurrentAgentVersion is the connector contract version supporting mixed HTTP/TCP.
const CurrentAgentVersion = "0.3.0"

// CurrentCapabilities returns a fresh capability list for reports and local status.
func CurrentCapabilities() []string { return []string{"http", "tcp"} }

// CurrentPlatformCapabilities reports only adapters compiled for this host.
func CurrentPlatformCapabilities() []string {
	if runtime.GOOS == "windows" {
		return []string{"dpapi", "service_sid", "job_object"}
	}
	return []string{"atomic_files"}
}

// AgentConfig contains pairing inputs used only when no valid credentials exist.
type AgentConfig struct {
	DataDir          string
	ManagerURL       string
	EnrollmentID     string
	EnrollmentSecret string
	AttemptID        string
	Name             string
	Platform         string
	Arch             string
	Version          string
	Exchanger        Exchanger
	Applier          Applier
	SyncClient       SyncTransport
	HTTPClient       *http.Client
	Backoff          BackoffConfig
}

// Agent owns pairing, the Runner lifecycle and the secret-free local API.
type Agent struct {
	store        *Store
	config       AgentConfig
	exchanger    Exchanger
	version      string
	repairToken  string
	applier      Applier
	startMu      sync.Mutex
	mu           sync.RWMutex
	credentials  Credentials
	bound        bool
	lastError    string
	runner       *Runner
	runnerCancel context.CancelFunc
	runnerDone   chan struct{}

	saveCredentials func(Credentials) error
}

// NewAgent creates private state but does not require pairing or open a listener.
func NewAgent(config AgentConfig) (*Agent, error) {
	store, err := NewStore(config.DataDir)
	if err != nil {
		return nil, err
	}
	exchanger := config.Exchanger
	if exchanger == nil {
		exchanger = NewHTTPExchanger(config.HTTPClient)
	}
	version := config.Version
	if version == "" {
		version = "dev"
	}
	applier := config.Applier
	if applier == nil {
		applier = unavailableApplier{}
	}
	agent := &Agent{
		store: store, config: config, exchanger: exchanger, version: version, applier: applier,
	}
	repairToken, err := store.LocalRepairToken()
	if err != nil {
		return nil, fmt.Errorf("prepare local repair authorization: %w", err)
	}
	agent.repairToken = repairToken
	agent.saveCredentials = store.SaveCredentials
	return agent, nil
}

// Start restores a bound Runner immediately. Without credentials or pairing
// material it remains unbound so Handler can serve /api/pair.
func (a *Agent) Start(ctx context.Context) error {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	a.mu.RLock()
	alreadyBound := a.bound
	a.mu.RUnlock()
	if alreadyBound {
		return a.startRunnerLocked()
	}
	credentials, err := a.store.LoadCredentials()
	if err == nil {
		a.setCredentials(credentials)
		return a.startRunnerLocked()
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load connector credentials: %w", err)
	}
	if a.config.ManagerURL == "" && a.config.EnrollmentID == "" && a.config.EnrollmentSecret == "" {
		return nil
	}
	return a.pairLocked(ctx, pairRequest{
		ManagerURL: a.config.ManagerURL, EnrollmentID: a.config.EnrollmentID,
		Secret: a.config.EnrollmentSecret, AttemptID: a.config.AttemptID,
		Name: a.config.Name, Platform: a.config.Platform, Arch: a.config.Arch,
	})
}

func (a *Agent) pairLocked(ctx context.Context, material pairRequest) error {
	if material.ManagerURL == "" || material.EnrollmentID == "" || material.Secret == "" {
		return a.setPairingError(material.Secret, fmt.Errorf("manager URL, enrollment ID and enrollment secret are required"))
	}
	managerURL, err := normalizeManagerURL(material.ManagerURL)
	if err != nil {
		return a.setPairingError(material.Secret, err)
	}
	name := material.Name
	if name == "" {
		name, err = os.Hostname()
		if err != nil || name == "" {
			name = "yunqiao-connector"
		}
	}
	platform := material.Platform
	if platform == "" {
		platform = runtime.GOOS
	}
	arch := material.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	attemptID, err := a.store.PrepareAttempt(material.AttemptID)
	if err != nil {
		return a.setPairingError(material.Secret, err)
	}
	response, err := a.exchanger.Exchange(ctx, ExchangeParams{
		ManagerURL: managerURL, EnrollmentID: material.EnrollmentID,
		EnrollmentSecret: material.Secret, AttemptID: attemptID,
		Device: protocol.DeviceMetadata{Name: name, Platform: platform, Arch: arch},
	})
	if err != nil {
		return a.setPairingError(material.Secret, err)
	}
	credentials := CredentialsFromExchange(response, managerURL)
	if err := a.saveCredentials(credentials); err != nil {
		return a.setPairingError(material.Secret, fmt.Errorf("save connector credentials: %w", err))
	}
	a.setCredentials(credentials)
	if err := a.startRunnerLocked(); err != nil {
		return a.setPairingError(material.Secret, err)
	}
	return nil
}

func (a *Agent) setPairingError(secret string, err error) error {
	a.mu.Lock()
	a.lastError = redactText(err.Error(), a.credentials, secret)
	a.mu.Unlock()
	return err
}

func (a *Agent) setCredentials(credentials Credentials) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.credentials = credentials
	a.bound = true
	a.lastError = ""
}

func (a *Agent) startRunnerLocked() error {
	a.mu.RLock()
	existing := a.runner
	credentials := a.credentials
	bound := a.bound
	a.mu.RUnlock()
	if existing != nil || !bound {
		return nil
	}
	runner, err := NewRunner(RunnerConfig{
		DataDir: a.store.dir, Credentials: credentials, AgentVersion: a.version,
		Client: a.config.SyncClient, Applier: a.applier, HTTPClient: a.config.HTTPClient,
		Backoff: a.config.Backoff,
	})
	if err != nil {
		return fmt.Errorf("start synchronization runner: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	a.mu.Lock()
	a.runner = runner
	a.runnerCancel = cancel
	a.runnerDone = done
	a.mu.Unlock()
	go func() {
		defer close(done)
		_ = runner.Run(ctx)
	}()
	return nil
}

func (a *Agent) stopRunnerLocked(ctx context.Context) error {
	a.mu.Lock()
	cancel := a.runnerCancel
	done := a.runnerDone
	a.runner = nil
	a.runnerCancel = nil
	a.runnerDone = nil
	a.mu.Unlock()
	if cancel == nil || done == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("stop synchronization runner: %w", ctx.Err())
	}
}

// Close stops management synchronization and the managed engine without
// changing binding state. It is safe for process shutdown and tests.
func (a *Agent) Close(ctx context.Context) error {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	if err := a.stopRunnerLocked(ctx); err != nil {
		return err
	}
	return a.applier.Stop(ctx)
}

func (a *Agent) rebindLocked(ctx context.Context, material pairRequest) error {
	if err := a.stopRunnerLocked(ctx); err != nil {
		return err
	}
	if err := a.applier.Stop(ctx); err != nil {
		return fmt.Errorf("stop managed applier before rebind: %w", err)
	}
	if _, err := a.store.BackupForRebind(time.Now()); err != nil {
		return err
	}
	a.mu.Lock()
	a.credentials = Credentials{}
	a.bound = false
	a.lastError = ""
	a.mu.Unlock()
	return a.pairLocked(ctx, material)
}

func (a *Agent) unbindLocked(ctx context.Context) error {
	a.mu.RLock()
	bound := a.bound
	a.mu.RUnlock()
	if !bound {
		return fmt.Errorf("connector is not bound")
	}
	if err := a.stopRunnerLocked(ctx); err != nil {
		return err
	}
	if err := a.applier.Stop(ctx); err != nil {
		return fmt.Errorf("stop managed applier before unbind: %w", err)
	}
	// Quarantine identity and last-good state instead of deleting it. The remote
	// manager device is intentionally not revoked by a local unbind operation.
	if _, err := a.store.BackupForRebind(time.Now()); err != nil {
		return err
	}
	a.mu.Lock()
	a.credentials = Credentials{}
	a.bound = false
	a.lastError = ""
	a.mu.Unlock()
	return nil
}

func (a *Agent) repairLocked(ctx context.Context) error {
	a.mu.RLock()
	bound := a.bound
	a.mu.RUnlock()
	if !bound {
		return fmt.Errorf("connector is not bound")
	}
	if err := a.stopRunnerLocked(ctx); err != nil {
		return err
	}
	if err := a.applier.Stop(ctx); err != nil {
		return fmt.Errorf("stop managed applier before repair: %w", err)
	}
	if err := a.startRunnerLocked(); err != nil {
		a.mu.Lock()
		a.lastError = redactText(err.Error(), a.credentials, "")
		a.mu.Unlock()
		return err
	}
	return nil
}

// Handler returns the local pairing, rebind, unbind, health and read-only status API.
func (a *Agent) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setLocalSecurityHeaders(w)
		switch r.URL.Path {
		case "/api/health":
			if !allowLocalMethod(w, r, http.MethodGet) {
				return
			}
			status := a.status()
			writeLocalJSON(w, http.StatusOK, map[string]interface{}{
				"status": "ok", "role": "connector", "frpConnected": status.FRPConnected,
				"frpConnectionState": status.FRPConnectionState, "engineState": status.EngineState,
			})
		case "/api/status":
			if !allowLocalMethod(w, r, http.MethodGet) {
				return
			}
			writeLocalJSON(w, http.StatusOK, a.status())
		case "/api/pair", "/api/rebind":
			if !allowLocalMethod(w, r, http.MethodPost) {
				return
			}
			material, err := decodePairRequest(w, r)
			if err != nil {
				writeLocalAPIError(w, http.StatusBadRequest, "invalid_pair_request", "request body must be one valid pairing object")
				return
			}
			a.startMu.Lock()
			defer a.startMu.Unlock()
			a.mu.RLock()
			bound := a.bound
			a.mu.RUnlock()
			if r.URL.Path == "/api/pair" {
				if bound {
					writeLocalAPIError(w, http.StatusConflict, "already_bound", "connector is already bound; use rebind with new enrollment material")
					return
				}
				err = a.pairLocked(r.Context(), material)
			} else {
				err = a.rebindLocked(r.Context(), material)
			}
			if err != nil {
				writeLocalAPIError(w, http.StatusBadGateway, "pairing_failed", redactText(err.Error(), Credentials{ManagerURL: material.ManagerURL}, material.Secret))
				return
			}
			writeLocalJSON(w, http.StatusOK, a.status())
		case "/api/service/repair", "/api/v1/local/connector/service/repair":
			if !allowLocalMethod(w, r, http.MethodPost) {
				return
			}
			if err := a.authorizeLocalRepair(r); err != nil {
				writeLocalAPIError(w, http.StatusUnauthorized, "local_repair_unauthorized", err.Error())
				return
			}
			a.startMu.Lock()
			defer a.startMu.Unlock()
			if err := a.repairLocked(r.Context()); err != nil {
				writeLocalAPIError(w, http.StatusConflict, "repair_failed", redactText(err.Error(), a.credentials, ""))
				return
			}
			writeLocalJSON(w, http.StatusOK, map[string]interface{}{"repair": "started", "service_state": "running"})
		case "/api/diagnostics/export", "/api/v1/local/connector/diagnostics/export":
			if !allowLocalMethod(w, r, http.MethodGet) {
				return
			}
			if err := a.authorizeLocalRepair(r); err != nil {
				writeLocalAPIError(w, http.StatusUnauthorized, "diagnostics_unauthorized", err.Error())
				return
			}
			content, err := a.diagnosticsExport()
			if err != nil {
				writeLocalAPIError(w, http.StatusInternalServerError, "diagnostics_export_failed", "诊断导出未通过秘密扫描")
				return
			}
			writeDiagnosticsExport(w, content)
		case "/api/unbind":
			if !allowLocalMethod(w, r, http.MethodPost) {
				return
			}
			a.startMu.Lock()
			defer a.startMu.Unlock()
			if err := a.unbindLocked(r.Context()); err != nil {
				writeLocalAPIError(w, http.StatusConflict, "unbind_failed", redactText(err.Error(), a.credentials, ""))
				return
			}
			writeLocalJSON(w, http.StatusOK, a.status())
		default:
		}
	})
}

type pairRequest struct {
	ManagerURL   string
	EnrollmentID string
	Secret       string
	AttemptID    string
	Name         string
	Platform     string
	Arch         string
}

func decodePairRequest(w http.ResponseWriter, r *http.Request) (pairRequest, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var wire struct {
		ManagerURL            string `json:"managerURL"`
		ManagerURLSnake       string `json:"manager_url"`
		EnrollmentID          string `json:"enrollmentID"`
		EnrollmentIDSnake     string `json:"enrollment_id"`
		Secret                string `json:"secret"`
		EnrollmentSecret      string `json:"enrollmentSecret"`
		EnrollmentSecretSnake string `json:"enrollment_secret"`
		AttemptID             string `json:"attemptID"`
		AttemptIDSnake        string `json:"attempt_id"`
		Name                  string `json:"name"`
		Platform              string `json:"platform"`
		Arch                  string `json:"arch"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return pairRequest{}, err
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return pairRequest{}, fmt.Errorf("trailing JSON data")
	}
	material := pairRequest{
		ManagerURL:   firstNonempty(wire.ManagerURL, wire.ManagerURLSnake),
		EnrollmentID: firstNonempty(wire.EnrollmentID, wire.EnrollmentIDSnake),
		Secret:       firstNonempty(wire.Secret, wire.EnrollmentSecret, wire.EnrollmentSecretSnake),
		AttemptID:    firstNonempty(wire.AttemptID, wire.AttemptIDSnake),
		Name:         wire.Name, Platform: wire.Platform, Arch: wire.Arch,
	}
	if wire.ManagerURL != "" && wire.ManagerURLSnake != "" && wire.ManagerURL != wire.ManagerURLSnake {
		return pairRequest{}, fmt.Errorf("conflicting manager URL fields")
	}
	if wire.EnrollmentID != "" && wire.EnrollmentIDSnake != "" && wire.EnrollmentID != wire.EnrollmentIDSnake {
		return pairRequest{}, fmt.Errorf("conflicting enrollment ID fields")
	}
	return material, nil
}

func firstNonempty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (a *Agent) authorizeLocalRepair(r *http.Request) error {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(remoteHost) == nil || !net.ParseIP(remoteHost).IsLoopback() {
		return fmt.Errorf("local repair requires a loopback client")
	}
	host := r.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if !strings.EqualFold(host, "localhost") && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback()) {
		return fmt.Errorf("local repair requires a loopback Host")
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || !strings.EqualFold(parsed.Host, r.Host) {
			return fmt.Errorf("local repair Origin must match the loopback Host")
		}
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "none" && site != "same-origin" {
		return fmt.Errorf("local repair rejects cross-site requests")
	}
	token := r.Header.Get("X-Yunqiao-Local-Token")
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(a.repairToken)) != 1 {
		return fmt.Errorf("local repair token is missing or invalid")
	}
	return nil
}

func allowLocalMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
	return false
}

type localStatus struct {
	Bound                bool           `json:"bound"`
	ManagerURL           string         `json:"managerUrl,omitempty"`
	DeviceID             string         `json:"deviceId,omitempty"`
	RelayInstanceID      string         `json:"relayInstanceId,omitempty"`
	DesiredRevision      uint64         `json:"desiredRevision"`
	ObservedRevision     uint64         `json:"observedRevision"`
	EffectiveHash        string         `json:"effectiveHash,omitempty"`
	LastSyncTime         *time.Time     `json:"lastSyncTime,omitempty"`
	ApplyState           string         `json:"applyState"`
	ManagementConnected  bool           `json:"managementConnected"`
	ManagementState      string         `json:"managementState"`
	ManagementError      string         `json:"managementError,omitempty"`
	LastError            string         `json:"lastError,omitempty"`
	Channels             []LocalChannel `json:"channels"`
	FRPConnected         bool           `json:"frpConnected"`
	FRPConnectionState   string         `json:"frpConnectionState"`
	EngineState          string         `json:"engineState"`
	Version              string         `json:"version"`
	Capabilities         []string       `json:"capabilities"`
	ServiceState         string         `json:"service_state"`
	NetworkPhase         string         `json:"network_phase"`
	PlatformCapabilities []string       `json:"platform_capabilities,omitempty"`
}

func (a *Agent) status() localStatus {
	a.mu.RLock()
	credentials := a.credentials
	bound := a.bound
	lastError := a.lastError
	runner := a.runner
	a.mu.RUnlock()
	managementState := "unbound"
	applyState := "not_started"
	if bound {
		managementState = "offline"
		applyState = "idle"
	}
	// No authenticated frp control-connection evidence is available, so process
	// state cannot promote frpConnectionState beyond unverified.
	status := localStatus{
		Bound: bound, Version: a.version, FRPConnected: false, FRPConnectionState: "unverified", EngineState: "not_started",
		Capabilities: CurrentCapabilities(), ServiceState: "running",
		NetworkPhase: "waiting_network", PlatformCapabilities: CurrentPlatformCapabilities(),
		ManagementState: managementState, ApplyState: applyState, LastError: lastError,
		Channels: []LocalChannel{},
	}
	if bound {
		status.ManagerURL = credentials.ManagerURL
		status.DeviceID = credentials.DeviceID
		status.RelayInstanceID = credentials.RelayInstance.RelayInstanceID
		status.DesiredRevision = credentials.DesiredRevision
		status.ObservedRevision = credentials.ObservedRevision
	}
	if runner != nil {
		syncStatus := runner.Status()
		status.DesiredRevision = syncStatus.DesiredRevision
		if status.DesiredRevision == 0 && bound {
			status.DesiredRevision = credentials.DesiredRevision
		}
		status.ObservedRevision = syncStatus.ObservedRevision
		status.EffectiveHash = syncStatus.EffectiveHash
		status.LastSyncTime = syncStatus.LastSyncTime
		status.ApplyState = syncStatus.ApplyState
		status.ManagementConnected = syncStatus.ManagementConnected
		status.ManagementState = syncStatus.ManagementState
		status.ManagementError = syncStatus.ManagementError
		if syncStatus.LastError != "" {
			status.LastError = syncStatus.LastError
		}
		status.Channels = syncStatus.Channels
		if status.Channels == nil {
			status.Channels = []LocalChannel{}
		}
		status.EngineState = syncStatus.EngineState
		status.NetworkPhase = syncStatus.NetworkPhase
		status.PlatformCapabilities = syncStatus.PlatformCapabilities
	}
	return status
}

func writeLocalError(w http.ResponseWriter, status int, code string) {
	writeLocalAPIError(w, status, code, http.StatusText(status))
}

func writeLocalAPIError(w http.ResponseWriter, status int, code, message string) {
	writeLocalJSON(w, status, protocol.ErrorBody{Error: protocol.APIError{Code: code, Message: message}})
}

func writeLocalJSON(w http.ResponseWriter, status int, value interface{}) {
	encoded, err := json.Marshal(value)
	if err != nil {
		encoded = []byte(`{"error":{"code":"internal_error","message":"internal connector error"}}`)
		status = http.StatusInternalServerError
	}
	encoded = append(encoded, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func setLocalSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}
