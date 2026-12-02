package connector

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"yunqiao/internal/endpoint"
	"yunqiao/internal/syncmodel"
)

const maxCompletedDiagnostics = 1024

// BackoffConfig bounds exponential retry delays. Each delay is sampled from
// zero to the current cap (full jitter), then the cap doubles up to Max.
type BackoffConfig struct {
	Initial time.Duration
	Max     time.Duration
}

// RunnerConfig contains the local state-machine dependencies and deterministic
// test hooks. Production only needs DataDir, Credentials, AgentVersion and Applier.
type RunnerConfig struct {
	DataDir        string
	Credentials    Credentials
	AgentVersion   string
	Client         SyncTransport
	Applier        Applier
	HTTPClient     *http.Client
	Backoff        BackoffConfig
	Sleep          func(context.Context, time.Duration) error
	RandFloat64    func() float64
	Now            func() time.Time
	MaxWaitSeconds int
	ApplyTimeout   time.Duration
}

// LocalChannel is a secret-free, read-only projection of the last good config.
type LocalChannel struct {
	ChannelID      string `json:"channelId"`
	Name           string `json:"name"`
	Type           string `json:"type"`
	LocalIP        string `json:"localIP"`
	LocalPort      int    `json:"localPort"`
	PublicURL      string `json:"publicUrl"`
	CustomDomain   string `json:"customDomain"`
	Enabled        bool   `json:"enabled"`
	InternalState  string `json:"internalState"`
	ExternalAccess string `json:"externalAccess"`
}

// RunnerStatus separates manager connectivity, configuration and engine state.
type RunnerStatus struct {
	AgentBootID          string         `json:"agentBootId"`
	ReportSeq            uint64         `json:"reportSeq"`
	ManagementConnected  bool           `json:"managementConnected"`
	ManagementState      string         `json:"managementState"`
	ManagementError      string         `json:"managementError,omitempty"`
	DesiredRevision      uint64         `json:"desiredRevision"`
	ObservedRevision     uint64         `json:"observedRevision"`
	EffectiveHash        string         `json:"effectiveHash,omitempty"`
	ApplyState           string         `json:"applyState"`
	EngineState          string         `json:"engineState"`
	FrpcBootID           string         `json:"frpcBootId,omitempty"`
	AgentVersion         string         `json:"agentVersion"`
	Capabilities         []string       `json:"capabilities,omitempty"`
	ServiceState         string         `json:"service_state"`
	NetworkPhase         string         `json:"network_phase"`
	PlatformCapabilities []string       `json:"platform_capabilities,omitempty"`
	LastError            string         `json:"lastError,omitempty"`
	LastSyncTime         *time.Time     `json:"lastSyncTime,omitempty"`
	Channels             []LocalChannel `json:"channels"`
}

// Runner owns a single device's synchronization loop and durable state writes.
type Runner struct {
	store        *Store
	credentials  Credentials
	agentVersion string
	client       SyncTransport
	applier      Applier
	backoff      BackoffConfig
	sleep        func(context.Context, time.Duration) error
	random       func() float64
	now          func() time.Time
	maxWait      int
	applyTimeout time.Duration
	dialContext  func(context.Context, string, string) (net.Conn, error)

	mu                   sync.RWMutex
	state                SyncState
	managementConnected  bool
	managementState      string
	managementError      string
	frpcBootID           string
	engineState          string
	networkPhase         string
	networkWake          chan struct{}
	customSleep          bool
	channels             []LocalChannel
	completedDiagnostics map[string]struct{}
}

// NewRunner restores durable cursors, creates a fresh process boot ID and loads
// only a hash-valid last good configuration.
func NewRunner(config RunnerConfig) (*Runner, error) {
	if err := config.Credentials.Validate(); err != nil {
		return nil, fmt.Errorf("validate runner credentials: %w", err)
	}
	store, err := NewStore(config.DataDir)
	if err != nil {
		return nil, err
	}
	client := config.Client
	if client == nil {
		client, err = NewSyncClient(config.Credentials, config.HTTPClient)
		if err != nil {
			return nil, err
		}
	}
	applier := config.Applier
	if applier == nil {
		applier = unavailableApplier{}
	}
	backoff := config.Backoff
	if backoff.Initial <= 0 {
		backoff.Initial = 250 * time.Millisecond
	}
	if backoff.Max <= 0 {
		backoff.Max = 30 * time.Second
	}
	if backoff.Max < backoff.Initial {
		backoff.Max = backoff.Initial
	}
	sleep := config.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	random := config.RandFloat64
	if random == nil {
		random = rand.Float64
	}
	now := config.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	maxWait := config.MaxWaitSeconds
	if maxWait <= 0 {
		maxWait = 30
	}
	applyTimeout := config.ApplyTimeout
	if applyTimeout <= 0 {
		applyTimeout = 60 * time.Second
	}
	runner := &Runner{
		store: store, credentials: config.Credentials, agentVersion: config.AgentVersion,
		client: client, applier: applier, backoff: backoff, sleep: sleep, random: random,
		now: now, maxWait: maxWait, applyTimeout: applyTimeout,
		managementState: "offline", engineState: "not_started", networkPhase: "waiting_network",
		networkWake: make(chan struct{}, 1), customSleep: config.Sleep != nil,
		completedDiagnostics: make(map[string]struct{}),
		dialContext:          (&net.Dialer{}).DialContext,
	}
	if runner.agentVersion == "" {
		runner.agentVersion = "dev"
	}
	state, err := store.LoadSyncState()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		state = SyncState{}
	}
	bootID, err := randomHex(32)
	if err != nil {
		return nil, fmt.Errorf("generate agent boot ID: %w", err)
	}
	state.AgentBootID = bootID
	if state.ApplyState == "" {
		state.ApplyState = "idle"
	}
	runner.state = state
	if state.NetworkPhase != "" {
		runner.networkPhase = state.NetworkPhase
	}
	if state.Revoked {
		runner.engineState = "stopped"
	}
	for _, taskID := range state.CompletedDiagnostics {
		runner.completedDiagnostics[taskID] = struct{}{}
	}
	envelope, err := store.LoadLastGoodConfig()
	if err == nil {
		if envelope.DeviceID != config.Credentials.DeviceID {
			return nil, fmt.Errorf("last good configuration belongs to a different device")
		}
		// The cache is written after a real apply and before the cursor. It is the
		// recovery source if a process exits between those two atomic writes.
		runner.state.CurrentRevision = envelope.Revision
		runner.state.EffectiveHash = envelope.ConfigHash
		runner.channels = channelsFromEnvelope(envelope, runner.state.ApplyState)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := store.SaveSyncState(runner.state); err != nil {
		return nil, fmt.Errorf("persist new agent boot: %w", err)
	}
	return runner, nil
}

// Status returns a point-in-time, secret-free local API projection.
func (r *Runner) Status() RunnerStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	lastSync := r.state.LastSyncTime
	if lastSync != nil {
		copy := *lastSync
		lastSync = &copy
	}
	return RunnerStatus{
		AgentBootID: r.state.AgentBootID, ReportSeq: r.state.ReportSeq,
		ManagementConnected: r.managementConnected, ManagementState: r.managementState,
		ManagementError: r.managementError, DesiredRevision: r.state.AttemptRevision,
		ObservedRevision: r.state.CurrentRevision, EffectiveHash: r.state.EffectiveHash,
		ApplyState: r.state.ApplyState, EngineState: r.engineState, FrpcBootID: r.frpcBootID,
		AgentVersion: r.agentVersion, Capabilities: CurrentCapabilities(), ServiceState: "running",
		NetworkPhase: r.networkPhase, PlatformCapabilities: CurrentPlatformCapabilities(),
		LastError: r.state.LastError, LastSyncTime: lastSync,
		Channels: append([]LocalChannel(nil), r.channels...),
	}
}

// Run maintains the management session until cancellation. A management outage
// never stops the Applier and never alters the last good configuration.
func (r *Runner) Run(ctx context.Context) error {
	if r.state.Revoked || r.networkPhase == "revoked" {
		return nil
	}
	// A process restart must restore the cached last-good frpc configuration
	// before waiting for a newer manager revision. Persisted observed_healthy
	// alone is not evidence that the new process is actually running.
	if envelope, err := r.store.LoadLastGoodConfig(); err == nil {
		if err := r.processEnvelope(ctx, envelope); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return r.failRun(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return r.failRun(err)
	}
	backoff := newFullJitterBackoff(r.backoff, r.random)
	for {
		if ctx.Err() != nil {
			return nil
		}
		snapshot := r.Status()
		poll, err := r.client.LongPoll(ctx, LongPollRequest{
			AgentVersion: r.agentVersion, AgentBootID: snapshot.AgentBootID,
			ObservedRevision: snapshot.ObservedRevision, EffectiveHash: snapshot.EffectiveHash,
			MaxWaitSeconds: r.maxWait, Capabilities: CurrentCapabilities(), ServiceState: "running",
			PlatformCapabilities: CurrentPlatformCapabilities(), NetworkPhase: snapshot.NetworkPhase,
		})
		if err != nil {
			if ctx.Err() != nil {
				r.setManagement(false, nil)
				return nil
			}
			r.setManagement(false, err)
			var httpError *SyncHTTPError
			if errors.As(err, &httpError) && httpError.Status == http.StatusUnauthorized && httpError.Code == "device_unauthorized" {
				if revokeErr := r.markRevoked(ctx); revokeErr != nil {
					return revokeErr
				}
				return nil
			}
			r.markNetworkDisconnected()
			if err := r.waitRetry(ctx, backoff.next()); err != nil {
				return nil
			}
			continue
		}
		backoff.reset()
		r.setManagement(true, nil)
		r.setNetworkPhase("connected")
		if err := r.markManagerContact(); err != nil {
			return r.failRun(err)
		}
		if poll.Envelope != nil {
			if err := r.processEnvelope(ctx, *poll.Envelope); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return r.failRun(err)
			}
		}
		for _, task := range poll.DiagnosticTasks {
			if err := r.processDiagnostic(ctx, task); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return r.failRun(err)
			}
		}
	}
}

func (r *Runner) failRun(err error) error {
	r.setManagement(false, err)
	return fmt.Errorf("connector synchronization stopped safely: %w", err)
}

func (r *Runner) markManagerContact() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	r.state.LastSyncTime = &now
	return r.store.SaveSyncState(r.state)
}

func (r *Runner) setManagement(connected bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.managementConnected = connected
	if connected {
		r.managementState = "online"
		r.managementError = ""
		return
	}
	r.managementState = "offline"
	if err != nil {
		r.managementError = r.redactError(err, "")
	}
}

func (r *Runner) setNetworkPhase(phase string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.networkPhase = phase
	r.state.NetworkPhase = phase
	if phase == "revoked" {
		r.state.Revoked = true
	}
}

func (r *Runner) markNetworkDisconnected() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.networkPhase != "waiting_network" {
		r.networkPhase = "reconnecting"
		r.state.NetworkPhase = "reconnecting"
	}
}

func (r *Runner) markRevoked(ctx context.Context) error {
	r.mu.Lock()
	r.networkPhase = "revoked"
	r.engineState = "stopped"
	r.state.NetworkPhase = "revoked"
	r.state.Revoked = true
	r.state.LastError = "manager revoked or rejected this device identity"
	err := r.store.SaveSyncState(r.state)
	r.mu.Unlock()
	if err != nil {
		return fmt.Errorf("persist revoked connector state: %w", err)
	}
	if err := r.applier.Stop(ctx); err != nil {
		return fmt.Errorf("stop frpc after manager revocation: %w", err)
	}
	return nil
}

// NotifyNetworkChange wakes one ordinary retry wait without creating a second Runner.
func (r *Runner) NotifyNetworkChange() {
	select {
	case r.networkWake <- struct{}{}:
	default:
	}
}

func (r *Runner) waitRetry(ctx context.Context, delay time.Duration) error {
	if r.customSleep {
		return r.sleep(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-r.networkWake:
		return nil
	case <-timer.C:
		return nil
	}
}

func (r *Runner) ensureAttempt(envelope syncmodel.ConfigEnvelope) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.AttemptID != "" && r.state.AttemptDeviceID == envelope.DeviceID && r.state.AttemptRevision == envelope.Revision {
		return r.state.AttemptID, nil
	}
	attemptID, err := randomHex(32)
	if err != nil {
		return "", fmt.Errorf("generate apply attempt ID: %w", err)
	}
	r.state.AttemptID = attemptID
	r.state.AttemptDeviceID = envelope.DeviceID
	r.state.AttemptRevision = envelope.Revision
	r.state.ApplyState = "desired"
	if err := r.store.SaveSyncState(r.state); err != nil {
		return "", fmt.Errorf("persist apply attempt: %w", err)
	}
	return attemptID, nil
}

func (r *Runner) allocateReportSeq() (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.ReportSeq++
	if err := r.store.SaveSyncState(r.state); err != nil {
		return 0, fmt.Errorf("persist report sequence: %w", err)
	}
	return r.state.ReportSeq, nil
}

func (r *Runner) processEnvelope(ctx context.Context, envelope syncmodel.ConfigEnvelope) error {
	attemptID, err := r.ensureAttempt(envelope)
	if err != nil {
		return err
	}
	if err := envelope.ValidateHash(); err != nil {
		return r.finishRejectedEnvelope(ctx, envelope, attemptID, "verify_failed", "verify_failed", err)
	}
	if envelope.DeviceID != r.credentials.DeviceID || envelope.DataPlane.RelayInstanceID != r.credentials.RelayInstance.RelayInstanceID {
		return r.finishRejectedEnvelope(ctx, envelope, attemptID, "verify_failed", "identity_mismatch", fmt.Errorf("envelope identity does not match connector credentials"))
	}
	if !syncmodel.AgentCompatible(r.agentVersion, envelope.MinAgentVersion) {
		return r.finishRejectedEnvelope(ctx, envelope, attemptID, "blocked_incompatible_agent", "blocked_incompatible_agent", fmt.Errorf("agent upgrade is required for this configuration"))
	}
	r.mu.RLock()
	currentRevision := r.state.CurrentRevision
	r.mu.RUnlock()
	if envelope.Revision < currentRevision {
		return r.finishRejectedEnvelope(ctx, envelope, attemptID, "verify_failed", "stale_revision", fmt.Errorf("ignored a configuration older than the effective revision"))
	}
	reportSeq, err := r.allocateReportSeq()
	if err != nil {
		return err
	}
	applyCtx, cancel := context.WithTimeout(ctx, r.applyTimeout)
	outcome, applyErr := r.applier.Apply(applyCtx, envelope, ApplyOptions{
		DataDir: r.store.dir, AgentBootID: r.Status().AgentBootID,
		AttemptID: attemptID, ReportSeq: reportSeq,
	})
	cancel()
	return r.finishApply(ctx, envelope, attemptID, reportSeq, outcome, applyErr)
}

func (r *Runner) finishRejectedEnvelope(ctx context.Context, envelope syncmodel.ConfigEnvelope, attemptID, state, code string, cause error) error {
	reportSeq, err := r.allocateReportSeq()
	if err != nil {
		return err
	}
	r.mu.RLock()
	outcome := ApplyOutcome{
		FrpcBootID: r.frpcBootID, EffectiveHash: r.state.EffectiveHash, ApplyState: state,
	}
	r.mu.RUnlock()
	return r.finishApplyWithError(ctx, envelope, attemptID, reportSeq, outcome, state, code, cause)
}

func (r *Runner) finishApply(ctx context.Context, envelope syncmodel.ConfigEnvelope, attemptID string, reportSeq uint64, outcome ApplyOutcome, applyErr error) error {
	state := outcome.ApplyState
	code := ""
	if applyErr == nil && state == "" {
		applyErr = fmt.Errorf("applier returned an empty apply state")
		state = "apply_failed"
		code = "invalid_apply_outcome"
	}
	if applyErr != nil {
		state = "apply_failed"
		code = "apply_failed"
	}
	if applyErr == nil && effectiveApplyState(state) {
		if outcome.EffectiveHash == "" || outcome.EffectiveHash != envelope.ConfigHash {
			applyErr = fmt.Errorf("applier returned an effective hash that does not match the actual candidate")
			state = "apply_failed"
			code = "invalid_apply_outcome"
		}
	}
	return r.finishApplyWithError(ctx, envelope, attemptID, reportSeq, outcome, state, code, applyErr)
}

func (r *Runner) finishApplyWithError(ctx context.Context, envelope syncmodel.ConfigEnvelope, attemptID string, reportSeq uint64, outcome ApplyOutcome, state, code string, applyErr error) error {
	success := applyErr == nil && effectiveApplyState(state)
	r.mu.Lock()
	if outcome.FrpcBootID != "" {
		r.frpcBootID = outcome.FrpcBootID
		r.engineState = "running"
	}
	r.state.ApplyState = state
	now := r.now().UTC()
	r.state.LastSyncTime = &now
	if success {
		if err := r.store.SaveLastGoodConfig(envelope); err != nil {
			r.mu.Unlock()
			return fmt.Errorf("persist applied last good configuration: %w", err)
		}
		r.state.CurrentRevision = envelope.Revision
		r.state.EffectiveHash = outcome.EffectiveHash
		r.state.LastError = ""
		r.channels = channelsFromEnvelope(envelope, state)
	} else {
		if outcome.EffectiveHash != "" {
			r.state.EffectiveHash = outcome.EffectiveHash
		}
		if applyErr != nil {
			r.state.LastError = r.redactError(applyErr, envelope.DataPlane.Token)
		} else {
			r.state.LastError = ""
		}
	}
	if code == "" && !success {
		code = state
	}
	if r.state.LastError == "" && applyErr != nil {
		r.state.LastError = "configuration application failed"
	}
	if err := r.store.SaveSyncState(r.state); err != nil {
		r.mu.Unlock()
		return fmt.Errorf("persist observed apply state: %w", err)
	}
	report := syncmodel.ApplyReport{
		DeviceID: r.credentials.DeviceID, DesiredRevision: envelope.Revision,
		ObservedRevision: r.state.CurrentRevision, EffectiveHash: r.state.EffectiveHash,
		AttemptID: attemptID, ReportSeq: reportSeq, AgentBootID: r.state.AgentBootID,
		FrpcBootID: r.frpcBootID, ApplyState: state, LastErrorCode: code,
		LastError: r.state.LastError, AgentVersion: r.agentVersion,
		Capabilities: CurrentCapabilities(), ServiceState: "running",
		PlatformCapabilities: CurrentPlatformCapabilities(), NetworkPhase: r.networkPhase,
		ReportedAt: now, LocalChecks: sanitizeChecks(outcome.LocalChecks, r.credentials, envelope.DataPlane.Token),
	}
	r.mu.Unlock()
	return r.sendReport(ctx, report)
}

func effectiveApplyState(state string) bool {
	switch state {
	case "applied", "observed_healthy", "rolled_back":
		return true
	default:
		return false
	}
}

func (r *Runner) sendReport(ctx context.Context, report syncmodel.ApplyReport) error {
	backoff := newFullJitterBackoff(r.backoff, r.random)
	for {
		err := r.client.Report(ctx, report)
		if err == nil {
			r.setManagement(true, nil)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.setManagement(false, err)
		if err := r.sleep(ctx, backoff.next()); err != nil {
			return err
		}
	}
}

func (r *Runner) processDiagnostic(ctx context.Context, task syncmodel.DiagnosticTask) error {
	if !validCredentialText(task.TaskID, 1, 128) || task.DeviceID != r.credentials.DeviceID {
		return nil
	}
	r.mu.RLock()
	_, completed := r.completedDiagnostics[task.TaskID]
	r.mu.RUnlock()
	if completed {
		return nil
	}
	timeout := time.Duration(task.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if timeout > 2*time.Minute {
		timeout = 2 * time.Minute
	}
	taskCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	observer := "agent:" + r.credentials.DeviceID
	checks := make([]syncmodel.Check, 0, 2)
	check := syncmodel.Check{
		Stage: 1, Observer: observer, Source: "local_service_tcp",
		ObservedAt: r.now().UTC(), Status: "unverified",
		ErrorCode: "channel_not_found", NextAction: "publish the channel configuration before diagnosing it",
	}
	r.mu.RLock()
	channels := append([]LocalChannel(nil), r.channels...)
	r.mu.RUnlock()
	envelope, err := r.store.LoadLastGoodConfig()
	if err == nil {
		for _, tunnel := range envelope.Tunnels {
			if tunnel.ChannelID != task.ChannelID || !tunnel.Enabled {
				continue
			}
			started := time.Now()
			address := net.JoinHostPort(tunnel.LocalIP, strconv.Itoa(tunnel.LocalPort))
			connection, dialErr := r.dialContext(taskCtx, "tcp", address)
			check.ErrorCode = ""
			check.NextAction = ""
			check.Evidence = map[string]string{
				"channel_id": tunnel.ChannelID, "duration_ms": strconv.FormatInt(time.Since(started).Milliseconds(), 10),
			}
			if dialErr != nil {
				check.Status = "fail"
				check.ErrorCode = "tcp_connect_failed"
				check.NextAction = "verify the local service listener and local firewall"
			} else {
				check.Status = "pass"
				_ = connection.Close()
			}
			break
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		check.Status = "unverified"
		check.ErrorCode = "last_good_config_unavailable"
	}
	checks = append(checks, check)
	if len(channels) == 0 && task.ChannelID != "" {
		checks[0].Evidence = map[string]string{"channel_id": task.ChannelID}
	}
	if diagnostics, ok := r.applier.(FrpcAdminDiagnostics); ok {
		adminChecks, adminErr := diagnostics.ObserveFrpcAdmin(taskCtx, task)
		if adminErr != nil {
			checks = append(checks, syncmodel.Check{
				Stage: 2, Observer: observer, Source: "frpc_admin", ObservedAt: r.now().UTC(),
				Status: "fail", ErrorCode: "frpc_admin_observation_failed",
				Evidence:   map[string]string{"error": r.redactError(adminErr, envelope.DataPlane.Token)},
				NextAction: "inspect the managed frpc process and loopback Admin listener",
			})
		} else {
			for _, adminCheck := range adminChecks {
				if adminCheck.Stage == 0 {
					adminCheck.Stage = 2
				}
				if adminCheck.Observer == "" {
					adminCheck.Observer = observer
				}
				if adminCheck.Source == "" {
					adminCheck.Source = "frpc_admin"
				}
				if adminCheck.ObservedAt.IsZero() {
					adminCheck.ObservedAt = r.now().UTC()
				}
				if adminCheck.Status == "" {
					adminCheck.Status = "unverified"
				}
				checks = append(checks, adminCheck)
			}
		}
	} else {
		checks = append(checks, syncmodel.Check{
			Stage: 2, Observer: observer, Source: "frpc_admin", ObservedAt: r.now().UTC(),
			Status: "unverified", ErrorCode: "frpc_admin_unavailable",
			NextAction: "integrate the frpc Admin observer to obtain real engine evidence",
		})
	}
	result := syncmodel.DiagnosticResult{
		TaskID: task.TaskID, ChannelID: task.ChannelID,
		Checks: sanitizeChecks(checks, r.credentials, envelope.DataPlane.Token),
		Late:   !task.LeaseExpiresAt.IsZero() && r.now().After(task.LeaseExpiresAt),
	}
	if err := r.sendDiagnosticResult(ctx, result); err != nil {
		return err
	}
	r.mu.Lock()
	if _, exists := r.completedDiagnostics[task.TaskID]; !exists {
		r.completedDiagnostics[task.TaskID] = struct{}{}
		r.state.CompletedDiagnostics = append(r.state.CompletedDiagnostics, task.TaskID)
		if len(r.state.CompletedDiagnostics) > maxCompletedDiagnostics {
			removed := r.state.CompletedDiagnostics[0]
			r.state.CompletedDiagnostics = append([]string(nil), r.state.CompletedDiagnostics[1:]...)
			delete(r.completedDiagnostics, removed)
		}
	}
	err = r.store.SaveSyncState(r.state)
	r.mu.Unlock()
	if err != nil {
		return fmt.Errorf("persist diagnostic deduplication: %w", err)
	}
	return nil
}

func (r *Runner) sendDiagnosticResult(ctx context.Context, result syncmodel.DiagnosticResult) error {
	backoff := newFullJitterBackoff(r.backoff, r.random)
	for {
		err := r.client.SendDiagnosticResult(ctx, result)
		if err == nil {
			r.setManagement(true, nil)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.setManagement(false, err)
		if err := r.sleep(ctx, backoff.next()); err != nil {
			return err
		}
	}
}

func channelsFromEnvelope(envelope syncmodel.ConfigEnvelope, state string) []LocalChannel {
	channels := make([]LocalChannel, 0, len(envelope.Tunnels))
	for _, tunnel := range envelope.Tunnels {
		entry, err := endpoint.ParseCustomDomain(tunnel.CustomDomain)
		publicURL := ""
		if err == nil {
			port := entry.Port
			if port == 0 {
				port = envelope.VhostHTTPPort
			}
			publicURL = "http://" + net.JoinHostPort(entry.Host, strconv.Itoa(port))
		}
		channels = append(channels, LocalChannel{
			ChannelID: tunnel.ChannelID, Name: tunnel.Name, Type: tunnel.Type,
			LocalIP: tunnel.LocalIP, LocalPort: tunnel.LocalPort, PublicURL: publicURL,
			CustomDomain: tunnel.CustomDomain, Enabled: tunnel.Enabled,
			InternalState: state, ExternalAccess: "unverified",
		})
	}
	return channels
}

func sanitizeChecks(checks []syncmodel.Check, credentials Credentials, dataToken string) []syncmodel.Check {
	result := make([]syncmodel.Check, len(checks))
	for index, check := range checks {
		result[index] = check
		if check.Evidence != nil {
			result[index].Evidence = make(map[string]string, len(check.Evidence))
			for key, value := range check.Evidence {
				lower := strings.ToLower(key)
				if strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") {
					continue
				}
				result[index].Evidence[key] = redactText(value, credentials, dataToken)
			}
		}
		result[index].ErrorCode = redactText(result[index].ErrorCode, credentials, dataToken)
		result[index].NextAction = redactText(result[index].NextAction, credentials, dataToken)
	}
	return result
}

func (r *Runner) redactError(err error, dataToken string) string {
	if err == nil {
		return ""
	}
	const maximum = 2048
	value := redactText(err.Error(), r.credentials, dataToken)
	if len(value) > maximum {
		value = value[:maximum] + "..."
	}
	return value
}

func redactText(value string, credentials Credentials, dataToken string) string {
	if credentials.ManagerURL != "" {
		value = strings.ReplaceAll(value, credentials.ManagerURL, "[manager-url]")
	}
	for _, secret := range []string{credentials.ControlToken, credentials.DataToken, dataToken} {
		if secret != "" {
			value = strings.ReplaceAll(value, secret, "[redacted]")
		}
	}
	return value
}

type fullJitterBackoff struct {
	initial time.Duration
	maximum time.Duration
	current time.Duration
	random  func() float64
}

func newFullJitterBackoff(config BackoffConfig, random func() float64) *fullJitterBackoff {
	return &fullJitterBackoff{initial: config.Initial, maximum: config.Max, current: config.Initial, random: random}
}

func (b *fullJitterBackoff) next() time.Duration {
	capDelay := b.current
	fraction := b.random()
	if fraction < 0 {
		fraction = 0
	}
	if fraction > 1 {
		fraction = 1
	}
	delay := time.Duration(float64(capDelay) * fraction)
	b.current *= 2
	if b.current > b.maximum || b.current < capDelay {
		b.current = b.maximum
	}
	return delay
}

func (b *fullJitterBackoff) reset() { b.current = b.initial }

func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
