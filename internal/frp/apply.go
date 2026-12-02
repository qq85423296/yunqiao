package frp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	ApplyObservedHealthy = "observed_healthy"
	ApplyFailed          = "apply_failed"
	ApplyRolledBack      = "rolled_back"
	ApplyRollbackFailed  = "rollback_failed"
)

var ErrUnsupportedProxyUpdate = errors.New("official frp v0.72.0 cannot safely reload a same-name proxy local target change")

// ApplierConfig owns one connector's managed files and one frpc process.
type ApplierConfig struct {
	FRPCBinary     string
	WorkDir        string
	VerifyTimeout  time.Duration
	StartupTimeout time.Duration
	HealthTimeout  time.Duration
	StopTimeout    time.Duration
	Runner         ClientRunner
}

// ApplyResult distinguishes actual observed health from file/reload success.
type ApplyResult struct {
	State         string        `json:"state"`
	Mode          string        `json:"mode"`
	Revision      uint64        `json:"revision"`
	ConfigHash    string        `json:"config_hash"`
	EffectiveHash string        `json:"effective_hash"`
	Proxies       []ProxyStatus `json:"proxies,omitempty"`
	RolledBackTo  string        `json:"rolled_back_to,omitempty"`
}

// ApplyError reports rollback truth without exposing secrets or complete TOML.
type ApplyError struct {
	Stage    string
	Rollback error
	Err      error
}

func (e *ApplyError) Error() string {
	if e.Rollback != nil {
		return fmt.Sprintf("frpc %s failed: %v; rollback failed: %v", e.Stage, e.Err, e.Rollback)
	}
	return fmt.Sprintf("frpc %s failed: %v", e.Stage, e.Err)
}
func (e *ApplyError) Unwrap() error { return e.Err }

type goodSnapshot struct {
	TOML            []byte            `json:"toml"`
	SecretJSON      []byte            `json:"secret_json"`
	GlobalHash      string            `json:"global_hash"`
	ProxyHash       string            `json:"proxy_hash"`
	ConfigHash      string            `json:"config_hash"`
	Revision        uint64            `json:"revision"`
	DeviceID        string            `json:"device_id"`
	RelayInstanceID string            `json:"relay_instance_id"`
	RevocationEpoch uint64            `json:"revocation_epoch"`
	ProxyNames      []string          `json:"proxy_names"`
	LocalTargets    map[string]string `json:"local_targets,omitempty"`
	Admin           AdminConfig       `json:"admin"`
}

// Applier serializes a single device's verify, atomic write, reload/restart and rollback.
type Applier struct {
	config  ApplierConfig
	runner  ClientRunner
	mu      sync.Mutex
	workDir string
}

func NewApplier(config ApplierConfig) (*Applier, error) {
	if err := validateAbsolutePath(config.FRPCBinary, "frpc binary"); err != nil {
		return nil, err
	}
	if filepath.Base(config.FRPCBinary) != "frpc" {
		return nil, fmt.Errorf("Applier requires official frpc")
	}
	if err := validateAbsolutePath(config.WorkDir, "frpc work directory"); err != nil {
		return nil, err
	}
	if config.VerifyTimeout == 0 {
		config.VerifyTimeout = 5 * time.Second
	}
	if config.StartupTimeout == 0 {
		config.StartupTimeout = 8 * time.Second
	}
	if config.HealthTimeout == 0 {
		config.HealthTimeout = 8 * time.Second
	}
	if config.StopTimeout == 0 {
		config.StopTimeout = 5 * time.Second
	}
	if config.VerifyTimeout < 0 || config.StartupTimeout < 0 || config.HealthTimeout < 0 || config.StopTimeout < 0 {
		return nil, fmt.Errorf("invalid Applier timeouts")
	}
	workDir, err := preparePrivateDirectory(config.WorkDir)
	if err != nil {
		return nil, err
	}
	if _, err := VerifyBinary(context.Background(), config.FRPCBinary, config.VerifyTimeout); err != nil {
		return nil, err
	}
	runner := config.Runner
	if runner == nil {
		runner = NewOfficialClientRunner()
	}
	return &Applier{config: config, runner: runner, workDir: workDir}, nil
}

// Apply verifies before touching live files and restores the last observed-good
// snapshot on reload, restart, or health failure.
func (a *Applier) Apply(ctx context.Context, candidate FRPCCandidate) (ApplyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rendered, err := RenderFRPC(candidate)
	if err != nil {
		return ApplyResult{State: ApplyFailed}, err
	}
	secrets, err := decodeSecrets(rendered.SecretJSON)
	if err != nil {
		return ApplyResult{State: ApplyFailed}, err
	}
	candidatePath := filepath.Join(a.workDir, "frpc.candidate.toml")
	if err := writeFileAtomic(candidatePath, rendered.TOML, 0600); err != nil {
		return ApplyResult{State: ApplyFailed}, err
	}
	defer os.Remove(candidatePath)
	if err := verifyConfig(ctx, a.config.FRPCBinary, candidatePath, secrets, a.config.VerifyTimeout); err != nil {
		return ApplyResult{State: "verify_failed", ConfigHash: rendered.ConfigHash, Revision: candidate.Revision}, err
	}
	good, err := a.readGood()
	if err != nil {
		return ApplyResult{State: ApplyFailed}, err
	}
	previousTOML, previousTOMLErr := os.ReadFile(a.liveConfigPath())
	previousSecret, previousSecretErr := os.ReadFile(a.liveSecretPath())
	wasRunning := a.runner.Running()
	mode := "restart"
	if good != nil && good.GlobalHash == rendered.GlobalHash && wasRunning {
		mode = "reload"
	}
	if good != nil && (good.DeviceID != candidate.DeviceID || good.RelayInstanceID != candidate.RelayInstanceID) {
		return ApplyResult{State: ApplyFailed}, ErrIdentityChanged
	}
	if mode == "reload" && good != nil {
		if _, changed := withoutChangedLocalTargets(candidate, good.LocalTargets); changed {
			// Official frp can report HTTP 200 while retaining the old backend for
			// a same-name local target edit. Use a real process restart instead of
			// falsely claiming that reload switched the backend.
			mode = "restart"
		}
	}
	if err := a.writeLive(rendered); err != nil {
		writeErr := err
		var restoreErr error
		if good != nil {
			restoreErr = a.writeLive(RenderedConfig{TOML: good.TOML, SecretJSON: good.SecretJSON})
		} else {
			restoreErr = a.restorePreviousLive(previousTOML, previousTOMLErr, previousSecret, previousSecretErr)
		}
		result := ApplyResult{State: ApplyFailed, Mode: mode, Revision: candidate.Revision, ConfigHash: rendered.ConfigHash}
		if restoreErr != nil {
			result.State = ApplyRollbackFailed
		}
		result.EffectiveHash, _ = a.liveHash()
		return result, &ApplyError{Stage: "atomic config write", Rollback: restoreErr, Err: writeErr}
	}
	err = a.activate(ctx, mode, candidate)
	if err == nil {
		var statuses []ProxyStatus
		statuses, err = a.waitHealthy(ctx, candidate.Admin, expectedProxyNames(candidate), expectedLocalTargets(candidate))
		if err == nil {
			snapshot := &goodSnapshot{
				TOML: rendered.TOML, SecretJSON: rendered.SecretJSON,
				GlobalHash: rendered.GlobalHash, ProxyHash: rendered.ProxyHash, ConfigHash: rendered.ConfigHash,
				Revision: candidate.Revision, DeviceID: candidate.DeviceID, RelayInstanceID: candidate.RelayInstanceID,
				RevocationEpoch: candidate.RevocationEpoch, ProxyNames: expectedProxyNames(candidate), LocalTargets: expectedLocalTargets(candidate), Admin: candidate.Admin,
			}
			if saveErr := a.writeGood(snapshot); saveErr == nil {
				return ApplyResult{State: ApplyObservedHealthy, Mode: mode, Revision: candidate.Revision, ConfigHash: rendered.ConfigHash, EffectiveHash: rendered.ConfigHash, Proxies: statuses}, nil
			} else {
				err = fmt.Errorf("persist last-good snapshot: %w", saveErr)
			}
		}
	}
	originalErr := err
	result := ApplyResult{State: ApplyFailed, Mode: mode, Revision: candidate.Revision, ConfigHash: rendered.ConfigHash}
	if good == nil {
		// With no observed-good configuration, fail closed and stop a partially applied process.
		stopCtx, cancel := context.WithTimeout(context.Background(), a.config.StopTimeout)
		rollbackErr := a.runner.Stop(stopCtx)
		cancel()
		if restoreErr := a.restorePreviousLive(previousTOML, previousTOMLErr, previousSecret, previousSecretErr); restoreErr != nil && rollbackErr == nil {
			rollbackErr = restoreErr
		}
		if rollbackErr != nil {
			result.State = ApplyRollbackFailed
		}
		result.EffectiveHash, _ = a.liveHash()
		return result, &ApplyError{Stage: mode + " or health check", Rollback: rollbackErr, Err: originalErr}
	}
	rollbackErr := a.rollback(good, mode, rendered.GlobalHash)
	if rollbackErr != nil {
		result.State = ApplyRollbackFailed
	} else {
		result.State = ApplyRolledBack
		result.RolledBackTo = good.ConfigHash
		result.EffectiveHash = good.ConfigHash
	}
	return result, &ApplyError{Stage: mode + " or health check", Rollback: rollbackErr, Err: originalErr}
}

func (a *Applier) activate(ctx context.Context, mode string, candidate FRPCCandidate) error {
	if mode == "reload" {
		admin, err := NewAdminClient(candidate.Admin)
		if err != nil {
			return err
		}
		return admin.Reload(ctx)
	}
	return a.runner.Restart(ctx, ClientLaunch{
		FRPCBinary: a.config.FRPCBinary,
		ConfigPath: a.liveConfigPath(), SecretPath: a.liveSecretPath(), LogPath: filepath.Join(a.workDir, "frpc.log"),
		Admin: candidate.Admin, StartupTimeout: a.config.StartupTimeout, StopTimeout: a.config.StopTimeout,
	})
}

func (a *Applier) rollback(good *goodSnapshot, failedMode, failedGlobalHash string) error {
	if err := a.writeLive(RenderedConfig{TOML: good.TOML, SecretJSON: good.SecretJSON}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), a.config.StartupTimeout+a.config.HealthTimeout+a.config.StopTimeout)
	defer cancel()
	mode := "restart"
	if failedMode == "reload" && good.GlobalHash == failedGlobalHash && a.runner.Running() {
		mode = "reload"
	}
	if mode == "reload" {
		admin, err := NewAdminClient(good.Admin)
		if err != nil {
			return err
		}
		if err := admin.Reload(ctx); err != nil {
			return err
		}
	} else {
		if err := a.runner.Restart(ctx, ClientLaunch{
			FRPCBinary: a.config.FRPCBinary, ConfigPath: a.liveConfigPath(), SecretPath: a.liveSecretPath(),
			LogPath: filepath.Join(a.workDir, "frpc.log"), Admin: good.Admin,
			StartupTimeout: a.config.StartupTimeout, StopTimeout: a.config.StopTimeout,
		}); err != nil {
			return err
		}
	}
	_, err := a.waitHealthy(ctx, good.Admin, good.ProxyNames, good.LocalTargets)
	return err
}

func (a *Applier) waitHealthy(ctx context.Context, config AdminConfig, expectedNames []string, expectedTargets map[string]string) ([]ProxyStatus, error) {
	admin, err := NewAdminClient(config)
	if err != nil {
		return nil, err
	}
	healthCtx, cancel := context.WithTimeout(ctx, a.config.HealthTimeout)
	defer cancel()
	expected := make(map[string]struct{}, len(expectedNames))
	for _, name := range expectedNames {
		expected[name] = struct{}{}
	}
	var lastReason string
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := admin.Status(healthCtx)
		if err == nil {
			actual := make(map[string]ProxyStatus)
			for _, group := range status {
				for _, proxy := range group {
					actual[proxy.Name] = proxy
				}
			}
			healthy := len(actual) == len(expected)
			for name := range expected {
				proxy, exists := actual[name]
				if !exists || proxy.Status != "running" || proxy.Error != "" {
					healthy = false
				}
				if target := expectedTargets[name]; target != "" && proxy.LocalAddr != target {
					healthy = false
				}
			}
			if healthy {
				result := make([]ProxyStatus, 0, len(actual))
				for _, proxy := range actual {
					result = append(result, proxy)
				}
				sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
				return result, nil
			}
			lastReason = fmt.Sprintf("managed proxy set or online status does not match desired config; expected=%v actual=%v", expectedNames, proxyStatusSummary(actual))
			if len(actual) == 0 && len(expected) > 0 {
				lastReason += "; 当前注册代理数为0 → 最常见原因是 frpc 无法连接 bind 端口，请检查云服务器安全组或防火墙是否对 NAS 放行该端口；也检查 frpc 日志中 connect to server error"
			}
		} else if healthCtx.Err() == nil {
			lastReason = err.Error()
		}
		select {
		case <-healthCtx.Done():
			if lastReason == "" {
				lastReason = healthCtx.Err().Error()
			}
			return nil, fmt.Errorf("frpc real proxy health was not confirmed: %s", redact(lastReason, config.Password))
		case <-ticker.C:
		}
	}
}

func expectedProxyNames(candidate FRPCCandidate) []string {
	names := make([]string, 0, len(candidate.Tunnels))
	for _, tunnel := range candidate.Tunnels {
		names = append(names, CanonicalProxyNameForType(candidate.DeviceID, tunnel.Type, tunnel.Name))
	}
	sort.Strings(names)
	return names
}

func withoutChangedLocalTargets(candidate FRPCCandidate, oldTargets map[string]string) (FRPCCandidate, bool) {
	changed := false
	intermediate := candidate
	intermediate.Tunnels = make([]HTTPTunnel, 0, len(candidate.Tunnels))
	for _, tunnel := range candidate.Tunnels {
		name := CanonicalProxyNameForType(candidate.DeviceID, tunnel.Type, tunnel.Name)
		newTarget := net.JoinHostPort(tunnel.LocalIP, fmt.Sprint(tunnel.LocalPort))
		if oldTarget, exists := oldTargets[name]; exists && oldTarget != newTarget {
			changed = true
			continue
		}
		intermediate.Tunnels = append(intermediate.Tunnels, tunnel)
	}
	return intermediate, changed
}

func expectedLocalTargets(candidate FRPCCandidate) map[string]string {
	targets := make(map[string]string, len(candidate.Tunnels))
	for _, tunnel := range candidate.Tunnels {
		name := CanonicalProxyNameForType(candidate.DeviceID, tunnel.Type, tunnel.Name)
		targets[name] = net.JoinHostPort(tunnel.LocalIP, fmt.Sprint(tunnel.LocalPort))
	}
	return targets
}

func proxyStatusSummary(proxies map[string]ProxyStatus) []string {
	result := make([]string, 0, len(proxies))
	for _, proxy := range proxies {
		result = append(result, proxy.Name+":"+proxy.Status+":"+proxy.LocalAddr)
	}
	sort.Strings(result)
	return result
}

func (a *Applier) liveConfigPath() string { return filepath.Join(a.workDir, "frpc.toml") }
func (a *Applier) liveSecretPath() string { return filepath.Join(a.workDir, "frpc.secret.json") }
func (a *Applier) goodPath() string       { return filepath.Join(a.workDir, "frpc.good.json") }

func (a *Applier) writeLive(rendered RenderedConfig) error {
	if err := writeFileAtomic(a.liveConfigPath(), rendered.TOML, 0600); err != nil {
		return err
	}
	return writeFileAtomic(a.liveSecretPath(), rendered.SecretJSON, 0600)
}

func (a *Applier) restorePreviousLive(toml []byte, tomlErr error, secret []byte, secretErr error) error {
	if tomlErr == nil {
		if err := writeFileAtomic(a.liveConfigPath(), toml, 0600); err != nil {
			return err
		}
	} else if errors.Is(tomlErr, os.ErrNotExist) {
		if err := os.Remove(a.liveConfigPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		return tomlErr
	}
	if secretErr == nil {
		return writeFileAtomic(a.liveSecretPath(), secret, 0600)
	} else if errors.Is(secretErr, os.ErrNotExist) {
		if err := os.Remove(a.liveSecretPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return secretErr
}

func (a *Applier) writeGood(snapshot *goodSnapshot) error {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	return writeFileAtomic(a.goodPath(), append(data, '\n'), 0600)
}

func (a *Applier) readGood() (*goodSnapshot, error) {
	data, err := os.ReadFile(a.goodPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var snapshot goodSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return nil, fmt.Errorf("decode frpc last-good snapshot: %w", err)
	}
	if snapshot.ConfigHash == "" || snapshot.GlobalHash == "" || len(snapshot.TOML) == 0 || len(snapshot.SecretJSON) == 0 {
		return nil, fmt.Errorf("frpc last-good snapshot is incomplete")
	}
	if hashBytes(snapshot.TOML, snapshot.SecretJSON) != snapshot.ConfigHash {
		return nil, fmt.Errorf("frpc last-good snapshot hash mismatch")
	}
	return &snapshot, nil
}

func (a *Applier) liveHash() (string, error) {
	toml, err := os.ReadFile(a.liveConfigPath())
	if err != nil {
		return "", err
	}
	secret, err := os.ReadFile(a.liveSecretPath())
	if err != nil {
		return "", err
	}
	return hashBytes(toml, secret), nil
}

// EffectiveHash reports the file hash, not proof of health.
func (a *Applier) EffectiveHash() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.liveHash()
}

func (a *Applier) Close(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, a.config.StopTimeout)
	defer cancel()
	return a.runner.Stop(ctx)
}
