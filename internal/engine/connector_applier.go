// Package engine connects the official frp implementation to connector interfaces.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"yunqiao/internal/connector"
	"yunqiao/internal/frp"
	"yunqiao/internal/syncmodel"
)

// ConnectorApplier owns one persistent official frpc runner and Applier.
type ConnectorApplier struct {
	mu      sync.Mutex
	binary  string
	workDir string
	runner  frp.ClientRunner
	applier *frp.Applier
	bootID  string
	last    *syncmodel.ConfigEnvelope
}

// NewConnectorApplier verifies the official frpc binary without starting a tunnel.
func NewConnectorApplier(binary, workDir string) (*ConnectorApplier, error) {
	runner := frp.NewOfficialClientRunner()
	applier, err := frp.NewApplier(frp.ApplierConfig{FRPCBinary: binary, WorkDir: workDir, Runner: runner})
	if err != nil {
		return nil, err
	}
	return &ConnectorApplier{binary: binary, workDir: workDir, runner: runner, applier: applier, bootID: randomID()}, nil
}

// Apply converts the versioned envelope into an official frpc candidate.
func (a *ConnectorApplier) Apply(ctx context.Context, envelope syncmodel.ConfigEnvelope, options connector.ApplyOptions) (connector.ApplyOutcome, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := envelope.ValidateHash(); err != nil {
		return connector.ApplyOutcome{ApplyState: "verify_failed"}, err
	}
	candidate, err := a.candidate(envelope)
	if err != nil {
		return connector.ApplyOutcome{ApplyState: "verify_failed"}, err
	}
	result, applyErr := a.applier.Apply(ctx, candidate)
	if errors.Is(applyErr, frp.ErrIdentityChanged) {
		if resetErr := a.resetForIdentityChange(ctx); resetErr != nil {
			applyErr = fmt.Errorf("quarantine old connector identity: %w", resetErr)
		} else {
			result, applyErr = a.applier.Apply(ctx, candidate)
		}
	}
	if result.Mode == "restart" {
		a.bootID = randomID()
	}
	outcome := connector.ApplyOutcome{
		FrpcBootID:    a.bootID,
		EffectiveHash: result.EffectiveHash,
		ApplyState:    result.State,
	}
	if applyErr == nil && result.State == frp.ApplyObservedHealthy {
		// The connector's effectiveHash identifies the complete validated envelope.
		// The engine's narrower TOML hash remains diagnostic evidence only.
		outcome.EffectiveHash = envelope.ConfigHash
	} else if outcome.EffectiveHash == "" {
		outcome.EffectiveHash = result.ConfigHash
	}
	envelopeCopy := envelope
	a.last = &envelopeCopy
	outcome.LocalChecks = a.checksFromResult(envelope, result, applyErr)
	return outcome, applyErr
}

// resetForIdentityChange quarantines the previous engine snapshot before a new
// validated identity is applied. The caller must hold a.mu and must already have
// authenticated the envelope against the connector's current credentials.
func (a *ConnectorApplier) resetForIdentityChange(ctx context.Context) error {
	if err := a.runner.Stop(ctx); err != nil {
		return fmt.Errorf("stop old frpc before identity migration: %w", err)
	}
	backup := filepath.Join(filepath.Dir(a.workDir), "rebind-backups", "engine-"+time.Now().UTC().Format("20060102T150405.000000000Z")+"-"+randomID())
	if err := os.MkdirAll(filepath.Dir(backup), 0700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(backup), 0700); err != nil {
		return err
	}
	if err := os.Rename(a.workDir, backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("quarantine old engine state: %w", err)
	}
	runner := frp.NewOfficialClientRunner()
	applier, err := frp.NewApplier(frp.ApplierConfig{FRPCBinary: a.binary, WorkDir: a.workDir, Runner: runner})
	if err != nil {
		_ = os.Rename(backup, a.workDir)
		return err
	}
	a.runner = runner
	a.applier = applier
	a.last = nil
	a.bootID = randomID()
	return nil
}

// Stop stops only this connector's managed frpc process.
func (a *ConnectorApplier) Stop(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runner.Stop(ctx)
}

// ObserveFrpcAdmin returns real stage-2 evidence from the current frpc Admin API.
func (a *ConnectorApplier) ObserveFrpcAdmin(ctx context.Context, task syncmodel.DiagnosticTask) ([]syncmodel.Check, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last == nil {
		return []syncmodel.Check{{Stage: 2, Observer: "agent:" + task.DeviceID, Source: "frpc_admin", ObservedAt: time.Now().UTC(), Status: "unverified", ErrorCode: "config_not_applied", NextAction: "先完成一次真实配置应用"}}, nil
	}
	envelope := a.last
	admin, err := frp.NewAdminClient(frp.AdminConfig{Address: "127.0.0.1", Port: envelope.FrpcAdminPort, Username: envelope.FrpcAdminUser, Password: envelope.FrpcAdminPassword, Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	_, err = admin.Status(ctx)
	check := syncmodel.Check{Stage: 2, Observer: "agent:" + task.DeviceID, Source: "frpc_admin", ObservedAt: time.Now().UTC(), Status: "pass", Evidence: map[string]string{
		"effective_hash": envelope.ConfigHash,
		"frpc_boot_id":   a.bootID,
		"revision":       strconv.FormatUint(envelope.Revision, 10),
	}}
	if err != nil {
		check.Status = "fail"
		check.ErrorCode = "frpc_admin_unavailable"
		check.NextAction = "检查受管 frpc 进程和 loopback Admin 配置"
	}
	return []syncmodel.Check{check}, nil
}

func (a *ConnectorApplier) candidate(envelope syncmodel.ConfigEnvelope) (frp.FRPCCandidate, error) {
	caFile := envelope.TLSCAFile
	if envelope.TLSEnabled && !envelope.TLSUseSystemRoots && caFile == "" {
		if envelope.TLSCAPEM == "" {
			return frp.FRPCCandidate{}, fmt.Errorf("TLS CA content is missing")
		}
		caFile = filepath.Join(a.workDir, "frpc-ca.pem")
		if err := os.WriteFile(caFile, []byte(envelope.TLSCAPEM), 0600); err != nil {
			return frp.FRPCCandidate{}, err
		}
		if err := os.Chmod(caFile, 0600); err != nil {
			return frp.FRPCCandidate{}, err
		}
	}
	tunnels := make([]frp.Tunnel, 0, len(envelope.Tunnels))
	for _, tunnel := range envelope.Tunnels {
		if !tunnel.Enabled {
			continue
		}
		customDomain := ""
		hostHeaderRewrite := ""
		remotePort := 0
		if tunnel.Type == "http" {
			customDomain = tunnel.CustomDomain
			if tunnel.RouteDomain != "" {
				customDomain = tunnel.RouteDomain
			}
			var err error
			hostHeaderRewrite, err = frp.BackendHostHeader(tunnel.CustomDomain, customDomain)
			if err != nil {
				return frp.FRPCCandidate{}, err
			}
		} else if tunnel.Type == "tcp" && tunnel.RemotePort != nil {
			remotePort = *tunnel.RemotePort
		}
		tunnels = append(tunnels, frp.Tunnel{
			Name:              tunnel.ChannelID,
			Type:              tunnel.Type,
			LocalIP:           tunnel.LocalIP,
			LocalPort:         tunnel.LocalPort,
			CustomDomain:      customDomain,
			HostHeaderRewrite: hostHeaderRewrite,
			RemotePort:        remotePort,
		})
	}
	return frp.FRPCCandidate{
		DeviceID:        envelope.DeviceID,
		RelayInstanceID: envelope.DataPlane.RelayInstanceID,
		ServerAddr:      envelope.ServerAddr,
		ServerPort:      envelope.BindPort,
		DataToken:       envelope.DataPlane.Token,
		Admin: frp.AdminConfig{
			Address: "127.0.0.1", Port: envelope.FrpcAdminPort,
			Username: envelope.FrpcAdminUser, Password: envelope.FrpcAdminPassword,
			Timeout: 3 * time.Second,
		},
		TLS: frp.FRPCTLSConfig{
			Enabled:        envelope.TLSEnabled,
			ServerName:     envelope.TLSServerName,
			CAFile:         caFile,
			UseSystemRoots: envelope.TLSUseSystemRoots,
		},
		Tunnels:         tunnels,
		RevocationEpoch: envelope.DataPlane.CredentialEpoch,
		Revision:        envelope.Revision,
	}, nil
}

func (a *ConnectorApplier) checksFromResult(envelope syncmodel.ConfigEnvelope, result frp.ApplyResult, applyErr error) []syncmodel.Check {
	status := "pass"
	if applyErr != nil || result.State != frp.ApplyObservedHealthy {
		status = "fail"
	}
	check := syncmodel.Check{
		Stage: 2, Observer: "agent:" + envelope.DeviceID, Source: "frpc_admin",
		ObservedAt: time.Now().UTC(), Status: status,
		Evidence: map[string]string{
			"revision":         strconv.FormatUint(result.Revision, 10),
			"effective_hash":   result.EffectiveHash,
			"apply_state":      result.State,
			"frpc_boot_id":     a.bootID,
			"observed_proxies": strconv.Itoa(len(result.Proxies)),
		},
	}
	if status == "fail" {
		check.ErrorCode = "frpc_apply_or_health_failed"
		check.NextAction = "查看脱敏 frpc 日志与代理状态；旧良好配置应继续运行"
	}
	return []syncmodel.Check{check}
}

func randomID() string {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(value)
}
