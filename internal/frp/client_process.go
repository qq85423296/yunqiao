package frp

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// ClientLaunch contains paths and Admin configuration, never a shell command.
type ClientLaunch struct {
	FRPCBinary     string
	ConfigPath     string
	SecretPath     string
	LogPath        string
	Admin          AdminConfig
	StartupTimeout time.Duration
	StopTimeout    time.Duration
}

// ClientRunner lets Apply drive the real process while keeping policy tests small.
type ClientRunner interface {
	Restart(context.Context, ClientLaunch) error
	Stop(context.Context) error
	Running() bool
	PID() int
}

// OfficialClientRunner owns one managed frpc process and does not auto-restart it.
// The connector agent remains responsible for desired-state reconciliation.
type OfficialClientRunner struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	done    chan struct{}
	exitErr error
	launch  ClientLaunch
	logFile *os.File
}

func NewOfficialClientRunner() *OfficialClientRunner { return &OfficialClientRunner{} }

func (r *OfficialClientRunner) Restart(ctx context.Context, launch ClientLaunch) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if launch.StartupTimeout == 0 {
		launch.StartupTimeout = 8 * time.Second
	}
	if launch.StopTimeout == 0 {
		launch.StopTimeout = 5 * time.Second
	}
	if err := r.stopLocked(ctx, launch.StopTimeout); err != nil {
		return fmt.Errorf("stop previous frpc: %w", err)
	}
	if _, err := VerifyBinary(ctx, launch.FRPCBinary, 5*time.Second); err != nil {
		return err
	}
	secretData, err := os.ReadFile(launch.SecretPath)
	if err != nil {
		return err
	}
	secrets, err := decodeSecrets(secretData)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(launch.LogPath), 0700); err != nil {
		return err
	}
	logFile, err := os.OpenFile(launch.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	if err := logFile.Chmod(0600); err != nil {
		logFile.Close()
		return err
	}
	command := exec.Command(launch.FRPCBinary, "--strict-config=true", "-c", launch.ConfigPath)
	command.Dir = filepath.Dir(launch.ConfigPath)
	command.Env = engineEnvironment(secrets)
	command.Stdout = logFile
	command.Stderr = logFile
	job, err := newClientProcessJob()
	if err != nil {
		logFile.Close()
		return err
	}
	if err := command.Start(); err != nil {
		if job != nil {
			_ = job.Close()
		}
		logFile.Close()
		return fmt.Errorf("start official frpc: %w", err)
	}
	if err := assignClientProcess(job, command); err != nil {
		_ = command.Process.Kill()
		_, _ = command.Process.Wait()
		if job != nil {
			_ = job.Close()
		}
		_ = logFile.Close()
		return err
	}
	done := make(chan struct{})
	r.cmd = command
	r.done = done
	r.exitErr = nil
	r.launch = launch
	r.logFile = logFile
	go func() {
		err := command.Wait()
		if job != nil {
			_ = job.Close()
		}
		_ = logFile.Close()
		// Closing done publishes exitErr to waiters without requiring the
		// runner mutex, which Restart holds while performing health checks.
		r.exitErr = err
		close(done)
	}()
	admin, err := NewAdminClient(launch.Admin)
	if err != nil {
		_ = r.stopBackground(launch.StopTimeout)
		return err
	}
	startupCtx, cancel := context.WithTimeout(ctx, launch.StartupTimeout)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var lastHealthError error
	for {
		healthCtx, healthCancel := context.WithTimeout(startupCtx, 300*time.Millisecond)
		err := admin.Healthy(healthCtx)
		healthCancel()
		if err == nil {
			return nil
		}
		lastHealthError = err
		select {
		case <-done:
			if r.exitErr != nil {
				return fmt.Errorf("official frpc exited during startup: %w; log tail: %s", r.exitErr, logTail(launch.LogPath, secrets.DataToken, secrets.AdminPassword))
			}
			return fmt.Errorf("official frpc exited during startup; log tail: %s", logTail(launch.LogPath, secrets.DataToken, secrets.AdminPassword))
		case <-startupCtx.Done():
			_ = r.stopBackground(launch.StopTimeout)
			return fmt.Errorf("frpc Admin startup check failed: %w; last check: %v; log tail: %s", startupCtx.Err(), lastHealthError, logTail(launch.LogPath, secrets.DataToken, secrets.AdminPassword))
		case <-ticker.C:
		}
	}
}

func (r *OfficialClientRunner) Stop(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopLocked(ctx, 5*time.Second)
}

func (r *OfficialClientRunner) stopLocked(ctx context.Context, timeout time.Duration) error {
	command := r.cmd
	done := r.done
	launch := r.launch
	if command == nil || done == nil {
		if launch.Admin.Port != 0 {
			return verifyAdminPortClosed(ctx, launch.Admin)
		}
		return nil
	}
	select {
	case <-done:
	default:
		if err := command.Process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
			select {
			case <-done:
			default:
				return fmt.Errorf("SIGTERM frpc: %w", err)
			}
		}
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-ctx.Done():
			_ = command.Process.Kill()
			<-done
		case <-timer.C:
			if err := command.Process.Kill(); err != nil && err != os.ErrProcessDone {
				return fmt.Errorf("SIGKILL frpc: %w", err)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				return fmt.Errorf("frpc did not exit after SIGKILL")
			}
		}
	}
	if launch.Admin.Port != 0 {
		if err := verifyAdminPortClosed(ctx, launch.Admin); err != nil {
			return err
		}
	}
	return nil
}

func (r *OfficialClientRunner) stopBackground(timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return r.stopLocked(ctx, timeout)
}

func (r *OfficialClientRunner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cmd == nil || r.done == nil {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

func (r *OfficialClientRunner) PID() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cmd == nil || r.cmd.Process == nil || !r.runningLocked() {
		return 0
	}
	return r.cmd.Process.Pid
}

func (r *OfficialClientRunner) runningLocked() bool {
	if r.done == nil {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

func verifyAdminPortClosed(ctx context.Context, config AdminConfig) error {
	address := loopbackAddress(config)
	for {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err != nil {
			return nil
		}
		connection.Close()
		select {
		case <-ctx.Done():
			return fmt.Errorf("frpc exited but Admin listener remains open")
		case <-time.After(25 * time.Millisecond):
		}
	}
}
