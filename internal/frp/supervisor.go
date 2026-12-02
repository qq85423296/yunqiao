package frp

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// SupervisorConfig configures only the official frps executable and lifecycle timing.
type SupervisorConfig struct {
	FRPSBinary       string
	VerifyTimeout    time.Duration
	StartupTimeout   time.Duration
	StopTimeout      time.Duration
	RestartBaseDelay time.Duration
	RestartMaxDelay  time.Duration
	Now              func() time.Time
}

// InstanceStatus contains no token, Admin password or complete TOML.
type InstanceStatus struct {
	DeviceID        string    `json:"device_id"`
	RelayInstanceID string    `json:"relay_instance_id"`
	State           string    `json:"state"`
	PID             int       `json:"pid,omitempty"`
	RestartCount    uint64    `json:"restart_count"`
	RevocationEpoch uint64    `json:"revocation_epoch"`
	ConfigHash      string    `json:"config_hash,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
}

type frpsInstance struct {
	op           sync.Mutex
	mu           sync.RWMutex
	config       FRPSConfig
	configHash   string
	state        InstanceState
	cmd          *exec.Cmd
	done         chan struct{}
	exitErr      error
	generation   uint64
	startedEpoch uint64
	stopping     bool
	restartCount uint64
	lastError    string
	logFile      *os.File
}

// Supervisor owns independent process handles; there is no shared frps process.
type Supervisor struct {
	config    SupervisorConfig
	mu        sync.RWMutex
	instances map[string]*frpsInstance
	closed    bool
	ctx       context.Context
	cancel    context.CancelFunc
}

func NewSupervisor(config SupervisorConfig) (*Supervisor, error) {
	if err := validateAbsolutePath(config.FRPSBinary, "frps binary"); err != nil {
		return nil, err
	}
	if filepath.Base(config.FRPSBinary) != "frps" {
		return nil, fmt.Errorf("Supervisor requires the official frps binary")
	}
	if config.VerifyTimeout == 0 {
		config.VerifyTimeout = 5 * time.Second
	}
	if config.StartupTimeout == 0 {
		config.StartupTimeout = 8 * time.Second
	}
	if config.StopTimeout == 0 {
		config.StopTimeout = 5 * time.Second
	}
	if config.RestartBaseDelay == 0 {
		config.RestartBaseDelay = 250 * time.Millisecond
	}
	if config.RestartMaxDelay == 0 {
		config.RestartMaxDelay = 5 * time.Second
	}
	if config.VerifyTimeout < 0 || config.StartupTimeout < 0 || config.StopTimeout < 0 || config.RestartBaseDelay < 0 || config.RestartMaxDelay < config.RestartBaseDelay {
		return nil, fmt.Errorf("invalid Supervisor timeouts")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Supervisor{config: config, instances: make(map[string]*frpsInstance), ctx: ctx, cancel: cancel}, nil
}

// Start registers or restarts one exact configuration. A changed configuration
// must be explicitly stopped and replaced rather than silently mutated live.
func (s *Supervisor) Start(ctx context.Context, config FRPSConfig) error {
	rendered, err := RenderFRPS(config)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fmt.Errorf("Supervisor is closed")
	}
	existing := s.instances[config.RelayInstanceID]
	if existing == nil {
		existing = &frpsInstance{config: config, configHash: rendered.ConfigHash, state: StateNotStarted}
		s.instances[config.RelayInstanceID] = existing
		s.mu.Unlock()
	} else {
		s.mu.Unlock()
		existing.mu.RLock()
		same := existing.configHash == rendered.ConfigHash && existing.config.DeviceID == config.DeviceID
		running := existing.cmd != nil
		existing.mu.RUnlock()
		if !same {
			if running {
				return ErrInstanceExists
			}
			// A stopped instance may be replaced with a new exact configuration.
			existing.config = config
			existing.configHash = rendered.ConfigHash
		}
		// Existing lifecycle is authoritative. Replaying an old active config
		// must never re-enable a revoked or start-disabled relay.
	}
	return s.startInstance(ctx, existing, nil)
}

func (s *Supervisor) startInstance(ctx context.Context, instance *frpsInstance, requiredEpoch *uint64) error {
	instance.op.Lock()
	defer instance.op.Unlock()
	instance.mu.Lock()
	if instance.cmd != nil {
		state := instance.state
		instance.mu.Unlock()
		if state == StateRunning || state == StateStarting {
			return nil
		}
		return fmt.Errorf("frps process handle still exists")
	}
	if instance.config.Lifecycle.DesiredState != "active" || instance.config.Lifecycle.StartDisabled {
		instance.state = StateStopped
		instance.mu.Unlock()
		return ErrStartDisabled
	}
	if requiredEpoch != nil && (instance.stopping || instance.state != StateDegraded) {
		instance.mu.Unlock()
		return ErrStartDisabled
	}
	if requiredEpoch != nil && instance.config.Lifecycle.RevocationEpoch != *requiredEpoch {
		instance.state = StateFailed
		instance.lastError = "automatic restart blocked by revocation epoch change"
		instance.mu.Unlock()
		return ErrStartDisabled
	}
	instance.state = StateStarting
	instance.lastError = ""
	instance.stopping = false
	instance.generation++
	generation := instance.generation
	epoch := instance.config.Lifecycle.RevocationEpoch
	instance.startedEpoch = epoch
	config := instance.config
	instance.mu.Unlock()

	fail := func(err error) error {
		instance.mu.Lock()
		instance.state = StateFailed
		instance.lastError = redact(err.Error(), config.DataToken, config.Admin.Password)
		instance.mu.Unlock()
		return err
	}
	if _, err := VerifyBinary(ctx, s.config.FRPSBinary, s.config.VerifyTimeout); err != nil {
		return fail(err)
	}
	workDir, err := preparePrivateDirectory(config.WorkDir)
	if err != nil {
		return fail(err)
	}
	config.WorkDir = workDir
	instance.mu.Lock()
	instance.config.WorkDir = workDir
	instance.mu.Unlock()
	rendered, err := RenderFRPS(config)
	if err != nil {
		return fail(err)
	}
	configPath := filepath.Join(workDir, "frps.toml")
	secretPath := filepath.Join(workDir, "frps.secret.json")
	if err := writeFileAtomic(configPath, rendered.TOML, 0600); err != nil {
		return fail(err)
	}
	if err := writeFileAtomic(secretPath, rendered.SecretJSON, 0600); err != nil {
		return fail(err)
	}
	secrets, err := decodeSecrets(rendered.SecretJSON)
	if err != nil {
		return fail(err)
	}
	if config.TLS.Enabled {
		for _, filename := range []string{config.TLS.CertFile, config.TLS.KeyFile} {
			info, err := os.Stat(filename)
			if err != nil || !info.Mode().IsRegular() {
				return fail(fmt.Errorf("frps TLS file is unavailable: %s", filename))
			}
		}
	}
	if err := verifyConfig(ctx, s.config.FRPSBinary, configPath, secrets, s.config.VerifyTimeout); err != nil {
		return fail(err)
	}
	if err := s.checkPortConflicts(instance); err != nil {
		return fail(err)
	}
	if err := checkFRPSPortsAvailable(config); err != nil {
		return fail(err)
	}
	logFile, err := os.OpenFile(filepath.Join(workDir, "frps.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fail(err)
	}
	if err := logFile.Chmod(0600); err != nil {
		logFile.Close()
		return fail(err)
	}
	command := exec.Command(s.config.FRPSBinary, "--strict-config=true", "-c", configPath)
	command.Dir = workDir
	command.Env = engineEnvironment(secrets)
	command.Stdout = logFile
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		logFile.Close()
		return fail(fmt.Errorf("start official frps: %w", err))
	}
	done := make(chan struct{})
	instance.mu.Lock()
	instance.cmd = command
	instance.done = done
	instance.logFile = logFile
	instance.mu.Unlock()
	go s.waitProcess(instance, generation, command, done, logFile)

	admin, err := NewAdminClient(config.Admin)
	if err != nil {
		_ = s.terminateAfterStartFailure(instance, generation)
		return fail(err)
	}
	startupCtx, cancel := context.WithTimeout(ctx, s.config.StartupTimeout)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var lastHealthError error
	for {
		if frpsListenersReady(config) {
			healthCtx, healthCancel := context.WithTimeout(startupCtx, 300*time.Millisecond)
			err = admin.ServerHealthy(healthCtx)
			healthCancel()
			if err == nil {
				instance.mu.Lock()
				if instance.generation == generation && instance.cmd == command {
					instance.state = StateRunning
					instance.lastError = ""
				}
				instance.mu.Unlock()
				return nil
			}
			lastHealthError = err
		} else {
			lastHealthError = fmt.Errorf("one or more frps listeners are not ready")
		}
		select {
		case <-done:
			return fail(fmt.Errorf("official frps exited during startup: %w", instanceExitError(instance)))
		case <-startupCtx.Done():
			_ = s.terminateAfterStartFailure(instance, generation)
			return fail(fmt.Errorf("frps startup health check failed: %w; last check: %v; log tail: %s", startupCtx.Err(), lastHealthError, logTail(filepath.Join(workDir, "frps.log"), config.DataToken, config.Admin.Password)))
		case <-ticker.C:
		}
	}
}

func (s *Supervisor) waitProcess(instance *frpsInstance, generation uint64, command *exec.Cmd, done chan struct{}, logFile *os.File) {
	err := command.Wait()
	_ = logFile.Close()
	instance.mu.Lock()
	instance.exitErr = err
	close(done)
	instance.mu.Unlock()
	s.handleProcessExit(instance, generation, command)
}

func (s *Supervisor) handleProcessExit(instance *frpsInstance, generation uint64, command *exec.Cmd) {
	instance.op.Lock()
	instance.mu.Lock()
	if instance.generation != generation || instance.cmd != command {
		instance.mu.Unlock()
		instance.op.Unlock()
		return
	}
	instance.cmd = nil
	state := instance.state
	stopping := instance.stopping
	active := instance.config.Lifecycle.DesiredState == "active" && !instance.config.Lifecycle.StartDisabled && instance.config.Lifecycle.RevocationEpoch == instance.startedEpoch
	exitErr := instance.exitErr
	if stopping || (state != StateRunning && state != StateDegraded) {
		instance.mu.Unlock()
		instance.op.Unlock()
		return
	}
	if !active {
		instance.state = StateStopped
		instance.lastError = "process exited; automatic restart blocked by lifecycle"
		instance.mu.Unlock()
		instance.op.Unlock()
		return
	}
	instance.restartCount++
	restarts := instance.restartCount
	instance.state = StateDegraded
	if exitErr != nil {
		instance.lastError = redact(exitErr.Error(), instance.config.DataToken, instance.config.Admin.Password)
	}
	epoch := instance.startedEpoch
	instance.mu.Unlock()
	instance.op.Unlock()
	delay := s.config.RestartBaseDelay
	for i := uint64(1); i < restarts && delay < s.config.RestartMaxDelay; i++ {
		delay *= 2
	}
	if delay > s.config.RestartMaxDelay {
		delay = s.config.RestartMaxDelay
	}
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			_ = s.startInstance(context.Background(), instance, &epoch)
		case <-s.ctx.Done():
		}
	}()
}

func (s *Supervisor) terminateAfterStartFailure(instance *frpsInstance, generation uint64) error {
	instance.mu.Lock()
	if instance.generation != generation || instance.cmd == nil {
		instance.mu.Unlock()
		return nil
	}
	instance.stopping = true
	instance.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), s.config.StopTimeout)
	defer cancel()
	return s.terminateProcessLocked(ctx, instance)
}

// SetLifecycle synchronously changes restart authorization. Revoke also stops the process.
func (s *Supervisor) SetLifecycle(relayInstanceID string, lifecycle Lifecycle) error {
	instance, err := s.instance(relayInstanceID)
	if err != nil {
		return err
	}
	instance.mu.Lock()
	if (instance.config.Lifecycle.DesiredState == "revoked" || instance.config.Lifecycle.StartDisabled) &&
		lifecycle.DesiredState == "active" && !lifecycle.StartDisabled {
		instance.mu.Unlock()
		return ErrStartDisabled
	}
	instance.config.Lifecycle = lifecycle
	instance.mu.Unlock()
	return nil
}

func (s *Supervisor) Revoke(ctx context.Context, relayInstanceID string, nextEpoch uint64) error {
	instance, err := s.instance(relayInstanceID)
	if err != nil {
		return err
	}
	instance.mu.Lock()
	if nextEpoch <= instance.config.Lifecycle.RevocationEpoch {
		instance.mu.Unlock()
		return fmt.Errorf("revocation epoch must increase")
	}
	instance.config.Lifecycle = Lifecycle{DesiredState: "revoked", StartDisabled: true, RevocationEpoch: nextEpoch}
	instance.mu.Unlock()
	return s.Stop(ctx, relayInstanceID)
}

// Stop sends SIGTERM, escalates to SIGKILL, then verifies process exit and all listeners closed.
func (s *Supervisor) Stop(ctx context.Context, relayInstanceID string) error {
	instance, err := s.instance(relayInstanceID)
	if err != nil {
		return err
	}
	instance.op.Lock()
	defer instance.op.Unlock()
	instance.mu.Lock()
	instance.stopping = true
	config := instance.config
	instance.mu.Unlock()
	stopCtx, cancel := context.WithTimeout(ctx, s.config.StopTimeout)
	defer cancel()
	if err := s.terminateProcessLocked(stopCtx, instance); err != nil {
		instance.mu.Lock()
		instance.state = StateFailed
		instance.lastError = redact(err.Error(), config.DataToken, config.Admin.Password)
		instance.mu.Unlock()
		return err
	}
	if err := verifyFRPSStopped(stopCtx, config); err != nil {
		instance.mu.Lock()
		instance.state = StateFailed
		instance.lastError = err.Error()
		instance.stopping = false
		instance.mu.Unlock()
		return err
	}
	instance.mu.Lock()
	instance.state = StateStopped
	instance.lastError = ""
	instance.stopping = false
	instance.mu.Unlock()
	return nil
}

// terminateProcessLocked is called with instance.op held.
func (s *Supervisor) terminateProcessLocked(ctx context.Context, instance *frpsInstance) (returnErr error) {
	instance.mu.RLock()
	command := instance.cmd
	done := instance.done
	instance.mu.RUnlock()
	if command == nil || done == nil {
		return nil
	}
	// waitProcess closes done before handleProcessExit can acquire instance.op.
	// Since the caller holds instance.op, release the verified exited handle here
	// so a following Start cannot observe a stale cmd and spuriously fail.
	defer func() {
		if returnErr != nil {
			return
		}
		instance.mu.Lock()
		if instance.cmd == command {
			instance.cmd = nil
		}
		instance.mu.Unlock()
	}()
	select {
	case <-done:
		return nil
	default:
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
		select {
		case <-done:
			return nil
		default:
		}
	}
	timer := time.NewTimer(s.config.StopTimeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		_ = command.Process.Kill()
		<-done
		return nil
	case <-timer.C:
		if err := command.Process.Kill(); err != nil && err != os.ErrProcessDone {
			return fmt.Errorf("SIGKILL frps: %w", err)
		}
		select {
		case <-done:
			return nil
		case <-time.After(2 * time.Second):
			return fmt.Errorf("frps process did not exit after SIGKILL")
		}
	}
}

func (s *Supervisor) Status(relayInstanceID string) (InstanceStatus, error) {
	instance, err := s.instance(relayInstanceID)
	if err != nil {
		return InstanceStatus{}, err
	}
	instance.mu.RLock()
	defer instance.mu.RUnlock()
	status := InstanceStatus{
		DeviceID:        instance.config.DeviceID,
		RelayInstanceID: instance.config.RelayInstanceID,
		State:           string(instance.state),
		RestartCount:    instance.restartCount,
		RevocationEpoch: instance.config.Lifecycle.RevocationEpoch,
		ConfigHash:      instance.configHash,
		LastError:       instance.lastError,
		ObservedAt:      s.config.Now().UTC(),
	}
	if instance.cmd != nil && instance.cmd.Process != nil {
		status.PID = instance.cmd.Process.Pid
	}
	return status, nil
}

func (s *Supervisor) Statuses() []InstanceStatus {
	s.mu.RLock()
	ids := make([]string, 0, len(s.instances))
	for id := range s.instances {
		ids = append(ids, id)
	}
	s.mu.RUnlock()
	result := make([]InstanceStatus, 0, len(ids))
	for _, id := range ids {
		if status, err := s.Status(id); err == nil {
			result = append(result, status)
		}
	}
	return result
}

func (s *Supervisor) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ids := make([]string, 0, len(s.instances))
	for id, instance := range s.instances {
		ids = append(ids, id)
		instance.mu.Lock()
		instance.config.Lifecycle.StartDisabled = true
		instance.config.Lifecycle.DesiredState = "stopped"
		instance.mu.Unlock()
	}
	s.mu.Unlock()
	s.cancel()
	var last error
	for _, id := range ids {
		if err := s.Stop(ctx, id); err != nil {
			last = err
		}
	}
	return last
}

func (s *Supervisor) instance(relayInstanceID string) (*frpsInstance, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	instance := s.instances[relayInstanceID]
	if instance == nil {
		return nil, ErrInstanceNotFound
	}
	return instance, nil
}

func (s *Supervisor) checkPortConflicts(candidate *frpsInstance) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	candidate.mu.RLock()
	config := candidate.config
	candidate.mu.RUnlock()
	fixed := []int{config.BindPort, config.VhostHTTPPort, config.Admin.Port}
	for _, instance := range s.instances {
		if instance == candidate {
			continue
		}
		instance.mu.RLock()
		other := instance.config
		instance.mu.RUnlock()
		otherFixed := []int{other.BindPort, other.VhostHTTPPort, other.Admin.Port}
		for _, left := range fixed {
			for _, right := range otherFixed {
				if left == right {
					return fmt.Errorf("frps fixed port %d is assigned to another relay", left)
				}
			}
			if other.RemotePortRange.Contains(left) {
				return fmt.Errorf("frps fixed port %d overlaps another relay remote range", left)
			}
		}
		for _, port := range otherFixed {
			if config.RemotePortRange.Contains(port) {
				return fmt.Errorf("remote port range overlaps another relay fixed listener")
			}
		}
		if config.RemotePortRange.Start <= other.RemotePortRange.End && other.RemotePortRange.Start <= config.RemotePortRange.End {
			return fmt.Errorf("remote port ranges overlap between relays")
		}
	}
	return nil
}

func preparePrivateDirectory(path string) (string, error) {
	if err := validateAbsolutePath(path, "work directory"); err != nil {
		return "", err
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("work directory is not a directory")
	}
	if err := os.Chmod(resolved, 0700); err != nil {
		return "", err
	}
	return resolved, nil
}

func frpsListenerAddresses(config FRPSConfig) []string {
	bind := config.BindAddr
	if bind == "" {
		bind = "0.0.0.0"
	}
	dialBind := bind
	if ip := net.ParseIP(bind); ip != nil && ip.IsUnspecified() {
		if ip.To4() != nil {
			dialBind = "127.0.0.1"
		} else {
			dialBind = "::1"
		}
	}
	return []string{
		net.JoinHostPort(dialBind, strconv.Itoa(config.BindPort)),
		net.JoinHostPort(dialBind, strconv.Itoa(config.VhostHTTPPort)),
		loopbackAddress(config.Admin),
	}
}

func checkFRPSPortsAvailable(config FRPSConfig) error {
	bind := config.BindAddr
	if bind == "" {
		bind = "0.0.0.0"
	}
	listenAddresses := []string{
		net.JoinHostPort(bind, strconv.Itoa(config.BindPort)),
		net.JoinHostPort(bind, strconv.Itoa(config.VhostHTTPPort)),
		loopbackAddress(config.Admin),
	}
	for _, address := range listenAddresses {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("required frps port is unavailable at %s: %w", address, err)
		}
		if err := listener.Close(); err != nil {
			return err
		}
	}
	return nil
}

func frpsListenersReady(config FRPSConfig) bool {
	for _, address := range frpsListenerAddresses(config) {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err != nil {
			return false
		}
		connection.Close()
	}
	return true
}

func verifyFRPSStopped(ctx context.Context, config FRPSConfig) error {
	for {
		closed := true
		for _, address := range frpsListenerAddresses(config) {
			connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
			if err == nil {
				connection.Close()
				closed = false
			}
		}
		if closed {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("frps process exited but one or more listeners remain open")
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func instanceExitError(instance *frpsInstance) error {
	instance.mu.RLock()
	defer instance.mu.RUnlock()
	if instance.exitErr == nil {
		return fmt.Errorf("process exited")
	}
	return instance.exitErr
}

func logTail(filename string, secrets ...string) string {
	file, err := os.Open(filename)
	if err != nil {
		return "unavailable"
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "unavailable"
	}
	start := info.Size() - 4096
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return "unavailable"
	}
	data, err := io.ReadAll(io.LimitReader(file, 4096))
	if err != nil {
		return "unavailable"
	}
	return redact(strings.TrimSpace(string(data)), secrets...)
}
