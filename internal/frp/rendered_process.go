package frp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	renderedTokenEnv      = "YUNQIAO_PRIVATE_TOKEN"
	renderedPluginEnv     = "YUNQIAO_PRIVATE_PLUGIN"
	renderedAdminEnv      = "YUNQIAO_PRIVATE_ADMIN"
	renderedCredentialEnv = "YUNQIAO_PRIVATE_CREDENTIAL"
	renderedGrantEnv      = "YUNQIAO_PRIVATE_GRANT_SECRET"

	maxRenderedProcessConfig = 1 << 20
	maxRenderedProcessSecret = 16 << 10
)

var (
	ErrRenderedProcessClosed  = errors.New("private rendered process runner is closed")
	ErrRenderedProcessExists  = errors.New("private rendered process handle already exists; stop it before starting again")
	ErrRenderedProcessSecrets = errors.New("invalid private rendered process secrets")
)

// PrivateProcessRole selects the official executable and its independent secret
// contract. It does not assert that a proxy or visitor is connected.
type PrivateProcessRole string

const (
	PrivateProcessProvider PrivateProcessRole = "provider"
	PrivateProcessVisitor  PrivateProcessRole = "visitor"
	PrivateProcessServer   PrivateProcessRole = "server"
)

// RenderedProcessInput is the explicit engine boundary for a private renderer's
// output. Config is TOML without plaintext secrets. SecretJSON is consumed only
// in memory and is never persisted by this runner.
type RenderedProcessInput struct {
	Config     string
	SecretJSON []byte
}

// RenderedProcessConfig owns one new, private WorkDir. The directory must not
// already exist: the runner never chmods or reuses an existing directory.
type RenderedProcessConfig struct {
	Role          PrivateProcessRole
	BinaryPath    string
	WorkDir       string
	VerifyTimeout time.Duration
	StopTimeout   time.Duration
}

type renderedProcess struct {
	cmd        *exec.Cmd
	done       chan struct{}
	configName string
}

// RenderedProcessRunner is a low-level, no-restart official frp process owner.
// Start success means only that the OS process was started. Running reports
// process liveness, never STCP/proxy connectivity or public reachability.
//
// The Start context owns the started process lifetime. Cancellation activates a
// watcher whose Stop performs synchronous kill+wait cleanup; because canceling a
// context cannot return an error, callers requiring confirmation should call Stop.
// Stop does not report success until the process has been reaped and its config
// was removed. A naturally exited handle remains retained until Stop, so exit 0
// cannot cause an implicit restart or be mistaken for a healthy proxy.
type RenderedProcessRunner struct {
	config RenderedProcessConfig
	root   *os.Root

	op sync.Mutex
	mu sync.RWMutex
	// process remains non-nil after natural exit until Stop reconciles it.
	process *renderedProcess
	closed  bool
}

func NewRenderedProcessRunner(config RenderedProcessConfig) (*RenderedProcessRunner, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("private rendered process fd-bound config requires Linux; %s is unsupported", runtime.GOOS)
	}
	expectedBinary := "frpc"
	switch config.Role {
	case PrivateProcessProvider, PrivateProcessVisitor:
	case PrivateProcessServer:
		expectedBinary = "frps"
	default:
		return nil, fmt.Errorf("invalid private rendered process role")
	}
	if err := validateAbsolutePath(config.BinaryPath, "private frp binary"); err != nil {
		return nil, err
	}
	if filepath.Base(config.BinaryPath) != expectedBinary {
		return nil, fmt.Errorf("private process role requires official %s", expectedBinary)
	}
	if config.WorkDir == "" || !filepath.IsAbs(config.WorkDir) || filepath.Clean(config.WorkDir) != config.WorkDir || config.WorkDir == "/" {
		return nil, fmt.Errorf("private process work directory must be a clean non-root absolute path")
	}
	if config.VerifyTimeout == 0 {
		config.VerifyTimeout = 5 * time.Second
	}
	if config.StopTimeout == 0 {
		config.StopTimeout = 5 * time.Second
	}
	if config.VerifyTimeout < 0 || config.StopTimeout < 0 {
		return nil, fmt.Errorf("private rendered process timeouts must be positive")
	}
	root, err := createRenderedProcessDirectory(config.WorkDir)
	if err != nil {
		return nil, err
	}
	return &RenderedProcessRunner{config: config, root: root}, nil
}

// Start verifies the exact official version and configuration before starting
// one process. A retained live or exited handle rejects every concurrent or
// repeated Start. SecretJSON must contain exactly the role's fixed env allowlist.
func (r *RenderedProcessRunner) Start(ctx context.Context, input RenderedProcessInput) (returnErr error) {
	if ctx == nil {
		return fmt.Errorf("private rendered process start context is required")
	}
	r.op.Lock()
	defer r.op.Unlock()
	r.mu.RLock()
	closed := r.closed
	existing := r.process
	r.mu.RUnlock()
	if closed {
		return ErrRenderedProcessClosed
	}
	if existing != nil {
		return ErrRenderedProcessExists
	}
	env, err := parseRenderedProcessSecrets(r.config.Role, input.SecretJSON)
	if err != nil {
		return err
	}
	// These slices only drop Go references; Go cannot promise complete wiping of
	// immutable string data or every temporary copy made by the runtime.
	defer clear(env)
	if input.Config == "" || len(input.Config) > maxRenderedProcessConfig || !utf8.ValidString(input.Config) {
		return fmt.Errorf("invalid private rendered process config")
	}
	for _, entry := range env {
		_, secret, _ := strings.Cut(entry, "=")
		if secret != "" && strings.Contains(input.Config, secret) {
			return fmt.Errorf("private rendered config contains a plaintext secret")
		}
	}
	if err := r.verifyRenderedBinary(ctx); err != nil {
		return err
	}
	configName := "private-frpc.toml"
	if r.config.Role == PrivateProcessServer {
		configName = "private-frps.toml"
	}
	if err := r.createRenderedConfig(configName, input.Config); err != nil {
		return err
	}
	retainConfig := false
	defer func() {
		if !retainConfig {
			_ = r.root.Remove(configName)
		}
	}()
	if err := r.verifyRenderedConfig(ctx, configName, env); err != nil {
		return err
	}
	configFile, err := r.openRenderedConfig(configName)
	if err != nil {
		return err
	}
	command := exec.Command(r.config.BinaryPath, "--strict-config=true", "-c", "/proc/self/fd/3")
	command.Env = append([]string(nil), env...)
	command.ExtraFiles = []*os.File{configFile}
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		command.Env = nil
		command.ExtraFiles = nil
		_ = configFile.Close()
		return fmt.Errorf("start private official process: %w", err)
	}
	// The child received its own env and fd copies during exec. Do not retain the
	// plaintext env or parent config fd in Cmd for the rest of the process life.
	command.Env = nil
	command.ExtraFiles = nil
	_ = configFile.Close()
	process := &renderedProcess{cmd: command, done: make(chan struct{}), configName: configName}
	r.mu.Lock()
	r.process = process
	r.mu.Unlock()
	retainConfig = true
	go func() {
		// Wait is the sole reaper. Output is discarded, so an exit error cannot
		// carry secret-bearing process logs into this package's errors.
		_ = command.Wait()
		close(process.done)
	}()
	if err := ctx.Err(); err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), r.config.StopTimeout)
		stopErr := r.stopProcessLocked(stopCtx, process)
		cancel()
		if stopErr != nil {
			return fmt.Errorf("private process start canceled (%v); cleanup failed: %w", err, stopErr)
		}
		return err
	}
	go r.watchRenderedProcess(ctx, process)
	return nil
}

func (r *RenderedProcessRunner) watchRenderedProcess(ctx context.Context, process *renderedProcess) {
	select {
	case <-ctx.Done():
		// Do not hold the caller's canceled context while performing mandatory
		// kill+wait cleanup. stopProcessLocked serializes with explicit Stop.
		stopCtx, cancel := context.WithTimeout(context.Background(), r.config.StopTimeout)
		_ = r.stopSpecific(stopCtx, process)
		cancel()
	case <-process.done:
	}
}

// Stop sends SIGTERM, escalates on StopTimeout or context cancellation, and
// synchronously waits for the sole Wait goroutine. If the kernel refuses Kill,
// the unreaped handle is retained so a later Stop can retry; success is never
// reported merely because cleanup was scheduled asynchronously.
func (r *RenderedProcessRunner) Stop(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("private rendered process stop context is required")
	}
	r.op.Lock()
	defer r.op.Unlock()
	r.mu.RLock()
	process := r.process
	r.mu.RUnlock()
	if process == nil {
		return nil
	}
	return r.stopProcessLocked(ctx, process)
}

func (r *RenderedProcessRunner) stopSpecific(ctx context.Context, expected *renderedProcess) error {
	r.op.Lock()
	defer r.op.Unlock()
	r.mu.RLock()
	current := r.process
	r.mu.RUnlock()
	if current != expected {
		return nil
	}
	return r.stopProcessLocked(ctx, expected)
}

// stopProcessLocked requires r.op. It retains an exited process on config
// cleanup failure too, allowing a repeated Stop to finish reconciliation.
func (r *RenderedProcessRunner) stopProcessLocked(ctx context.Context, process *renderedProcess) error {
	if err := terminateRenderedProcess(ctx, process, r.config.StopTimeout); err != nil {
		return err
	}
	if err := r.root.Remove(process.configName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove private rendered config after process exit: %w", err)
	}
	r.mu.Lock()
	if r.process == process {
		r.process = nil
	}
	r.mu.Unlock()
	return nil
}

func terminateRenderedProcess(ctx context.Context, process *renderedProcess, timeout time.Duration) error {
	select {
	case <-process.done:
		return nil
	default:
	}
	if err := process.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		select {
		case <-process.done:
			return nil
		default:
		}
		return killAndWaitRenderedProcess(process)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-process.done:
		return nil
	case <-ctx.Done():
		return killAndWaitRenderedProcess(process)
	case <-timer.C:
		return killAndWaitRenderedProcess(process)
	}
}

func killAndWaitRenderedProcess(process *renderedProcess) error {
	if err := process.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		select {
		case <-process.done:
			return nil
		default:
			return fmt.Errorf("kill private rendered process: %w", err)
		}
	}
	<-process.done
	return nil
}

// Running reports only whether the managed OS process has not exited.
func (r *RenderedProcessRunner) Running() bool {
	r.mu.RLock()
	process := r.process
	r.mu.RUnlock()
	if process == nil {
		return false
	}
	select {
	case <-process.done:
		return false
	default:
		return true
	}
}

// PID returns zero for a naturally exited or fully stopped process.
func (r *RenderedProcessRunner) PID() int {
	r.mu.RLock()
	process := r.process
	r.mu.RUnlock()
	if process == nil {
		return 0
	}
	select {
	case <-process.done:
		return 0
	default:
		return process.cmd.Process.Pid
	}
}

// Close is idempotent after successful cleanup. It stops any retained process
// before closing the owned directory handle and permanently disables Start.
func (r *RenderedProcessRunner) Close(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("private rendered process close context is required")
	}
	r.op.Lock()
	defer r.op.Unlock()
	r.mu.RLock()
	process := r.process
	closed := r.closed
	r.mu.RUnlock()
	if process != nil {
		if err := r.stopProcessLocked(ctx, process); err != nil {
			return err
		}
	}
	if closed && r.root == nil {
		return nil
	}
	if !closed {
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
	}
	if err := r.root.Close(); err != nil {
		return fmt.Errorf("close private rendered process directory: %w", err)
	}
	r.root = nil
	return nil
}

func parseRenderedProcessSecrets(role PrivateProcessRole, data []byte) ([]string, error) {
	if len(data) == 0 || len(data) > maxRenderedProcessSecret {
		return nil, ErrRenderedProcessSecrets
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, ErrRenderedProcessSecrets
	}
	values := make(map[string]string, 5)
	defer clear(values)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, ErrRenderedProcessSecrets
		}
		key, ok := token.(string)
		if !ok || !renderedSecretKeyAllowed(role, key) {
			return nil, ErrRenderedProcessSecrets
		}
		if _, duplicate := values[key]; duplicate {
			return nil, ErrRenderedProcessSecrets
		}
		var value string
		if err := decoder.Decode(&value); err != nil || !validRenderedProcessSecret(value) {
			return nil, ErrRenderedProcessSecrets
		}
		values[key] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, ErrRenderedProcessSecrets
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrRenderedProcessSecrets
	}
	required := []string{renderedTokenEnv, renderedCredentialEnv, renderedGrantEnv}
	allowedOrder := []string{renderedTokenEnv, renderedCredentialEnv, renderedGrantEnv, renderedAdminEnv}
	if role == PrivateProcessServer {
		required = []string{renderedTokenEnv, renderedPluginEnv}
		allowedOrder = []string{renderedTokenEnv, renderedPluginEnv, renderedAdminEnv}
	}
	for _, key := range required {
		if values[key] == "" {
			return nil, ErrRenderedProcessSecrets
		}
	}
	seenValues := make([]string, 0, len(values))
	for _, value := range values {
		for _, seen := range seenValues {
			if strings.EqualFold(value, seen) {
				return nil, ErrRenderedProcessSecrets
			}
		}
		seenValues = append(seenValues, value)
	}
	env := make([]string, 0, len(values))
	for _, key := range allowedOrder {
		if value := values[key]; value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env, nil
}

func renderedSecretKeyAllowed(role PrivateProcessRole, key string) bool {
	switch key {
	case renderedTokenEnv, renderedAdminEnv:
		return true
	case renderedPluginEnv:
		return role == PrivateProcessServer
	case renderedCredentialEnv, renderedGrantEnv:
		return role == PrivateProcessProvider || role == PrivateProcessVisitor
	default:
		return false
	}
}

func validRenderedProcessSecret(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range []byte(value) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// verifyRenderedBinary is private rather than VerifyBinary because even the
// --version child must not inherit the manager's unrestricted environment.
func (r *RenderedProcessRunner) verifyRenderedBinary(ctx context.Context) error {
	info, err := os.Lstat(r.config.BinaryPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0100 == 0 || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("private frp executable must be a non-symlink regular executable")
	}
	verifyCtx, cancel := context.WithTimeout(ctx, r.config.VerifyTimeout)
	defer cancel()
	command := exec.CommandContext(verifyCtx, r.config.BinaryPath, "--version")
	command.Env = []string{}
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	err = command.Run()
	if verifyCtx.Err() != nil {
		return fmt.Errorf("private frp version verification canceled: %w", verifyCtx.Err())
	}
	if err != nil {
		return fmt.Errorf("private frp version verification failed: %w", err)
	}
	if output.String() != EngineVersion && output.String() != EngineVersion+"\n" {
		return fmt.Errorf("private frp version mismatch")
	}
	return nil
}

func (r *RenderedProcessRunner) verifyRenderedConfig(ctx context.Context, configName string, env []string) error {
	configFile, err := r.openRenderedConfig(configName)
	if err != nil {
		return err
	}
	defer configFile.Close()
	verifyCtx, cancel := context.WithTimeout(ctx, r.config.VerifyTimeout)
	defer cancel()
	command := exec.CommandContext(verifyCtx, r.config.BinaryPath, "verify", "--strict-config=true", "-c", "/proc/self/fd/3")
	command.Env = append([]string(nil), env...)
	command.ExtraFiles = []*os.File{configFile}
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	err = command.Run()
	command.Env = nil
	command.ExtraFiles = nil
	if verifyCtx.Err() != nil {
		return fmt.Errorf("private frp config verification canceled: %w", verifyCtx.Err())
	}
	if err != nil {
		// Output is deliberately discarded: frp errors can contain expanded env.
		return fmt.Errorf("private official frp config verify failed: %w", err)
	}
	return nil
}

func (r *RenderedProcessRunner) createRenderedConfig(name, config string) (returnErr error) {
	file, err := r.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create exclusive private rendered config: %w", err)
	}
	defer func() {
		_ = file.Close()
		if returnErr != nil {
			_ = r.root.Remove(name)
		}
	}()
	info, err := file.Stat()
	if err != nil || !renderedRegularFile(info, 0600) {
		return fmt.Errorf("unsafe private rendered config file")
	}
	if _, err := io.WriteString(file, config); err != nil {
		return fmt.Errorf("write private rendered config: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync private rendered config: %w", err)
	}
	info, err = file.Stat()
	if err != nil || !renderedRegularFile(info, 0600) || info.Size() != int64(len(config)) {
		return fmt.Errorf("private rendered config verification failed")
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close private rendered config: %w", err)
	}
	return nil
}

func (r *RenderedProcessRunner) openRenderedConfig(name string) (*os.File, error) {
	before, err := r.root.Lstat(name)
	if err != nil || !renderedRegularFile(before, 0600) {
		return nil, fmt.Errorf("unsafe private rendered config pathname")
	}
	file, err := r.root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open private rendered config: %w", err)
	}
	opened, err := file.Stat()
	if err != nil || !renderedRegularFile(opened, 0600) || !os.SameFile(before, opened) {
		file.Close()
		return nil, fmt.Errorf("private rendered config changed while opening")
	}
	after, err := r.root.Lstat(name)
	if err != nil || !renderedRegularFile(after, 0600) || !os.SameFile(opened, after) {
		file.Close()
		return nil, fmt.Errorf("private rendered config pathname changed while opening")
	}
	return file, nil
}

func renderedRegularFile(info os.FileInfo, mode os.FileMode) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm() == mode && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky|os.ModeSymlink) == 0
}

// createRenderedProcessDirectory creates only the final path component. Parent
// traversal uses directory handles plus no-symlink/SameFile checks; after this
// returns, all config operations remain on the opened directory even if its name
// or an ancestor is renamed and replaced. The config is later passed by fd too.
func createRenderedProcessDirectory(path string) (_ *os.Root, returnErr error) {
	parent, err := openRenderedProcessParent(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	name := filepath.Base(path)
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, fmt.Errorf("create new private process work directory: %w", err)
	}
	keep := false
	var created os.FileInfo
	defer func() {
		if keep || created == nil {
			return
		}
		// Never remove a pre-existing or replaced caller directory. This identity
		// check is best effort against concurrent replacement; os.Root confines the
		// operation to the opened parent, and uncertainty leaves an empty directory.
		current, err := parent.Lstat(name)
		if err == nil && renderedPrivateDirectory(current) && os.SameFile(created, current) {
			_ = parent.Remove(name)
		}
	}()
	before, err := parent.Lstat(name)
	if err != nil || !renderedPrivateDirectory(before) {
		return nil, fmt.Errorf("unsafe new private process work directory")
	}
	created = before
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("open private process work directory: %w", err)
	}
	opened, openErr := root.Stat(".")
	after, statErr := parent.Lstat(name)
	if openErr != nil || statErr != nil || !renderedPrivateDirectory(opened) || !renderedPrivateDirectory(after) || !os.SameFile(before, opened) || !os.SameFile(opened, after) {
		root.Close()
		return nil, fmt.Errorf("private process work directory changed during creation")
	}
	keep = true
	return root, nil
}

func renderedPrivateDirectory(info os.FileInfo) bool {
	return info != nil && info.IsDir() && info.Mode().Perm() == 0700 && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky|os.ModeSymlink) == 0
}

func openRenderedProcessParent(path string) (*os.Root, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("private process parent must be a clean absolute path")
	}
	current, err := os.OpenRoot("/")
	if err != nil {
		return nil, fmt.Errorf("open filesystem root for private process: %w", err)
	}
	if path == "/" {
		return current, nil
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		before, err := current.Lstat(component)
		if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
			current.Close()
			return nil, fmt.Errorf("private process ancestor is missing, non-directory, or a symlink")
		}
		next, err := current.OpenRoot(component)
		if err != nil {
			current.Close()
			return nil, fmt.Errorf("open private process ancestor: %w", err)
		}
		opened, openErr := next.Stat(".")
		after, statErr := current.Lstat(component)
		if openErr != nil || statErr != nil || !opened.IsDir() || !after.IsDir() || after.Mode()&os.ModeSymlink != 0 || !os.SameFile(before, opened) || !os.SameFile(opened, after) {
			next.Close()
			current.Close()
			return nil, fmt.Errorf("private process ancestor changed during traversal")
		}
		_ = current.Close()
		current = next
	}
	return current, nil
}
