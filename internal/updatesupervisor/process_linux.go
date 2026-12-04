//go:build linux

package updatesupervisor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"debug/elf"

	"golang.org/x/sys/unix"

	"yunqiao/internal/autoupdate"
	"yunqiao/internal/buildinfo"
)

type VersionInfo = buildinfo.Info

type healthResponse struct {
	VersionInfo
	LaunchID string `json:"launch_id"`
	Ready    bool   `json:"ready"`
}

type childProcess struct {
	cmd      *exec.Cmd
	done     chan error
	expected string

	mu           sync.Mutex
	waitReturned bool
	groupSafe    bool
}

func (p *childProcess) PID() int           { return p.cmd.Process.Pid }
func (p *childProcess) Done() <-chan error { return p.done }

// executableMatchesLocked requires p.mu. Until the sole Wait goroutine reaps
// the leader while holding the same mutex, its PID and private PGID are stable.
func (p *childProcess) executableMatchesLocked(path string) bool {
	if p.waitReturned {
		return false
	}
	actual, err := os.Readlink(filepath.Join("/proc", fmt.Sprintf("%d", p.PID()), "exe"))
	return err == nil && actual == path
}

func (p *childProcess) ExecutableMatches(path string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.executableMatchesLocked(path)
}

func (p *childProcess) Terminate() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.waitReturned || !p.executableMatchesLocked(p.expected) {
		return os.ErrProcessDone
	}
	return p.cmd.Process.Signal(syscall.SIGTERM)
}

func (p *childProcess) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.waitReturned {
		return os.ErrProcessDone
	}
	return p.cmd.Process.Kill()
}

func (p *childProcess) killGroupLocked() error {
	if p.waitReturned || !p.groupSafe {
		return os.ErrProcessDone
	}
	return syscall.Kill(-p.PID(), syscall.SIGKILL)
}

func (p *childProcess) KillGroup() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killGroupLocked()
}

func waitExitWithoutReaping(pid int) error {
	for {
		var info unix.Siginfo
		var usage unix.Rusage
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, &usage)
		if err == nil {
			return nil
		}
		if err != unix.EINTR {
			return err
		}
	}
}

func (p *childProcess) wait() {
	// Never hold p.mu while blocked in waitid: stop must be able to signal the
	// owned child. Once waitid observes an unreaped exit, Wait and every numeric
	// PGID signal are serialized by p.mu. The leader cannot be PID-reused until
	// this sole cmd.Wait path reaps it.
	observeErr := waitExitWithoutReaping(p.PID())
	p.mu.Lock()
	if observeErr != nil {
		p.groupSafe = false
	}
	var groupErr error
	if observeErr == nil {
		groupErr = p.killGroupLocked()
		if errors.Is(groupErr, unix.ESRCH) {
			groupErr = nil
		}
	}
	waitErr := p.cmd.Wait()
	p.waitReturned = true
	p.groupSafe = false
	p.mu.Unlock()

	result := waitErr
	if safetyErr := errors.Join(observeErr, groupErr); safetyErr != nil {
		// Do not wrap ExitError here: stop must surface failed private-group
		// cleanup rather than mistaking it for an expected SIGTERM exit.
		result = fmt.Errorf("private child wait/group cleanup failed: %w (child wait result: %v)", safetyErr, waitErr)
	}
	p.done <- result
	close(p.done)
}

type linuxProcessStarter struct{}

func processCredential(uid, gid int) *syscall.Credential {
	if os.Geteuid() != 0 {
		// A non-root supervisor may only use its own identity. Supplying a
		// Credential even for that same identity can still fail in setgroups.
		return nil
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
}

func (linuxProcessStarter) Start(ctx context.Context, spec ProcessSpec) (ChildProcess, error) {
	if !filepath.IsAbs(spec.Binary) || !filepath.IsAbs(spec.Dir) {
		return nil, fmt.Errorf("child binary and directory must be absolute")
	}
	if err := rejectSymlinkComponents(spec.Binary, false); err != nil {
		return nil, err
	}
	command := exec.Command(spec.Binary, spec.Args...)
	command.Dir = spec.Dir
	command.Env = append([]string(nil), spec.Env...)
	command.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true, Pdeathsig: syscall.SIGKILL,
		Credential: processCredential(spec.UID, spec.GID),
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	process := &childProcess{cmd: command, done: make(chan error, 1), expected: spec.Binary, groupSafe: true}
	go process.wait()
	return process, nil
}

func schemaForRole(role string) string {
	if role == "manager" {
		return "manager-m1-http-tcp-private-ledger-6"
	}
	return "connector-local-state-syncmodel-1-credential-1"
}

func expectedInfo(cfg Config, manifest autoupdate.Manifest, asset autoupdate.Asset) VersionInfo {
	return VersionInfo{
		App: "yunqiao", Role: cfg.Role, Version: manifest.Version, Commit: manifest.Commit,
		ReleaseSeq: manifest.ReleaseSeq, OS: "linux", Arch: runtime.GOARCH, DataSchema: asset.DataSchema,
	}
}

func hashRegularExecutable(path string) (string, error) {
	if err := rejectSymlinkComponents(path, false); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 || fileUID(info) != trustedUID() {
		return "", fmt.Errorf("unsafe release executable %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func verifyELFArchitecture(path string) error {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return fmt.Errorf("unsupported linux architecture %s", runtime.GOARCH)
	}
	file, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("open ELF %s: %w", path, err)
	}
	defer file.Close()
	if file.Class != elf.ELFCLASS64 || file.Type != elf.ET_EXEC && file.Type != elf.ET_DYN {
		return fmt.Errorf("unexpected ELF class/type for %s", path)
	}
	expected := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		expected = elf.EM_AARCH64
	}
	if file.Machine != expected {
		return fmt.Errorf("ELF machine %s for %s, want %s", file.Machine, path, expected)
	}
	return nil
}

type cappedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > b.limit {
		remaining := b.limit - b.buffer.Len()
		if remaining > 0 {
			_, _ = b.buffer.Write(p[:remaining])
		}
		return 0, fmt.Errorf("process output exceeds %d bytes", b.limit)
	}
	return b.buffer.Write(p)
}

func runVersionPreflight(ctx context.Context, cfg Config, release string, binary string) (VersionInfo, error) {
	preflightCtx, cancel := context.WithTimeout(ctx, cfg.HealthTimeout)
	defer cancel()
	command := exec.CommandContext(preflightCtx, binary, "--version")
	command.Dir = release
	command.Env = minimalChildEnvironment("", "")
	command.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true, Pdeathsig: syscall.SIGKILL,
		Credential: processCredential(cfg.ChildUID, cfg.ChildGID),
	}
	stdout := &cappedBuffer{limit: 64 * 1024}
	stderr := &cappedBuffer{limit: 16 * 1024}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		if preflightCtx.Err() != nil {
			return VersionInfo{}, fmt.Errorf("candidate --version timed out: %w", preflightCtx.Err())
		}
		return VersionInfo{}, fmt.Errorf("candidate --version failed: %w: %s", err, strings.TrimSpace(stderr.buffer.String()))
	}
	var info VersionInfo
	if err := decodeStrictJSON(stdout.buffer.Bytes(), &info); err != nil {
		return VersionInfo{}, fmt.Errorf("candidate --version must be only one JSON object: %w", err)
	}
	return info, nil
}

func preflightRelease(ctx context.Context, cfg Config, release string, manifest autoupdate.Manifest, asset autoupdate.Asset) (Release, error) {
	if asset.DataSchema != schemaForRole(cfg.Role) {
		return Release{}, fmt.Errorf("INCOMPATIBLE UPDATE data_schema %q for role %s", asset.DataSchema, cfg.Role)
	}
	versionPath := filepath.Join(release, "yunqiao-version")
	if err := requireTrustedFileMode(versionPath, 0o444); err != nil {
		return Release{}, err
	}
	versionRaw, err := secureReadFile(versionPath, 128, trustedUID())
	if err != nil {
		return Release{}, err
	}
	if string(versionRaw) != manifest.Version+"\n" {
		return Release{}, fmt.Errorf("package yunqiao-version does not equal signed tag")
	}
	binary := filepath.Join(release, "bin", "yunqiao-"+cfg.Role)
	engine := filepath.Join(release, "bin", "frps")
	if cfg.Role == "connector" {
		engine = filepath.Join(release, "bin", "frpc")
	}
	for _, path := range []string{binary, engine} {
		if _, err := hashRegularExecutable(path); err != nil {
			return Release{}, err
		}
		if err := verifyELFArchitecture(path); err != nil {
			return Release{}, err
		}
	}
	info, err := runVersionPreflight(ctx, cfg, release, binary)
	if err != nil {
		return Release{}, err
	}
	if info != expectedInfo(cfg, manifest, asset) {
		return Release{}, fmt.Errorf("candidate --version identity mismatch: got %+v want %+v", info, expectedInfo(cfg, manifest, asset))
	}
	appHash, err := hashRegularExecutable(binary)
	if err != nil {
		return Release{}, err
	}
	engineHash, err := hashRegularExecutable(engine)
	if err != nil {
		return Release{}, err
	}
	return Release{
		Version: manifest.Version, ReleaseSeq: manifest.ReleaseSeq, Commit: manifest.Commit,
		DataSchema: asset.DataSchema, AppSHA256: appHash, EngineSHA256: engineHash,
	}, nil
}

func loadInstalledRelease(ctx context.Context, cfg Config, id string, keyBytes []byte) (Release, error) {
	if _, err := releaseTarget(id); err != nil {
		return Release{}, err
	}
	release := filepath.Join(cfg.Root, "releases", id)
	if err := ensureTrustedDirectory(release, 0o555, false); err != nil {
		return Release{}, err
	}
	manifestPath := filepath.Join(release, "update-manifest.json")
	signaturePath := filepath.Join(release, "update-manifest.sig")
	if err := requireTrustedFileMode(manifestPath, 0o444); err != nil {
		return Release{}, err
	}
	if err := requireTrustedFileMode(signaturePath, 0o444); err != nil {
		return Release{}, err
	}
	raw, err := secureReadFile(manifestPath, 128*1024, trustedUID())
	if err != nil {
		return Release{}, err
	}
	signature, err := secureReadFile(signaturePath, 64, trustedUID())
	if err != nil {
		return Release{}, err
	}
	var timing autoupdate.Manifest
	if err := decodeStrictJSON(raw, &timing); err != nil {
		return Release{}, err
	}
	// Verify at a time inside the signed validity window. Installed releases do
	// not stop merely because their update advertisement has since expired.
	validationTime := timing.PublishedAt.Add(timing.ExpiresAt.Sub(timing.PublishedAt) / 2)
	manifest, err := autoupdate.VerifyManifest(raw, signature, keyBytes, validationTime)
	if err != nil {
		return Release{}, fmt.Errorf("installed manifest verification: %w", err)
	}
	asset, err := manifest.Select(cfg.Role, "linux", runtime.GOARCH)
	if err != nil {
		return Release{}, err
	}
	digestBytes := sha256.Sum256(raw)
	digest := hex.EncodeToString(digestBytes[:])
	if id != manifest.Version+"-"+digest[:16] {
		return Release{}, fmt.Errorf("current release id does not match signed manifest")
	}
	record, err := preflightRelease(ctx, cfg, release, manifest, asset)
	if err != nil {
		return Release{}, err
	}
	record.ID, record.ManifestSHA256 = id, digest
	return record, nil
}

func newLaunch() (string, error) {
	random := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return "", err
	}
	return hex.EncodeToString(random), nil
}

func minimalChildEnvironment(socket, launch string) []string {
	allowed := map[string]bool{
		"PATH": true, "HOME": true, "LANG": true, "LC_ALL": true, "TZ": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	}
	environment := make([]string, 0, 12)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		businessValue := strings.HasPrefix(name, "YUNQIAO_") && !strings.HasPrefix(name, "YUNQIAO_UPDATE_")
		if allowed[name] && !strings.HasPrefix(name, "YUNQIAO_") || socket != "" && businessValue {
			environment = append(environment, entry)
		}
	}
	if socket != "" {
		environment = append(environment, HealthSocketEnvironment+"="+socket, LaunchIDEnvironment+"="+launch)
	}
	return environment
}

type runningChild struct {
	process  ChildProcess
	record   Release
	binary   string
	runDir   string
	runRel   string
	dataRoot *os.Root
	launch   string
	info     VersionInfo
}

func (s *Supervisor) startChild(ctx context.Context, record Release) (*runningChild, error) {
	release := filepath.Join(s.cfg.Root, "releases", record.ID)
	binary := filepath.Join(release, "bin", "yunqiao-"+s.cfg.Role)
	launch, err := newLaunch()
	if err != nil {
		return nil, err
	}
	dataRoot, err := openDataAnchor(s.cfg)
	if err != nil {
		return nil, err
	}
	runRel := filepath.Join("run", "l-"+launch[:16])
	runDir := filepath.Join(s.cfg.DataDir, runRel)
	cleanupAnchor := true
	defer func() {
		if cleanupAnchor {
			_ = removeAnchoredRunDir(dataRoot, runRel)
			_ = dataRoot.Close()
		}
	}()
	if err := createAnchoredRunDir(dataRoot, runRel, s.cfg); err != nil {
		return nil, err
	}
	socket := filepath.Join(runDir, "health.sock")
	if len(socket) >= 100 {
		return nil, fmt.Errorf("Unix health socket path is too long")
	}
	process, err := s.starter.Start(ctx, ProcessSpec{
		Binary: binary, Dir: release, Args: s.cfg.expandedArgs(release),
		Env: minimalChildEnvironment(socket, launch), UID: s.cfg.ChildUID, GID: s.cfg.ChildGID,
	})
	if err != nil {
		return nil, err
	}
	child := &runningChild{process: process, record: record, binary: binary, runDir: runDir, runRel: runRel, dataRoot: dataRoot, launch: launch, info: expectedInfo(s.cfg, autoupdate.Manifest{
		App: "yunqiao", Version: record.Version, Commit: record.Commit, ReleaseSeq: record.ReleaseSeq,
	}, autoupdate.Asset{DataSchema: record.DataSchema})}
	cleanupAnchor = false
	// Register ownership before health so every later error path has an outer
	// defer that can retry cleanup if the first stop/Wait itself fails.
	s.setActive(child)
	if err := s.waitHealthy(ctx, child); err != nil {
		stopErr := s.stopProcess(process)
		var cleanupErr error
		if stopErr == nil {
			cleanupErr = child.cleanupRun()
			s.setActive(nil)
		}
		return nil, errors.Join(err, stopErr, cleanupErr)
	}
	return child, nil
}

func (c *runningChild) cleanupRun() error {
	if c == nil || c.dataRoot == nil {
		return nil
	}
	removeErr := removeAnchoredRunDir(c.dataRoot, c.runRel)
	closeErr := c.dataRoot.Close()
	c.dataRoot = nil
	return errors.Join(removeErr, closeErr)
}

func (s *Supervisor) waitHealthy(ctx context.Context, child *runningChild) error {
	healthCtx, cancel := context.WithTimeout(ctx, s.cfg.HealthTimeout)
	defer cancel()
	socket := filepath.Join(child.runDir, "health.sock")
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	successes := 0
	var lastHealthErr error
	for {
		if !child.process.ExecutableMatches(child.binary) {
			return fmt.Errorf("child exited or /proc executable changed before health")
		}
		if err := s.validateHealthSocket(child); err != nil {
			// ListenUnix exposes the path before the app can chmod it. Never dial
			// an unsafe socket, but allow this initialization transient to settle.
			lastHealthErr = err
			successes = 0
		} else if err := healthOnce(healthCtx, client, child); err == nil {
			successes++
			lastHealthErr = nil
			if successes >= s.soakCount {
				return nil
			}
		} else {
			lastHealthErr = err
			successes = 0
		}
		select {
		case err := <-child.process.Done():
			return fmt.Errorf("child exited during health: %v", err)
		case <-healthCtx.Done():
			return fmt.Errorf("Unix health handshake failed (last error: %v): %w", lastHealthErr, healthCtx.Err())
		case <-time.After(s.healthPoll):
		}
	}
}

func (s *Supervisor) validateHealthSocket(child *runningChild) error {
	if child.dataRoot == nil {
		return fmt.Errorf("child data anchor is closed")
	}
	if err := validateAnchoredChildDirectory(child.dataRoot, child.runRel, s.cfg); err != nil {
		return err
	}
	socket := filepath.Join(child.runRel, "health.sock")
	info, err := child.dataRoot.Lstat(socket)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 || fileUID(info) != s.cfg.ChildUID || fileGID(info) != s.cfg.ChildGID {
		return fmt.Errorf("health socket must be child-owned 0600 Unix socket")
	}
	return nil
}

func healthOnce(ctx context.Context, client *http.Client, child *runningChild) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/health", nil)
	if err != nil {
		return err
	}
	request.Header.Set("X-Yunqiao-Launch-ID", child.launch)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health status %s", response.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 128*1024+1))
	if err != nil || len(raw) > 128*1024 {
		return fmt.Errorf("invalid health response size")
	}
	var health healthResponse
	if err := decodeStrictJSON(raw, &health); err != nil {
		return err
	}
	if !health.Ready || health.LaunchID != child.launch || health.VersionInfo != child.info {
		return fmt.Errorf("health identity/ready/launch mismatch")
	}
	if !child.process.ExecutableMatches(child.binary) {
		return fmt.Errorf("child is not live expected release binary")
	}
	return nil
}

func (s *Supervisor) stopProcess(process ChildProcess) error {
	if process == nil {
		return nil
	}
	select {
	case err := <-process.Done():
		if err != nil && !isExpectedStopError(err) {
			return err
		}
		return nil
	default:
	}
	_ = process.Terminate()
	timer := time.NewTimer(s.cfg.StopTimeout)
	defer timer.Stop()
	select {
	case err := <-process.Done():
		if err != nil && !isExpectedStopError(err) {
			return err
		}
		return nil
	case <-timer.C:
	}
	// Only this owned, still-live child and its private PGID are signalled.
	groupErr := process.KillGroup()
	killErr := process.Kill()
	select {
	case err := <-process.Done():
		if err != nil && !isExpectedStopError(err) {
			return errors.Join(groupErr, killErr, err)
		}
		return nil
	case <-time.After(5 * time.Second):
		return fmt.Errorf("owned child Wait did not return after Kill: %w", ErrRecoveryRequired)
	}
}

func isExpectedStopError(err error) bool {
	var exitError *exec.ExitError
	return errors.As(err, &exitError)
}

func (s *Supervisor) stopChild(child *runningChild) error {
	if child == nil {
		return nil
	}
	err := s.stopProcess(child.process)
	cleanupErr := child.cleanupRun()
	return errors.Join(err, cleanupErr)
}
