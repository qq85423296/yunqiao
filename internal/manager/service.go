package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
	"yunqiao/internal/endpoint"
	"yunqiao/internal/frp"
	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

// RelaySupervisor is the lifecycle surface used by the reconciler. The default
// implementation is frp.Supervisor; tests can use a process-free fake.
type RelaySupervisor interface {
	Start(context.Context, frp.FRPSConfig) error
	SetLifecycle(string, frp.Lifecycle) error
	Stop(context.Context, string) error
	Status(string) (frp.InstanceStatus, error)
	Statuses() []frp.InstanceStatus
	Close(context.Context) error
}

// PolicyPlugin is the manager-owned authorization cache for all relay instances.
type PolicyPlugin interface {
	UpdatePolicy(frp.Policy) error
	Revoke(string, uint64) error
	Policy(string) (frp.Policy, bool)
	Handler() http.Handler
}

// ServiceDependencies provides optional test hooks. Supplied stores become owned
// by the Service and are closed with it. Nil fields select production components.
type ServiceDependencies struct {
	ControlPlane       *controlplane.Service
	Channels           *channels.Store
	Supervisor         RelaySupervisor
	Plugin             PolicyPlugin
	Now                func() time.Time
	ReconcileInterval  time.Duration
	MonitorInterval    time.Duration
	DisableReconcile   bool
	SkipInitialRestore bool
}

// Service composes durable control state, desired channels, relay processes and
// the same-host server plugin. It owns the loopback plugin HTTP server, not the
// public manager HTTP server (which is owned by cmd/yunqiao-manager).
type Service struct {
	private    *privateStore
	config     Config
	control    *controlplane.Service
	channels   *channels.Store
	supervisor RelaySupervisor
	plugin     PolicyPlugin
	now        func() time.Time

	pluginServer *http.Server
	pluginAddr   string
	frpVersion   string
	frpSHA256    string
	passwordAuth *PasswordAuth

	configMu    sync.Mutex
	reconcileMu sync.Mutex
	mu          sync.RWMutex
	closed      bool
	closeErr    error
	closeOnce   sync.Once
	restoreErrs map[string]string
	lastGood    map[string]uint64

	ctx               context.Context
	cancel            context.CancelFunc
	wake              chan struct{}
	done              chan struct{}
	reconcileInterval time.Duration
	monitorInterval   time.Duration
	disableReconcile  bool
	skipInitial       bool

	externalProbeMu         sync.RWMutex
	externalProbes          map[string]ExternalProbe
	externalProbeGeneration map[string]uint64
	externalClient          *http.Client
	monitorWG               sync.WaitGroup

	launchMu     sync.Mutex
	launchGrants map[string]launchGrant

	syncMu sync.Mutex
	syncCh chan struct{}

	publicMu        sync.Mutex
	publicListeners map[string]map[int]*publicListener
	publicPrimary   map[string]int
}

// NewService opens both durable stores, starts the loopback plugin and restores
// active relay instances. Revoked/start-disabled tombstones are never started.
func NewService(config Config) (*Service, error) {
	return NewServiceWithDependencies(config, ServiceDependencies{})
}

// NewServiceWithDependencies is the injectable constructor used by unit tests.
func NewServiceWithDependencies(config Config, dependencies ServiceDependencies) (_ *Service, returnErr error) {
	config.ApplyDefaults()
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(config.WorkDir, 0700); err != nil {
		return nil, fmt.Errorf("create manager work directory: %w", err)
	}
	if err := os.Chmod(config.WorkDir, 0700); err != nil {
		return nil, fmt.Errorf("restrict manager work directory: %w", err)
	}

	control := dependencies.ControlPlane
	if control == nil {
		var err error
		control, err = controlplane.NewService(controlplane.ServiceConfig{
			PublicURL: config.PublicURL,
			Allocator: controlplane.AllocatorConfig{
				BindPortStart:      config.BindPortStart,
				VhostHTTPPortStart: config.VhostPortStart,
				RemotePortStart:    config.RemotePortStart,
				RemoteRangeSize:    config.RemoteRangeSize,
				MaxInstances:       config.MaxInstances,
			},
			DBPath:   config.DBPath,
			DBSecret: config.DBSecret,
			Now:      dependencies.Now,
		})
		if err != nil {
			return nil, fmt.Errorf("open control plane: %w", err)
		}
	}
	ownedControl := control
	defer func() {
		if returnErr != nil {
			_ = ownedControl.Close()
		}
	}()

	store := dependencies.Channels
	if store == nil {
		var err error
		store, err = channels.Open(config.DBPath)
		if err != nil {
			return nil, fmt.Errorf("open channel store: %w", err)
		}
	}
	ownedChannels := store
	defer func() {
		if returnErr != nil {
			_ = ownedChannels.Close()
		}
	}()

	now := dependencies.Now
	if now == nil {
		now = control.Now
	}
	private, err := openPrivateStore(config.DBPath, config.WorkDir, now)
	if err != nil {
		return nil, fmt.Errorf("open private ledger: %w", err)
	}
	defer func() {
		if returnErr != nil {
			_ = private.Close()
		}
	}()

	supervisor := dependencies.Supervisor
	if supervisor == nil {
		if config.SkipEngineStart {
			supervisor = newDisabledSupervisor()
		} else {
			var err error
			supervisor, err = frp.NewSupervisor(frp.SupervisorConfig{FRPSBinary: config.FRPSBinary, Now: dependencies.Now})
			if err != nil {
				return nil, fmt.Errorf("configure frps supervisor: %w", err)
			}
		}
	}
	ownedSupervisor := supervisor
	defer func() {
		if returnErr != nil {
			_ = ownedSupervisor.Close(context.Background())
		}
	}()

	plugin := dependencies.Plugin
	if plugin == nil {
		plugin = frp.NewServerPlugin(750 * time.Millisecond)
	}
	listener, err := net.Listen("tcp", config.PluginAddr)
	if err != nil {
		return nil, fmt.Errorf("listen for loopback frps plugin: %w", err)
	}
	pluginAddr := listener.Addr().String()
	pluginServer := &http.Server{
		Handler:           plugin.Handler(),
		ReadHeaderTimeout: 250 * time.Millisecond,
		ReadTimeout:       time.Second,
		WriteTimeout:      time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = pluginServer.Serve(listener)
	}()
	defer func() {
		if returnErr != nil {
			_ = pluginServer.Close()
			<-serveDone
		}
	}()

	version, sha256 := "", ""
	if config.FRPSBinary != "" {
		metadata, err := frp.VerifyBinary(context.Background(), config.FRPSBinary, 5*time.Second)
		if err != nil {
			return nil, fmt.Errorf("verify configured frps binary: %w", err)
		}
		version, sha256 = metadata.Version, metadata.SHA256
	}
	interval := dependencies.ReconcileInterval
	if interval <= 0 {
		interval = 1500 * time.Millisecond
	}
	monitorInterval := dependencies.MonitorInterval
	if monitorInterval <= 0 {
		monitorInterval = 60 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	service := &Service{
		config: config, control: control, channels: store, private: private,
		supervisor: supervisor, plugin: plugin, now: now,
		pluginServer: pluginServer, pluginAddr: pluginAddr,
		frpVersion: version, frpSHA256: sha256,
		restoreErrs: make(map[string]string), lastGood: make(map[string]uint64), ctx: ctx, cancel: cancel,
		wake: make(chan struct{}, 1), done: make(chan struct{}), syncCh: make(chan struct{}),
		publicListeners: make(map[string]map[int]*publicListener), publicPrimary: make(map[string]int),
		reconcileInterval: interval, monitorInterval: monitorInterval, disableReconcile: dependencies.DisableReconcile,
		externalProbes: make(map[string]ExternalProbe), externalProbeGeneration: make(map[string]uint64), externalClient: newExternalProbeClient(),
		launchGrants: make(map[string]launchGrant),
		skipInitial:  dependencies.SkipInitialRestore,
	}
	config.PluginAddr = pluginAddr
	service.config = config
	passwordAuth, err := LoadPasswordAuth(config.WorkDir)
	if err != nil {
		return nil, fmt.Errorf("load administrator authentication: %w", err)
	}
	service.passwordAuth = passwordAuth
	if passwordAuth.PublicURL != "" {
		service.config.PublicURL = passwordAuth.PublicURL
		service.config.RelayAddr = passwordAuth.RelayAddr
		if err := service.control.SetPublicURL(passwordAuth.PublicURL); err != nil {
			return nil, fmt.Errorf("restore public manager endpoint: %w", err)
		}
	}
	if !service.skipInitial {
		// One failed device must not prevent restoration of independent devices.
		// The per-device errors remain available through ReconcileErrors.
		_ = service.Reconcile(context.Background())
	}
	if !service.disableReconcile {
		go service.reconcileLoop()
	} else {
		close(service.done)
	}
	return service, nil
}

func (s *Service) reconcileLoop() {
	defer close(s.done)
	ticker := time.NewTicker(s.reconcileInterval)
	defer ticker.Stop()
	monitorTicker := time.NewTicker(s.monitorInterval)
	defer monitorTicker.Stop()
	s.scheduleExternalRecheck()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			_ = s.Reconcile(s.ctx)
		case <-monitorTicker.C:
			s.scheduleExternalRecheck()
		case <-s.wake:
			_ = s.Reconcile(s.ctx)
			s.scheduleExternalRecheck()
		}
	}
}

// RequestReconcile schedules an asynchronous full desired-state pass.
func (s *Service) RequestReconcile() {
	if s == nil || s.disableReconcile {
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// notifySync wakes every long poll without carrying secrets through a channel.
func (s *Service) notifySync() {
	if s == nil {
		return
	}
	s.syncMu.Lock()
	close(s.syncCh)
	s.syncCh = make(chan struct{})
	s.syncMu.Unlock()
}

func (s *Service) syncSignal() <-chan struct{} {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.syncCh
}

// ReconcileErrors returns safe per-device lifecycle errors from the latest pass.
func (s *Service) ReconcileErrors() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]string, len(s.restoreErrs))
	for deviceID, message := range s.restoreErrs {
		result[deviceID] = message
	}
	return result
}

// Reconcile converges each device independently. It never treats CloseProxy as
// desired state and never starts revoked, disabled or stop-intended instances.
func (s *Service) Reconcile(ctx context.Context) error {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return nil
	}
	devices := s.control.Devices()
	adminPorts := s.adminPorts(devices)
	var failures []error
	currentErrors := make(map[string]string)
	for _, device := range devices {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var err error
		if device.Status == "revoked" || device.StartDisabled || device.ControlRevoked {
			err = s.stopDevice(ctx, device)
		} else if device.Status == "active" && device.RelayInstance.DesiredState != "desired_stopped" {
			err = s.startDevice(ctx, device, adminPorts[device.DeviceID])
		}
		if err != nil {
			currentErrors[device.DeviceID] = redactLifecycleError(err, device.DeviceID)
			failures = append(failures, fmt.Errorf("device %s: %w", device.DeviceID, err))
		}
	}
	s.mu.Lock()
	s.restoreErrs = currentErrors
	s.mu.Unlock()
	return errors.Join(failures...)
}

func (s *Service) startDevice(ctx context.Context, device protocol.Device, adminPort int) error {
	envelope, err := s.BuildConfig(device.DeviceID)
	if err != nil {
		return err
	}
	dataToken, err := s.control.DataToken(device.DeviceID)
	if err != nil {
		return err
	}
	if adminPort == 0 {
		return fmt.Errorf("no stable Admin port is available")
	}
	policy := s.policyFor(device, envelope, dataToken)
	previousPolicy, hasPreviousPolicy := s.plugin.Policy(device.RelayInstance.RelayInstanceID)
	restartPorts := []int(nil)
	if hasPreviousPolicy {
		restartPorts = tcpRelayRestartPorts(previousPolicy, policy)
	}
	if err := s.plugin.UpdatePolicy(policy); err != nil {
		return fmt.Errorf("update relay policy: %w", err)
	}
	workDir := filepath.Join(s.config.WorkDir, "devices", device.DeviceID, "frps")
	notFoundPage, err := writeYunqiaoNotFoundPage(workDir)
	if err != nil {
		return fmt.Errorf("write Yunqiao 404 page: %w", err)
	}
	config := frp.FRPSConfig{
		DeviceID: device.DeviceID, RelayInstanceID: device.RelayInstance.RelayInstanceID,
		DataToken: dataToken, BindAddr: "0.0.0.0",
		BindPort: device.RelayInstance.BindPort, VhostHTTPPort: envelope.VhostHTTPPort, Custom404Page: notFoundPage,
		RemotePortRange:   frp.PortRange{Start: device.RelayInstance.RemotePortRange.Start, End: device.RelayInstance.RemotePortRange.End},
		MaxPortsPerClient: 32, WorkDir: workDir,
		Admin:     frp.AdminConfig{Address: "127.0.0.1", Port: adminPort, Username: "yunqiao", Password: s.derivedSecret("frps-admin-v1", device.DeviceID), Timeout: 2 * time.Second},
		Plugin:    frp.PluginConfig{Address: s.pluginAddr, Path: frp.PluginPath(device.RelayInstance.RelayInstanceID)},
		TLS:       frp.FRPSTLSConfig{Enabled: s.config.TLSCertFile != "", CertFile: s.config.TLSCertFile, KeyFile: s.config.TLSKeyFile},
		Lifecycle: frp.Lifecycle{DesiredState: "active", StartDisabled: false, RevocationEpoch: envelope.DataPlane.CredentialEpoch},
	}
	if len(restartPorts) > 0 {
		stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := s.supervisor.Stop(stopCtx, device.RelayInstance.RelayInstanceID); err != nil && !errors.Is(err, frp.ErrInstanceNotFound) {
			return fmt.Errorf("stop dedicated relay for TCP stream revocation: %w", err)
		}
		for _, port := range restartPorts {
			if err := waitForTCPPortClosed(stopCtx, device.RelayInstance.RelayInstanceID, port); err != nil {
				return err
			}
		}
	}
	if err := s.preparePublicListenerTransition(device.DeviceID, envelope.VhostHTTPPort); err != nil {
		return fmt.Errorf("prepare public listener transition: %w", err)
	}
	if err := s.supervisor.Start(ctx, config); err != nil {
		if !errors.Is(err, frp.ErrInstanceExists) {
			return fmt.Errorf("start device frps: %w", err)
		}
		// A changed listener configuration must stop and replace the old process;
		// it must not leave the previous public port running beside the new one.
		if stopErr := s.supervisor.Stop(ctx, device.RelayInstance.RelayInstanceID); stopErr != nil && !errors.Is(stopErr, frp.ErrInstanceNotFound) {
			return fmt.Errorf("stop relay before listener replacement: %w", stopErr)
		}
		for attempt := 0; attempt < 100; attempt++ {
			err = s.supervisor.Start(ctx, config)
			if err == nil {
				break
			}
			if !strings.Contains(err.Error(), "process handle still exists") {
				return fmt.Errorf("restart device frps with new listener: %w", err)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
		if err != nil {
			return fmt.Errorf("restart device frps with new listener: %w", err)
		}
	}
	if err := s.syncPublicListeners(device, envelope); err != nil {
		_ = s.stopDevice(ctx, device)
		return fmt.Errorf("start public port router: %w", err)
	}
	if err := s.reconcilePortLeases(ctx, device, envelope, adminPort); err != nil {
		return fmt.Errorf("reconcile TCP port leases: %w", err)
	}
	return nil
}

func (s *Service) stopDevice(ctx context.Context, device protocol.Device) error {
	relayID := device.RelayInstance.RelayInstanceID
	if err := s.stopPublicListeners(device.DeviceID); err != nil {
		return fmt.Errorf("stop public listeners: %w", err)
	}
	epoch := device.RevocationEpoch
	policy, exists := s.plugin.Policy(relayID)
	if device.Status == "revoked" || device.ControlRevoked {
		switch {
		case exists && policy.Revoked && policy.RevocationEpoch >= epoch:
			// Idempotent retry after a partially completed revocation.
		case !exists:
			if err := s.plugin.UpdatePolicy(frp.Policy{
				DeviceID: device.DeviceID, RelayInstanceID: relayID,
				DesiredState: "revoked", StartDisabled: true, Revoked: true,
				RevocationEpoch: epoch, RemotePortRange: frp.PortRange{Start: device.RelayInstance.RemotePortRange.Start, End: device.RelayInstance.RemotePortRange.End},
				MaxProxies: 1, ExpiresAt: s.now().UTC().Add(24 * time.Hour),
			}); err != nil {
				return fmt.Errorf("install revoked relay policy: %w", err)
			}
		default:
			// Initial credentials use epoch one even while the control-plane
			// revocation counter is zero. UpdatePolicy handles that first revoke
			// without going backwards; later revokes still require a larger epoch.
			if epoch <= policy.RevocationEpoch {
				policy.DesiredState = "revoked"
				policy.StartDisabled = true
				policy.Revoked = true
				policy.RevocationEpoch = epoch
				if err := s.plugin.UpdatePolicy(policy); err != nil {
					return fmt.Errorf("revoke current-epoch relay policy: %w", err)
				}
			} else if err := s.plugin.Revoke(relayID, epoch); err != nil {
				return fmt.Errorf("revoke relay policy: %w", err)
			}
		}
	} else if err := s.plugin.UpdatePolicy(frp.Policy{
		DeviceID: device.DeviceID, RelayInstanceID: relayID,
		DesiredState: "stopped", StartDisabled: true,
		RevocationEpoch: epoch, RemotePortRange: frp.PortRange{Start: device.RelayInstance.RemotePortRange.Start, End: device.RelayInstance.RemotePortRange.End},
		MaxProxies: 1, ExpiresAt: s.now().UTC().Add(time.Minute),
	}); err != nil {
		return fmt.Errorf("disable relay policy: %w", err)
	}

	lifecycle := frp.Lifecycle{DesiredState: "stopped", StartDisabled: true, RevocationEpoch: epoch}
	if device.Status == "revoked" || device.ControlRevoked {
		lifecycle.DesiredState = "revoked"
	}
	if err := s.supervisor.SetLifecycle(relayID, lifecycle); err != nil && !errors.Is(err, frp.ErrInstanceNotFound) {
		return fmt.Errorf("disable relay restart: %w", err)
	}
	if err := s.supervisor.Stop(ctx, relayID); err != nil && !errors.Is(err, frp.ErrInstanceNotFound) {
		return fmt.Errorf("stop device frps: %w", err)
	}
	if device.RelayInstance.EngineState == string(frp.StateStopped) && device.RelayInstance.DesiredState == "desired_stopped" && device.DataPlaneState == "disabled_by_relay" {
		return nil
	}
	if err := s.control.MarkRelayStopped(device.DeviceID); err != nil {
		return fmt.Errorf("record stopped relay: %w", err)
	}
	return nil
}

func (s *Service) policyFor(device protocol.Device, envelope syncmodel.ConfigEnvelope, dataToken string) frp.Policy {
	ports := make(map[int]struct{})
	for _, tunnel := range envelope.Tunnels {
		if tunnel.Type != "http" {
			continue
		}
		entry, err := endpoint.ParseCustomDomain(tunnel.CustomDomain)
		if err == nil && entry.Port != 0 {
			ports[entry.Port] = struct{}{}
		}
	}
	aliasAdditional := len(ports) > 1
	proxies := make([]frp.ProxyPolicy, 0, len(envelope.Tunnels))
	for _, tunnel := range envelope.Tunnels {
		policy := frp.ProxyPolicy{
			Name: frp.CanonicalProxyNameForType(device.DeviceID, tunnel.Type, tunnel.ChannelID),
			Type: tunnel.Type, Enabled: tunnel.Enabled,
		}
		switch tunnel.Type {
		case "http":
			entry, err := endpoint.ParseCustomDomain(tunnel.CustomDomain)
			if err != nil {
				// The envelope has already been validated; keep fail-closed behavior if
				// a future writer bypasses that validation.
				continue
			}
			domain := entry.Host
			if aliasAdditional {
				domain = routingCustomDomain(tunnel, envelope.VhostHTTPPort)
			}
			policy.CustomDomains = []string{domain}
		case "tcp":
			if tunnel.RemotePort == nil {
				continue
			}
			policy.RemotePort = *tunnel.RemotePort
		default:
			continue
		}
		proxies = append(proxies, policy)
	}
	quota := len(proxies)
	if quota < 1 {
		quota = 1
	}
	return frp.Policy{
		DeviceID: device.DeviceID, RelayInstanceID: device.RelayInstance.RelayInstanceID,
		DesiredState: "active", RevocationEpoch: envelope.DataPlane.CredentialEpoch,
		DataTokenFingerprint: frp.TokenFingerprint(dataToken),
		RemotePortRange:      frp.PortRange{Start: device.RelayInstance.RemotePortRange.Start, End: device.RelayInstance.RemotePortRange.End},
		MaxProxies:           quota, Proxies: proxies, ExpiresAt: s.now().UTC().Add(15 * time.Second),
	}
}

func (s *Service) adminPorts(devices []protocol.Device) map[string]int {
	ordered := append([]protocol.Device(nil), devices...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].CreatedAt.Equal(ordered[j].CreatedAt) {
			return ordered[i].DeviceID < ordered[j].DeviceID
		}
		return ordered[i].CreatedAt.Before(ordered[j].CreatedAt)
	})
	result := make(map[string]int, len(ordered))
	for index, device := range ordered {
		if index < s.config.MaxInstances {
			result[device.DeviceID] = s.config.AdminPortStart + index
		}
	}
	return result
}

// Close stops the plugin HTTP server and all relay processes before closing DBs.
func (s *Service) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.cancel()
		<-s.done
		s.monitorWG.Wait()
		s.launchMu.Lock()
		clear(s.launchGrants)
		s.launchMu.Unlock()
		if s.externalClient != nil {
			s.externalClient.CloseIdleConnections()
		}
		s.reconcileMu.Lock()
		defer s.reconcileMu.Unlock()
		var errs []error
		shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.pluginServer.Shutdown(shutdownCtx)
		cancel()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, fmt.Errorf("stop plugin HTTP server: %w", err))
		}
		if err := s.supervisor.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("stop relay supervisor: %w", err))
		}
		if err := s.stopAllPublicListeners(); err != nil {
			errs = append(errs, fmt.Errorf("stop public listeners: %w", err))
		}
		if err := s.private.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close private store: %w", err))
		}
		if err := s.channels.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close channel store: %w", err))
		}
		if err := s.control.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close control plane: %w", err))
		}
		s.mu.Lock()
		s.closeErr = errors.Join(errs...)
		s.mu.Unlock()
	})
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closeErr
}

// ControlPlane exposes credential-free administration operations for embedding.
func (s *Service) ControlPlane() *controlplane.Service { return s.control }

// Channels exposes desired/evidence storage for integration tests and tooling.
func (s *Service) Channels() *channels.Store { return s.channels }

// RelayStatuses returns actual process states, never public reachability.
func (s *Service) RelayStatuses() []frp.InstanceStatus { return s.supervisor.Statuses() }

// PluginPolicy returns a copy of one in-memory authorization policy.
func (s *Service) PluginPolicy(relayID string) (frp.Policy, bool) { return s.plugin.Policy(relayID) }

func redactLifecycleError(err error, deviceID string) string {
	if err == nil {
		return ""
	}
	message := strings.ReplaceAll(err.Error(), deviceID, "[device]")
	if len(message) > 2048 {
		message = message[:2048]
	}
	return message
}

// disabledSupervisor faithfully tracks lifecycle without launching a process.
// It is used only when Config.SkipEngineStart is explicitly set.
type disabledSupervisor struct {
	mu        sync.Mutex
	instances map[string]frp.FRPSConfig
	hashes    map[string]string
	states    map[string]frp.InstanceState
	closed    bool
}

func newDisabledSupervisor() *disabledSupervisor {
	return &disabledSupervisor{instances: make(map[string]frp.FRPSConfig), hashes: make(map[string]string), states: make(map[string]frp.InstanceState)}
}

func (s *disabledSupervisor) Start(_ context.Context, config frp.FRPSConfig) error {
	rendered, err := frp.RenderFRPS(config)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("Supervisor is closed")
	}
	if current, exists := s.instances[config.RelayInstanceID]; exists {
		if s.hashes[config.RelayInstanceID] != rendered.ConfigHash || current.DeviceID != config.DeviceID {
			return frp.ErrInstanceExists
		}
		if current.Lifecycle.StartDisabled || current.Lifecycle.DesiredState != "active" {
			return frp.ErrStartDisabled
		}
	}
	s.instances[config.RelayInstanceID] = config
	s.hashes[config.RelayInstanceID] = rendered.ConfigHash
	if s.states[config.RelayInstanceID] != frp.StateStopped {
		s.states[config.RelayInstanceID] = frp.StateNotStarted
	}
	return nil
}

func (s *disabledSupervisor) SetLifecycle(relayID string, lifecycle frp.Lifecycle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	config, exists := s.instances[relayID]
	if !exists {
		return frp.ErrInstanceNotFound
	}
	config.Lifecycle = lifecycle
	s.instances[relayID] = config
	return nil
}

func (s *disabledSupervisor) Stop(_ context.Context, relayID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.instances[relayID]; !exists {
		return frp.ErrInstanceNotFound
	}
	s.states[relayID] = frp.StateStopped
	return nil
}

func (s *disabledSupervisor) Status(relayID string) (frp.InstanceStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	config, exists := s.instances[relayID]
	if !exists {
		return frp.InstanceStatus{}, frp.ErrInstanceNotFound
	}
	state := s.states[relayID]
	if state == "" {
		state = frp.StateNotStarted
	}
	return frp.InstanceStatus{DeviceID: config.DeviceID, RelayInstanceID: relayID, State: string(state), RevocationEpoch: config.Lifecycle.RevocationEpoch, ConfigHash: s.hashes[relayID], ObservedAt: time.Now().UTC()}, nil
}

func (s *disabledSupervisor) Statuses() []frp.InstanceStatus {
	s.mu.Lock()
	ids := make([]string, 0, len(s.instances))
	for id := range s.instances {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	sort.Strings(ids)
	result := make([]frp.InstanceStatus, 0, len(ids))
	for _, id := range ids {
		if status, err := s.Status(id); err == nil {
			result = append(result, status)
		}
	}
	return result
}

func (s *disabledSupervisor) Close(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for id := range s.instances {
		s.states[id] = frp.StateStopped
	}
	return nil
}
