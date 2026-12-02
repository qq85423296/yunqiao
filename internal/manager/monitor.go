package manager

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"yunqiao/internal/channels"
	"yunqiao/internal/endpoint"
	"yunqiao/internal/frp"
	"yunqiao/internal/protocol"
)

const (
	externalProbeSource       = "manager_external_http"
	externalTCPProbeSource    = "manager_external_tcp"
	externalProbeTimeout      = 5 * time.Second
	externalProbeBodyLimit    = 8 << 10
	externalProbeMaxRedirects = 3
	yunqiaoNotFoundMarker     = "云桥 · 公网入口已到达"
)

// ExternalProbe is direct evidence from an HTTP request made by this manager.
// A false Reachable value describes the observed request, not desired state.
type ExternalProbe struct {
	Source     string    `json:"source"`
	URL        string    `json:"url"`
	Reachable  bool      `json:"reachable"`
	StatusCode int       `json:"status_code"`
	LatencyMS  int64     `json:"latency_ms"`
	CheckedAt  time.Time `json:"checked_at"`
	Error      string    `json:"error,omitempty"`
}

// TunnelView adds observed external evidence without changing desired channel storage.
type TunnelView struct {
	channels.Channel
	ExternalVerified *bool          `json:"external_verified,omitempty"`
	ExternalProbe    *ExternalProbe `json:"external_probe,omitempty"`
	PublicEndpoint   string         `json:"public_endpoint,omitempty"`
	LaunchCommand    string         `json:"launch_command,omitempty"`
	DesiredRevision  uint64         `json:"desired_revision"`
	ObservedRevision uint64         `json:"observed_revision"`
	PortLeaseState   string         `json:"port_lease_state,omitempty"`
	State            string         `json:"state"`
	VerifiedAt       *time.Time     `json:"verified_at,omitempty"`
}

// MonitorTotals aggregates only channels whose frps traffic statistics are available.
type MonitorTotals struct {
	TodayIn             *int64 `json:"today_in"`
	TodayOut            *int64 `json:"today_out"`
	StatsAvailableCount int    `json:"stats_available_count"`
	ChannelCount        int    `json:"channel_count"`
	VerifiedCount       int    `json:"verified_count"`
}

// MonitorChannel combines desired identity with real frps and external HTTP evidence.
type MonitorChannel struct {
	ChannelID        string         `json:"channel_id"`
	DeviceID         string         `json:"device_id"`
	Name             string         `json:"name"`
	TrafficIn        *int64         `json:"traffic_in"`
	TrafficOut       *int64         `json:"traffic_out"`
	ProxyRegistered  bool           `json:"proxy_registered"`
	StatsAvailable   bool           `json:"stats_available"`
	Enabled          bool           `json:"enabled"`
	StatsError       string         `json:"stats_error,omitempty"`
	ExternalVerified *bool          `json:"external_verified,omitempty"`
	ExternalProbe    *ExternalProbe `json:"external_probe,omitempty"`
}

// MonitorResponse is a point-in-time view; null traffic never means measured zero.
type MonitorResponse struct {
	GeneratedAt time.Time        `json:"generated_at"`
	Totals      MonitorTotals    `json:"totals"`
	Channels    []MonitorChannel `json:"channels"`
}

type deviceProxyResult struct {
	deviceID string
	proxies  []frp.ProxyStatus
	err      error
	byType   map[string]error
}

// Monitor reads each device's dedicated frps Admin API concurrently. Failure or
// absence of one proxy's statistics is retained on that channel, never turned into zero.
func (s *Service) Monitor(ctx context.Context) (MonitorResponse, error) {
	items, err := s.channels.List("")
	if err != nil {
		return MonitorResponse{}, err
	}
	devices := s.control.Devices()
	deviceByID := make(map[string]protocol.Device, len(devices))
	needed := make(map[string]struct{})
	for _, device := range devices {
		deviceByID[device.DeviceID] = device
	}
	for _, item := range items {
		needed[item.DeviceID] = struct{}{}
	}

	adminPorts := s.adminPorts(devices)
	statsResults := make(chan deviceProxyResult, len(needed))
	requested := 0
	for _, device := range devices {
		if _, ok := needed[device.DeviceID]; !ok {
			continue
		}
		requested++
		go func(device protocol.Device) {
			statsResults <- s.readDeviceProxies(ctx, device, adminPorts[device.DeviceID])
		}(device)
	}
	statsByDevice := make(map[string]deviceProxyResult, requested)
	for index := 0; index < requested; index++ {
		result := <-statsResults
		statsByDevice[result.deviceID] = result
	}

	response := MonitorResponse{
		GeneratedAt: s.now().UTC(),
		Totals:      MonitorTotals{ChannelCount: len(items)},
		Channels:    make([]MonitorChannel, 0, len(items)),
	}
	for _, item := range items {
		result := MonitorChannel{
			ChannelID: item.ChannelID,
			DeviceID:  item.DeviceID,
			Name:      item.Name,
			Enabled:   item.Enabled,
		}
		device, deviceExists := deviceByID[item.DeviceID]
		stats, statsRequested := statsByDevice[item.DeviceID]
		switch {
		case !deviceExists:
			result.StatsError = "device was not found; traffic statistics unavailable"
		case !statsRequested:
			result.StatsError = "dedicated frps instance was not found; traffic statistics unavailable"
		case stats.byType[item.Type] != nil:
			result.StatsError = externalEvidenceError(stats.byType[item.Type])
		default:
			canonical := frp.CanonicalProxyNameForType(item.DeviceID, item.Type, item.ChannelID)
			epoch := device.RevocationEpoch
			if epoch < 1 {
				epoch = 1
			}
			wire := frp.WireProxyName(device.DeviceID, device.RelayInstance.RelayInstanceID, epoch, canonical)
			proxy, registered := findMonitorProxy(stats.proxies, canonical, wire)
			if !registered {
				result.StatsError = "frps proxy is not registered; traffic statistics unavailable"
				break
			}
			trafficIn, trafficOut := proxy.TodayTrafficIn, proxy.TodayTrafficOut
			result.TrafficIn = &trafficIn
			result.TrafficOut = &trafficOut
			result.ProxyRegistered = true
			result.StatsAvailable = true
			if response.Totals.TodayIn == nil {
				zeroIn := int64(0)
				zeroOut := int64(0)
				response.Totals.TodayIn = &zeroIn
				response.Totals.TodayOut = &zeroOut
			}
			*response.Totals.TodayIn += trafficIn
			*response.Totals.TodayOut += trafficOut
			response.Totals.StatsAvailableCount++
		}
		result.ExternalVerified, result.ExternalProbe = s.externalEvidence(item.ChannelID)
		if result.Enabled && result.ExternalVerified != nil && *result.ExternalVerified {
			response.Totals.VerifiedCount++
		}
		response.Channels = append(response.Channels, result)
	}
	return response, nil
}

func (s *Service) readDeviceProxies(ctx context.Context, device protocol.Device, adminPort int) deviceProxyResult {
	result := deviceProxyResult{deviceID: device.DeviceID, byType: make(map[string]error)}
	admin, err := frp.NewAdminClient(frp.AdminConfig{
		Address: "127.0.0.1", Port: adminPort, Username: "yunqiao",
		Password: s.derivedSecret("frps-admin-v1", device.DeviceID), Timeout: 2 * time.Second,
	})
	if err != nil {
		result.err = fmt.Errorf("configure dedicated frps Admin statistics: %w", err)
		result.byType["http"], result.byType["tcp"] = result.err, result.err
		return result
	}
	for _, proxyType := range []string{"http", "tcp"} {
		proxies, err := admin.Proxies(ctx, proxyType)
		if err != nil {
			result.byType[proxyType] = fmt.Errorf("read dedicated frps %s statistics: %w", proxyType, err)
			continue
		}
		result.proxies = append(result.proxies, proxies...)
	}
	return result
}

func findMonitorProxy(proxies []frp.ProxyStatus, canonical, wire string) (frp.ProxyStatus, bool) {
	for _, proxy := range proxies {
		if proxy.Name == canonical || proxy.Name == wire {
			return proxy, true
		}
	}
	return frp.ProxyStatus{}, false
}

func (s *Service) tunnelViews(items []channels.Channel) []TunnelView {
	views := make([]TunnelView, 0, len(items))
	leasesByDevice := make(map[string]map[string]channels.LeaseState)
	reconcileErrors := s.ReconcileErrors()
	for _, item := range items {
		verified, probe := s.externalEvidence(item.ChannelID)
		view := TunnelView{Channel: item, ExternalVerified: verified, ExternalProbe: probe, State: "pending"}
		if probe != nil {
			checkedAt := probe.CheckedAt
			view.VerifiedAt = &checkedAt
		}
		if device, exists := s.control.DeviceByID(item.DeviceID); exists {
			view.DesiredRevision = device.DesiredRevision
			view.ObservedRevision = device.ObservedRevision
			if item.Type == "tcp" {
				if address, err := s.publicTunnelAddress(item); err == nil {
					view.PublicEndpoint = address
				}
				leases, loaded := leasesByDevice[item.DeviceID]
				if !loaded {
					leases = make(map[string]channels.LeaseState)
					if entries, err := s.channels.ListPortLeases(device.RelayInstance.RelayInstanceID); err == nil {
						for _, lease := range entries {
							leases[fmt.Sprintf("%s/%d", lease.ChannelID, lease.Port)] = lease.State
						}
					}
					leasesByDevice[item.DeviceID] = leases
				}
				if item.RemotePort != nil {
					view.PortLeaseState = string(leases[fmt.Sprintf("%s/%d", item.ChannelID, *item.RemotePort)])
				}
			} else if publicURL, err := s.publicTunnelURL(item); err == nil {
				view.PublicEndpoint = publicURL
			}
		}
		if item.TemplateID == "ssh" && view.PublicEndpoint != "" {
			if command, err := sshLaunchCommand(item, view.PublicEndpoint); err == nil {
				view.LaunchCommand = command
			}
		}
		switch {
		case !item.Enabled:
			view.State = "disabled"
		case view.ExternalVerified != nil && *view.ExternalVerified:
			view.State = "active"
		case view.ExternalVerified != nil && !*view.ExternalVerified:
			view.State = "failed"
		case strings.Contains(strings.ToLower(reconcileErrors[item.DeviceID]), "port"):
			view.State = "conflict"
		case view.PortLeaseState == string(channels.LeaseFailed):
			view.State = "failed"
		case view.PortLeaseState == string(channels.LeaseActive):
			view.State = "active"
		case view.DesiredRevision != view.ObservedRevision || view.PortLeaseState == string(channels.LeaseApplying):
			view.State = "applying"
		}
		views = append(views, view)
	}
	return views
}

func (s *Service) externalEvidence(channelID string) (*bool, *ExternalProbe) {
	s.externalProbeMu.RLock()
	probe, exists := s.externalProbes[channelID]
	s.externalProbeMu.RUnlock()
	if !exists {
		return nil, nil
	}
	verified := probe.Reachable
	return &verified, &probe
}

func (s *Service) nextProbeGeneration(channelID string) uint64 {
	s.externalProbeMu.Lock()
	defer s.externalProbeMu.Unlock()
	s.externalProbeGeneration[channelID]++
	return s.externalProbeGeneration[channelID]
}

func (s *Service) storeExternalProbe(channelID string, probe ExternalProbe, generation uint64) {
	s.externalProbeMu.Lock()
	defer s.externalProbeMu.Unlock()
	if s.externalProbes == nil {
		s.externalProbes = make(map[string]ExternalProbe)
	}
	if s.externalProbeGeneration[channelID] != generation {
		return
	}
	s.externalProbes[channelID] = probe
}

func (s *Service) clearExternalProbe(channelID string) {
	s.externalProbeMu.Lock()
	s.externalProbeGeneration[channelID]++
	delete(s.externalProbes, channelID)
	s.externalProbeMu.Unlock()
}

// VerifyTunnel immediately probes a channel from the manager and caches both
// positive and negative evidence. An unreachable result is still HTTP 200 evidence.
func (s *Service) VerifyTunnel(ctx context.Context, channelID string) (ExternalProbe, error) {
	items, err := s.channels.List("")
	if err != nil {
		return ExternalProbe{}, err
	}
	for _, item := range items {
		if item.ChannelID == channelID {
			return s.verifyChannel(ctx, item), nil
		}
	}
	return ExternalProbe{}, channels.ErrNotFound
}

func (s *Service) verifyChannel(ctx context.Context, channel channels.Channel) ExternalProbe {
	generation := s.nextProbeGeneration(channel.ChannelID)
	probe := ExternalProbe{}
	if channel.Type == "tcp" {
		address, err := s.publicTunnelAddress(channel)
		if err != nil {
			probe.Source = externalTCPProbeSource
			probe.Error = externalEvidenceError(err)
			probe.CheckedAt = time.Now().UTC()
		} else {
			probe = probeExternalTCP(ctx, address)
		}
	} else {
		probe.Source = externalProbeSource
		publicURL, err := s.publicTunnelURL(channel)
		if err != nil {
			probe.Error = externalEvidenceError(err)
			probe.CheckedAt = time.Now().UTC()
		} else {
			probe = probeExternalHTTP(ctx, s.externalClient, publicURL)
		}
	}
	s.storeExternalProbe(channel.ChannelID, probe, generation)
	return probe
}

func (s *Service) publicTunnelAddress(channel channels.Channel) (string, error) {
	if channel.Type != "tcp" || channel.RemotePort == nil {
		return "", fmt.Errorf("TCP channel has no remote port")
	}
	device, exists := s.control.DeviceByID(channel.DeviceID)
	if !exists {
		return "", fmt.Errorf("channel device was not found")
	}
	if *channel.RemotePort < device.RelayInstance.RemotePortRange.Start || *channel.RemotePort > device.RelayInstance.RemotePortRange.End {
		return "", fmt.Errorf("channel remote port is outside the device pool")
	}
	host := strings.TrimSpace(s.config.RelayAddr)
	if host == "" {
		return "", fmt.Errorf("relay public address is not configured")
	}
	return net.JoinHostPort(host, strconv.Itoa(*channel.RemotePort)), nil
}

func (s *Service) publicTunnelURL(channel channels.Channel) (string, error) {
	entry, err := endpoint.ParseCustomDomain(channel.CustomDomain)
	if err != nil {
		return "", fmt.Errorf("parse channel public domain: %w", err)
	}
	device, exists := s.control.DeviceByID(channel.DeviceID)
	if !exists {
		return "", fmt.Errorf("channel device was not found")
	}
	port := entry.Port
	if port == 0 {
		port = device.RelayInstance.VhostHTTPPort
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("channel public port is invalid")
	}
	return "http://" + net.JoinHostPort(entry.Host, strconv.Itoa(port)) + "/", nil
}

func probeExternalTCP(ctx context.Context, address string) (probe ExternalProbe) {
	started := time.Now()
	probe = ExternalProbe{Source: externalTCPProbeSource, URL: "tcp://" + address}
	defer func() {
		probe.LatencyMS = time.Since(started).Milliseconds()
		probe.CheckedAt = time.Now().UTC()
	}()
	dialer := &net.Dialer{Timeout: externalProbeTimeout}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		probe.Error = externalEvidenceError(err)
		return probe
	}
	probe.Reachable = true
	if err := connection.Close(); err != nil {
		probe.Reachable = false
		probe.Error = externalEvidenceError(fmt.Errorf("close TCP verification connection: %w", err))
	}
	return probe
}

func newExternalProbeClient() *http.Client {
	dialer := &net.Dialer{Timeout: externalProbeTimeout, KeepAlive: 15 * time.Second}
	return &http.Client{
		Timeout: externalProbeTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   externalProbeTimeout,
			ResponseHeaderTimeout: externalProbeTimeout,
			IdleConnTimeout:       15 * time.Second,
			MaxConnsPerHost:       8,
		},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > externalProbeMaxRedirects {
				return fmt.Errorf("external probe exceeded %d redirects", externalProbeMaxRedirects)
			}
			return nil
		},
	}
}

func probeExternalHTTP(ctx context.Context, client *http.Client, publicURL string) (probe ExternalProbe) {
	started := time.Now()
	probe = ExternalProbe{Source: externalProbeSource, URL: publicURL}
	defer func() {
		probe.LatencyMS = time.Since(started).Milliseconds()
		probe.CheckedAt = time.Now().UTC()
	}()
	if client == nil {
		client = newExternalProbeClient()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, publicURL, nil)
	if err != nil {
		probe.Error = externalEvidenceError(err)
		return probe
	}
	request.Header.Set("Accept", "text/html, application/json, text/plain, */*")
	request.Header.Set("Cache-Control", "no-cache")
	request.Header.Set("User-Agent", "yunqiao-manager-external-probe/1")
	response, err := client.Do(request)
	if err != nil {
		if response != nil {
			probe.StatusCode = response.StatusCode
			if response.Body != nil {
				_ = response.Body.Close()
			}
		}
		probe.Error = externalEvidenceError(err)
		return probe
	}
	defer response.Body.Close()
	probe.StatusCode = response.StatusCode
	body, err := io.ReadAll(io.LimitReader(response.Body, externalProbeBodyLimit))
	if err != nil {
		probe.Error = externalEvidenceError(fmt.Errorf("read external probe response: %w", err))
		return probe
	}
	if bytes.Contains(body, []byte(yunqiaoNotFoundMarker)) {
		probe.Error = "yunqiao custom 404 page reached; channel proxy is not verified"
		return probe
	}
	if response.StatusCode >= http.StatusInternalServerError {
		probe.Error = fmt.Sprintf("public entry returned HTTP %d", response.StatusCode)
		return probe
	}
	probe.Reachable = true
	return probe
}

func externalEvidenceError(err error) string {
	if err == nil {
		return ""
	}
	message := strings.TrimSpace(err.Error())
	if len(message) > 2048 {
		message = message[:2048] + "…"
	}
	return message
}

// scheduleExternalRecheck runs outside the reconcile loop. Add is serialized
// with Close's closed flag so shutdown can safely wait for all started probes.
func (s *Service) scheduleExternalRecheck() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.monitorWG.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.monitorWG.Done()
		s.recheckEnabledTunnels(s.ctx)
	}()
}

func (s *Service) recheckEnabledTunnels(ctx context.Context) {
	items, err := s.channels.List("")
	if err != nil {
		return
	}
	semaphore := make(chan struct{}, 8)
	var wait sync.WaitGroup
	for _, item := range items {
		if !item.Enabled {
			continue
		}
		select {
		case semaphore <- struct{}{}:
		case <-ctx.Done():
			wait.Wait()
			return
		}
		wait.Add(1)
		go func(channel channels.Channel) {
			defer wait.Done()
			defer func() { <-semaphore }()
			s.verifyChannel(ctx, channel)
		}(item)
	}
	wait.Wait()
}
