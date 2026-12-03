package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
	"yunqiao/internal/frp"
	"yunqiao/internal/protocol"
)

type monitorTestEnvironment struct {
	service    *Service
	device     protocol.Device
	adminPort  int
	publicPort int
}

func TestVerifyTunnelCustom404IsUnreachableAndListed(t *testing.T) {
	var requests atomic.Int32
	environment := newMonitorTestEnvironment(t,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"proxies":[]}`))
		}),
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(yunqiaoNotFoundHTML))
		}), false, 0)
	channel := environment.addChannel(t, "ch_custom_404", "127.0.0.1", true)

	listBefore := performMonitorManagerRequest(t, environment.service, http.MethodGet, "/api/v1/tunnels", true)
	if listBefore.Code != http.StatusOK {
		t.Fatalf("list before probe: status=%d body=%s", listBefore.Code, listBefore.Body.String())
	}
	var before struct {
		Tunnels []map[string]json.RawMessage `json:"tunnels"`
	}
	decodeMonitorResponse(t, listBefore, &before)
	if len(before.Tunnels) != 1 {
		t.Fatalf("tunnels before probe = %+v", before.Tunnels)
	}
	if _, exists := before.Tunnels[0]["external_verified"]; exists {
		t.Fatal("external_verified must be omitted before any probe")
	}
	if _, exists := before.Tunnels[0]["external_probe"]; exists {
		t.Fatal("external_probe must be omitted before any probe")
	}

	unauthorized := performMonitorManagerRequest(t, environment.service, http.MethodPost, "/api/v1/tunnels/"+channel.ChannelID+"/verify", false)
	if unauthorized.Code != http.StatusUnauthorized || requests.Load() != 0 {
		t.Fatalf("unauthorized verify: status=%d requests=%d", unauthorized.Code, requests.Load())
	}
	verified := performMonitorManagerRequest(t, environment.service, http.MethodPost, "/api/v1/tunnels/"+channel.ChannelID+"/verify", true)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify: status=%d body=%s", verified.Code, verified.Body.String())
	}
	var probe ExternalProbe
	decodeMonitorResponse(t, verified, &probe)
	expectedURL := fmt.Sprintf("http://127.0.0.1:%d/", environment.publicPort)
	if probe.Source != externalProbeSource || probe.URL != expectedURL || probe.Reachable ||
		probe.StatusCode != http.StatusNotFound || probe.Error == "" || probe.CheckedAt.IsZero() || probe.LatencyMS < 0 {
		t.Fatalf("custom 404 evidence = %+v", probe)
	}
	if requests.Load() != 1 {
		t.Fatalf("real external requests = %d, want 1", requests.Load())
	}

	listAfter := performMonitorManagerRequest(t, environment.service, http.MethodGet, "/api/v1/tunnels", true)
	var after struct {
		Tunnels []TunnelView `json:"tunnels"`
	}
	decodeMonitorResponse(t, listAfter, &after)
	if len(after.Tunnels) != 1 || after.Tunnels[0].ExternalVerified == nil || *after.Tunnels[0].ExternalVerified ||
		after.Tunnels[0].ExternalProbe == nil || after.Tunnels[0].ExternalProbe.Reachable {
		t.Fatalf("verified=false evidence was not retained in tunnel list: %+v", after.Tunnels)
	}
}

func TestExternalProbeSuccessfulHTTP(t *testing.T) {
	environment := newMonitorTestEnvironment(t, nil,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("real local service"))
		}), false, 0)
	channel := environment.addChannel(t, "ch_success", "127.0.0.1", true)
	probe, err := environment.service.VerifyTunnel(t.Context(), channel.ChannelID)
	if err != nil {
		t.Fatal(err)
	}
	if !probe.Reachable || probe.StatusCode != http.StatusOK || probe.Error != "" || probe.Source != externalProbeSource {
		t.Fatalf("successful HTTP evidence = %+v", probe)
	}
}

func TestExternalProbeHTTPStatusRules(t *testing.T) {
	port := startMonitorTestHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generic-404":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not the yunqiao custom page"))
		case "/server-error":
			w.WriteHeader(http.StatusBadGateway)
		case "/custom-404":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(yunqiaoNotFoundMarker))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	client := newExternalProbeClient()
	t.Cleanup(client.CloseIdleConnections)
	for _, test := range []struct {
		path      string
		reachable bool
		status    int
	}{
		{path: "/success", reachable: true, status: http.StatusNoContent},
		{path: "/generic-404", reachable: true, status: http.StatusNotFound},
		{path: "/server-error", reachable: false, status: http.StatusBadGateway},
		{path: "/custom-404", reachable: false, status: http.StatusOK},
	} {
		t.Run(test.path, func(t *testing.T) {
			probe := probeExternalHTTP(t.Context(), client, fmt.Sprintf("http://127.0.0.1:%d%s", port, test.path))
			if probe.Reachable != test.reachable || probe.StatusCode != test.status {
				t.Fatalf("probe = %+v, want reachable=%t status=%d", probe, test.reachable, test.status)
			}
		})
	}
}

func TestMonitorReadsCanonicalAndWireTraffic(t *testing.T) {
	var environment *monitorTestEnvironment
	var adminRequests atomic.Int32
	adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminRequests.Add(1)
		if r.URL.Path != "/api/proxy/http" && r.URL.Path != "/api/proxy/tcp" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		user, password, ok := r.BasicAuth()
		if !ok || user != "yunqiao" || password != environment.service.derivedSecret("frps-admin-v1", environment.device.DeviceID) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		canonical := frp.CanonicalProxyName(environment.device.DeviceID, "ch_canonical")
		if r.URL.Path == "/api/proxy/tcp" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"proxies": []map[string]interface{}{}})
			return
		}
		wire := monitorTestWireProxyName(environment.device, "ch_wire")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"proxies": []map[string]interface{}{
			{"name": canonical, "type": "http", "status": "online", "todayTrafficIn": 1234, "todayTrafficOut": 456},
			{"name": wire, "type": "http", "status": "online", "todayTrafficIn": 70, "todayTrafficOut": 9},
		}})
	})
	environment = newMonitorTestEnvironment(t, adminHandler,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), false, 0)
	environment.addChannel(t, "ch_canonical", "127.0.0.1", true)
	environment.addChannel(t, "ch_wire", "localhost", true)
	if _, err := environment.service.VerifyTunnel(t.Context(), "ch_canonical"); err != nil {
		t.Fatal(err)
	}

	unauthorized := performMonitorManagerRequest(t, environment.service, http.MethodGet, "/api/v1/monitor", false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized monitor status = %d", unauthorized.Code)
	}
	recorder := performMonitorManagerRequest(t, environment.service, http.MethodGet, "/api/v1/monitor", true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("monitor: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response MonitorResponse
	decodeMonitorResponse(t, recorder, &response)
	if response.GeneratedAt.IsZero() || response.Totals.ChannelCount != 2 || response.Totals.VerifiedCount != 1 ||
		response.Totals.TodayIn == nil || *response.Totals.TodayIn != 1304 || response.Totals.TodayOut == nil || *response.Totals.TodayOut != 465 || len(response.Channels) != 2 {
		t.Fatalf("monitor totals = %+v channels=%+v", response.Totals, response.Channels)
	}
	for _, channel := range response.Channels {
		if !channel.ProxyRegistered || !channel.StatsAvailable || channel.StatsError != "" || channel.TrafficIn == nil || channel.TrafficOut == nil {
			t.Fatalf("missing real proxy statistics: %+v", channel)
		}
	}
	if *response.Channels[0].TrafficIn != 1234 || *response.Channels[0].TrafficOut != 456 ||
		*response.Channels[1].TrafficIn != 70 || *response.Channels[1].TrafficOut != 9 {
		t.Fatalf("traffic mapping = %+v", response.Channels)
	}
	if response.Channels[0].ExternalVerified == nil || !*response.Channels[0].ExternalVerified || response.Channels[1].ExternalVerified != nil {
		t.Fatalf("external evidence = %+v", response.Channels)
	}
	if adminRequests.Load() != 2 {
		t.Fatalf("dedicated Admin requests = %d, want HTTP and TCP reads per device", adminRequests.Load())
	}
}

func TestMonitorUnavailableStatsAreNotFabricatedAsZero(t *testing.T) {
	for _, test := range []struct {
		name    string
		handler http.Handler
	}{
		{name: "proxy not registered", handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"proxies":[]}`))
		})},
		{name: "admin unavailable", handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})},
	} {
		t.Run(test.name, func(t *testing.T) {
			environment := newMonitorTestEnvironment(t, test.handler, nil, false, 0)
			environment.addChannel(t, "ch_no_stats", "127.0.0.1", true)
			recorder := performMonitorManagerRequest(t, environment.service, http.MethodGet, "/api/v1/monitor", true)
			if recorder.Code != http.StatusOK {
				t.Fatalf("monitor: status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			var response MonitorResponse
			decodeMonitorResponse(t, recorder, &response)
			if len(response.Channels) != 1 {
				t.Fatalf("channels = %+v", response.Channels)
			}
			channel := response.Channels[0]
			if channel.TrafficIn != nil || channel.TrafficOut != nil || channel.StatsAvailable || channel.StatsError == "" {
				t.Fatalf("unavailable statistics were fabricated: %+v", channel)
			}
			if response.Totals.StatsAvailableCount != 0 || response.Totals.TodayIn != nil || response.Totals.TodayOut != nil {
				t.Fatalf("unavailable traffic entered totals: %+v", response.Totals)
			}
			var raw struct {
				Channels []map[string]json.RawMessage `json:"channels"`
			}
			decodeMonitorResponse(t, recorder, &raw)
			if string(raw.Channels[0]["traffic_in"]) != "null" || string(raw.Channels[0]["traffic_out"]) != "null" {
				t.Fatalf("unavailable traffic must be null, body=%s", recorder.Body.String())
			}
		})
	}
}

func TestMonitorRegisteredZeroTrafficRemainsZero(t *testing.T) {
	var environment *monitorTestEnvironment
	environment = newMonitorTestEnvironment(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		name := monitorTestWireProxyName(environment.device, "ch_zero")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"proxies": []map[string]interface{}{{"name": name, "todayTrafficIn": 0, "todayTrafficOut": 0}}})
	}), nil, false, 0)
	environment.addChannel(t, "ch_zero", "127.0.0.1", true)
	response, err := environment.service.Monitor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	channel := response.Channels[0]
	if !channel.StatsAvailable || !channel.ProxyRegistered || channel.TrafficIn == nil || *channel.TrafficIn != 0 ||
		channel.TrafficOut == nil || *channel.TrafficOut != 0 || channel.StatsError != "" {
		t.Fatalf("registered zero traffic was not preserved: %+v", channel)
	}
}

func TestRequestReconcileTriggersExternalRecheck(t *testing.T) {
	var requests atomic.Int32
	environment := newMonitorTestEnvironment(t, nil,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			_, _ = w.Write([]byte("ok"))
		}), true, time.Hour)
	waitForInitialMonitorRecheck(environment.service)
	environment.addChannel(t, "ch_wake", "127.0.0.1", true)
	if requests.Load() != 0 {
		t.Fatalf("unexpected request before reconcile wake: %d", requests.Load())
	}
	environment.service.RequestReconcile()
	waitForMonitorCondition(t, 3*time.Second, func() bool { return requests.Load() >= 1 }, "reconcile wake did not trigger external recheck")
}

func TestMonitorPeriodicExternalRecheck(t *testing.T) {
	var requests atomic.Int32
	environment := newMonitorTestEnvironment(t, nil,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			_, _ = w.Write([]byte("ok"))
		}), true, 30*time.Millisecond)
	waitForInitialMonitorRecheck(environment.service)
	environment.addChannel(t, "ch_periodic", "127.0.0.1", true)
	waitForMonitorCondition(t, 3*time.Second, func() bool { return requests.Load() >= 1 }, "60-second monitor loop did not run with its test interval")
}

func TestDisableClearsExternalVerification(t *testing.T) {
	environment := newMonitorTestEnvironment(t, nil,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), false, 0)
	channel := environment.addChannel(t, "ch_disable", "127.0.0.1", true)
	if _, err := environment.service.VerifyTunnel(t.Context(), channel.ChannelID); err != nil {
		t.Fatal(err)
	}
	disabled := performMonitorManagerRequest(t, environment.service, http.MethodPost, "/api/v1/tunnels/"+channel.ChannelID+"/disable", true)
	if disabled.Code != http.StatusOK {
		t.Fatalf("disable: status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	response, err := environment.service.Monitor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Channels) != 1 || response.Channels[0].Enabled {
		t.Fatalf("disabled channel state = %+v", response.Channels)
	}
	if response.Channels[0].ExternalVerified != nil || response.Channels[0].ExternalProbe != nil || response.Totals.VerifiedCount != 0 {
		t.Fatalf("disabled channel retained verified evidence: %+v totals=%+v", response.Channels[0], response.Totals)
	}
}

type monitorRoundTripFunc func(*http.Request) (*http.Response, error)

func (f monitorRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestOlderProbeCannotOverwriteNewerResult(t *testing.T) {
	environment := newMonitorTestEnvironment(t, nil, nil, false, 0)
	channel := environment.addChannel(t, "ch_generation", "127.0.0.1", true)
	var calls atomic.Int32
	release := make(chan struct{})
	environment.service.externalClient = &http.Client{Transport: monitorRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		call := calls.Add(1)
		if call == 1 {
			<-release
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(yunqiaoNotFoundHTML)), Header: make(http.Header)}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
	})}
	first := make(chan ExternalProbe, 1)
	go func() {
		probe, _ := environment.service.VerifyTunnel(t.Context(), channel.ChannelID)
		first <- probe
	}()
	waitForMonitorCondition(t, time.Second, func() bool { return calls.Load() >= 1 }, "first probe did not start")
	if _, err := environment.service.VerifyTunnel(t.Context(), channel.ChannelID); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-first
	_, cached := environment.service.externalEvidence(channel.ChannelID)
	if cached == nil || !cached.Reachable {
		t.Fatalf("older probe overwrote newer result: %+v", cached)
	}
}

func newMonitorTestEnvironment(t *testing.T, adminHandler, publicHandler http.Handler, background bool, monitorInterval time.Duration) *monitorTestEnvironment {
	t.Helper()
	if adminHandler == nil {
		adminHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"proxies":[]}`))
		})
	}
	if publicHandler == nil {
		publicHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
	}
	adminPort := startMonitorTestHTTPServer(t, adminHandler)
	publicPort := startMonitorTestHTTPServer(t, publicHandler)
	reserved := map[int]bool{adminPort: true, publicPort: true}
	nextPort := 37600
	unusedPort := func() int {
		for ; nextPort <= 37999; nextPort++ {
			if reserved[nextPort] {
				continue
			}
			listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(nextPort)))
			if err != nil {
				continue
			}
			_ = listener.Close()
			reserved[nextPort] = true
			return nextPort
		}
		t.Fatal("no unused 37xxx monitor test port")
		return 0
	}
	managerAddress := net.JoinHostPort("127.0.0.1", strconv.Itoa(unusedPort()))
	directory := t.TempDir()
	service, err := NewServiceWithDependencies(Config{
		Addr: managerAddress, PublicURL: "http://" + managerAddress, RelayAddr: "127.0.0.1",
		DBPath: filepath.Join(directory, "manager.db"), DBSecret: controlplane.TestDBSecret,
		WorkDir: directory, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: unusedPort(), VhostPortStart: publicPort, AdminPortStart: adminPort,
		FrpcAdminPortStart: unusedPort(), RemotePortStart: unusedPort(), RemoteRangeSize: 1, MaxInstances: 1,
	}, ServiceDependencies{
		DisableReconcile: !background, SkipInitialRestore: true,
		ReconcileInterval: time.Hour, MonitorInterval: monitorInterval,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		if err := service.Close(ctx); err != nil {
			t.Errorf("close monitor test service: %v", err)
		}
	})
	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret, AttemptID: "monitor-test",
		Device: protocol.DeviceMetadata{Name: "Monitor NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	device, exists := service.control.DeviceByID(exchange.DeviceID)
	if !exists {
		t.Fatal("monitor test device was not created")
	}
	return &monitorTestEnvironment{service: service, device: device, adminPort: adminPort, publicPort: publicPort}
}

func monitorTestWireProxyName(device protocol.Device, channelID string) string {
	epoch := device.RevocationEpoch
	if epoch < 1 {
		epoch = 1
	}
	return frp.WireProxyName(device.DeviceID, device.RelayInstance.RelayInstanceID, epoch,
		frp.CanonicalProxyName(device.DeviceID, channelID))
}

func (e *monitorTestEnvironment) addChannel(t *testing.T, channelID, domain string, enabled bool) channels.Channel {
	t.Helper()
	channel := channels.Channel{
		ChannelID: channelID, DeviceID: e.device.DeviceID, Name: channelID, Type: "http",
		LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: domain, Enabled: enabled,
	}
	if _, err := e.service.channels.Create(channel); err != nil {
		t.Fatal(err)
	}
	return channel
}

func startMonitorTestHTTPServer(t *testing.T, handler http.Handler) int {
	t.Helper()
	for port := 37000; port <= 37999; port++ {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 6 * time.Second, IdleTimeout: 6 * time.Second}
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = server.Shutdown(ctx)
		})
		return port
	}
	t.Fatal("no available 37xxx HTTP test listener")
	return 0
}

func performMonitorManagerRequest(t *testing.T, service *Service, method, path string, authorized bool) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, nil)
	if authorized {
		request.Header.Set("Authorization", "Bearer test-admin")
	}
	recorder := httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, request)
	return recorder
}

func decodeMonitorResponse(t *testing.T, recorder *httptest.ResponseRecorder, destination interface{}) {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(recorder.Body.String()))
	if err := decoder.Decode(destination); err != nil {
		t.Fatalf("decode response %s: %v", recorder.Body.String(), err)
	}
}

func waitForInitialMonitorRecheck(service *Service) {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.monitorWG.Wait()
}

func waitForMonitorCondition(t *testing.T, timeout time.Duration, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !condition() {
		t.Fatal(message)
	}
}
