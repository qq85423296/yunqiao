package manager

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"strings"
	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

func TestBuildConfigIsStableAcrossCalls(t *testing.T) {
	dir := t.TempDir()
	config := Config{
		PublicURL: "http://127.0.0.1:37100", RelayAddr: "127.0.0.1",
		DBPath: filepath.Join(dir, "manager.db"), DBSecret: controlplane.TestDBSecret,
		WorkDir: dir, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: 37120, VhostPortStart: 37130, AdminPortStart: 37140,
		RemotePortStart: 37150, RemoteRangeSize: 10, MaxInstances: 5,
	}
	service, err := NewServiceWithDependencies(config, ServiceDependencies{DisableReconcile: true, SkipInitialRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close(t.Context())
	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret,
		AttemptID: "stable-config-test", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.BuildConfig(exchange.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.BuildConfig(exchange.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if second.Revision != first.Revision || second.ConfigHash != first.ConfigHash {
		t.Fatalf("stable config changed: first r%d %s, second r%d %s", first.Revision, first.ConfigHash, second.Revision, second.ConfigHash)
	}
	third, err := service.BuildConfig(exchange.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if third.Revision != first.Revision || third.ConfigHash != first.ConfigHash {
		t.Fatalf("third config changed: first r%d %s, third r%d %s", first.Revision, first.ConfigHash, third.Revision, third.ConfigHash)
	}
}

func TestPluginPolicyUsesHostWithoutPublicPort(t *testing.T) {
	dir := t.TempDir()
	config := Config{
		PublicURL: "http://127.0.0.1:37100", RelayAddr: "127.0.0.1",
		DBPath: filepath.Join(dir, "manager.db"), DBSecret: controlplane.TestDBSecret,
		WorkDir: dir, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: 37120, VhostPortStart: 37130, AdminPortStart: 37140,
		RemotePortStart: 37150, RemoteRangeSize: 10, MaxInstances: 5,
	}
	service, err := NewServiceWithDependencies(config, ServiceDependencies{DisableReconcile: true, SkipInitialRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close(t.Context())
	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret,
		AttemptID: "policy-public-port-test", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	device, ok := service.control.DeviceByID(exchange.DeviceID)
	if !ok {
		t.Fatal("device not found")
	}
	envelope, err := service.BuildConfig(exchange.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Tunnels = append(envelope.Tunnels, syncmodel.Tunnel{ChannelID: "ch_ip", Name: "IP", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "203.0.113.10:37001", Enabled: true})
	policy := service.policyFor(device, envelope, exchange.DataToken)
	if len(policy.Proxies) != 1 || len(policy.Proxies[0].CustomDomains) != 1 || policy.Proxies[0].CustomDomains[0] != "203.0.113.10" {
		t.Fatalf("plugin policy domains = %+v", policy.Proxies)
	}
}

func TestMultiplePublicPortsUsePrimaryListenerAndRouteAliases(t *testing.T) {
	dir := t.TempDir()
	config := Config{
		PublicURL: "http://127.0.0.1:37100", RelayAddr: "127.0.0.1",
		DBPath: filepath.Join(dir, "manager.db"), DBSecret: controlplane.TestDBSecret,
		WorkDir: dir, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: 37120, VhostPortStart: 37130, AdminPortStart: 37140,
		RemotePortStart: 37150, RemoteRangeSize: 10, MaxInstances: 5,
	}
	service, err := NewServiceWithDependencies(config, ServiceDependencies{DisableReconcile: true, SkipInitialRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close(t.Context())
	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret,
		AttemptID: "multi-public-port-test", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, channel := range []channels.Channel{
		{ChannelID: "ch_first", DeviceID: exchange.DeviceID, Name: "first", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "203.0.113.10:37001", Enabled: true},
		{ChannelID: "ch_second", DeviceID: exchange.DeviceID, Name: "second", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8081, CustomDomain: "203.0.113.10:37002", Enabled: true},
	} {
		if _, err := service.channels.Create(channel); err != nil {
			t.Fatal(err)
		}
	}
	envelope, err := service.BuildConfig(exchange.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.VhostHTTPPort != 37001 {
		t.Fatalf("primary vhost = %d", envelope.VhostHTTPPort)
	}
	if !strings.Contains(envelope.FrpcTOML, `customDomains = ["route-ch-second.yunqiao.local"]`) {
		t.Fatalf("second public port lacks internal route alias:\n%s", envelope.FrpcTOML)
	}
	if !strings.Contains(envelope.FrpcTOML, `hostHeaderRewrite = "203.0.113.10:37002"`) || strings.Count(envelope.FrpcTOML, "hostHeaderRewrite") != 1 {
		t.Fatalf("additional route does not restore only its public Host:\n%s", envelope.FrpcTOML)
	}
	device, _ := service.control.DeviceByID(exchange.DeviceID)
	policy := service.policyFor(device, envelope, exchange.DataToken)
	if len(policy.Proxies) != 2 || policy.Proxies[1].CustomDomains[0] != "route-ch-second.yunqiao.local" {
		t.Fatalf("plugin route aliases = %+v", policy.Proxies)
	}
}

func TestHTTPCreateSameHostOnDifferentPublicPorts(t *testing.T) {
	dir := t.TempDir()
	config := Config{
		PublicURL: "http://127.0.0.1:37100", RelayAddr: "127.0.0.1",
		DBPath: filepath.Join(dir, "manager.db"), DBSecret: controlplane.TestDBSecret,
		WorkDir: dir, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: 37120, VhostPortStart: 37130, AdminPortStart: 37140,
		RemotePortStart: 37150, RemoteRangeSize: 10, MaxInstances: 5,
	}
	service, err := NewServiceWithDependencies(config, ServiceDependencies{DisableReconcile: true, SkipInitialRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close(t.Context())
	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret,
		AttemptID: "http-multi-port-create", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, publicPort := range []int{37001, 37002} {
		payload := fmt.Sprintf(`{"device_id":%q,"name":"feiniu-%d","type":"http","local_ip":"127.0.0.1","local_port":18080,"custom_domain":"203.0.113.10:%d"}`, exchange.DeviceID, publicPort, publicPort)
		request := httptest.NewRequest(http.MethodPost, "/api/v1/tunnels", bytes.NewBufferString(payload))
		request.Header.Set("Authorization", "Bearer test-admin")
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		service.Handler("test-admin").ServeHTTP(recorder, request)
		if recorder.Code != http.StatusCreated {
			t.Fatalf("create public port %d: status=%d body=%s", publicPort, recorder.Code, recorder.Body.String())
		}
	}
	if _, err := service.control.RevokeDevice(exchange.DeviceID); err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"device_id":%q,"name":"revoked-device","type":"http","local_ip":"127.0.0.1","local_port":18080,"custom_domain":"203.0.113.10:37003"}`, exchange.DeviceID)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/tunnels", bytes.NewBufferString(payload))
	request.Header.Set("Authorization", "Bearer test-admin")
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, request)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "设备已撤销") {
		t.Fatalf("revoked device response = %d %s", recorder.Code, recorder.Body.String())
	}
}
