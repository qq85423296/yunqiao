package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
	"yunqiao/internal/protocol"
)

func newTCPTestService(t *testing.T) (*Service, protocol.ExchangeResponse) {
	t.Helper()
	directory := t.TempDir()
	service, err := NewServiceWithDependencies(Config{
		PublicURL: "http://127.0.0.1:37100", RelayAddr: "127.0.0.1",
		DBPath: filepath.Join(directory, "manager.db"), DBSecret: controlplane.TestDBSecret,
		WorkDir: directory, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: 37120, VhostPortStart: 37130, AdminPortStart: 37140,
		FrpcAdminPortStart: 37210, RemotePortStart: 37150, RemoteRangeSize: 10, MaxInstances: 5,
	}, ServiceDependencies{DisableReconcile: true, SkipInitialRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close(context.Background()) })
	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret,
		AttemptID: "tcp-api-test-" + strings.ReplaceAll(t.Name(), "/", "-"),
		Device:    protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return service, exchange
}

func performTCPRequest(t *testing.T, service *Service, method, path string, body interface{}, operationID string, authorized bool) *httptest.ResponseRecorder {
	t.Helper()
	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(encoded))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if authorized {
		request.Header.Set("Authorization", "Bearer test-admin")
	}
	if operationID != "" {
		request.Header.Set("Idempotency-Key", operationID)
	}
	recorder := httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, request)
	return recorder
}

func decodeTCPResponse(t *testing.T, recorder *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var response map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response %s: %v", recorder.Body.String(), err)
	}
	return response
}

func TestTCPCreateConfigPolicyAndIdempotency(t *testing.T) {
	service, exchange := newTCPTestService(t)
	payload := map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "NAS SSH", "type": "tcp",
		"local_ip": "::1", "local_port": 22, "note": "原生客户端", "operation_id": "op-create",
	}
	recorder := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", payload, "op-create", true)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create TCP status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	response := decodeTCPResponse(t, recorder)
	channel := response["channel"].(map[string]interface{})
	if channel["type"] != "tcp" || channel["remote_port"].(float64) != 37150 || channel["custom_domain"] != "" {
		t.Fatalf("unexpected TCP response: %+v", response)
	}
	if response["operation_id"] != "op-create" || response["revision"].(float64) != 1 {
		t.Fatalf("missing operation or revision: %+v", response)
	}
	envelope, err := service.channels.Latest(exchange.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.ValidateHash(); err != nil {
		t.Fatal(err)
	}
	if envelope.MinAgentVersion != "0.3.0" {
		t.Fatalf("TCP envelope minimum agent = %s", envelope.MinAgentVersion)
	}
	for _, expected := range []string{"type = \"tcp\"", "remotePort = 37150", ".tcp."} {
		if !strings.Contains(envelope.FrpcTOML, expected) {
			t.Errorf("TCP config missing %q:\n%s", expected, envelope.FrpcTOML)
		}
	}
	device, _ := service.control.DeviceByID(exchange.DeviceID)
	policy, exists := service.plugin.Policy(device.RelayInstance.RelayInstanceID)
	if exists && len(policy.Proxies) != 0 {
		t.Fatal("policy should only be installed during reconcile, not API creation")
	}
	generated := service.policyFor(device, envelope, exchange.DataToken)
	if len(generated.Proxies) != 1 || generated.Proxies[0].Type != "tcp" || generated.Proxies[0].RemotePort != 37150 {
		t.Fatalf("unexpected TCP policy: %+v", generated.Proxies)
	}

	replay := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", payload, "op-create", true)
	if replay.Code != http.StatusCreated || decodeTCPResponse(t, replay)["revision"].(float64) != 1 {
		t.Fatalf("idempotent replay failed: %d %s", replay.Code, replay.Body.String())
	}
	changed := map[string]interface{}{}
	for key, value := range payload {
		changed[key] = value
	}
	changed["local_port"] = 2222
	conflict := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", changed, "op-create", true)
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "operation_conflict") {
		t.Fatalf("operation conflict status=%d body=%s", conflict.Code, conflict.Body.String())
	}
	duplicate := map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "other", "type": "tcp",
		"local_ip": "127.0.0.1", "local_port": 23, "remote_port": 37150,
	}
	conflict = performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", duplicate, "op-other", true)
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "port_conflict") {
		t.Fatalf("port conflict status=%d body=%s", conflict.Code, conflict.Body.String())
	}
	unauthorized := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", payload, "op-unauthorized", false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status=%d", unauthorized.Code)
	}
	if _, err := service.control.RevokeDevice(exchange.DeviceID); err != nil {
		t.Fatal(err)
	}
	revokedReplay := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", payload, "op-create", true)
	if revokedReplay.Code != http.StatusCreated {
		t.Fatalf("original create replay after revoke: %d %s", revokedReplay.Code, revokedReplay.Body.String())
	}
}

func TestTCPUpdateGetPatchAndLifecycle(t *testing.T) {
	service, exchange := newTCPTestService(t)
	created := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "SSH", "type": "tcp",
		"local_ip": "127.0.0.1", "local_port": 22, "remote_port": 37151,
	}, "op-create", true)
	if created.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", created.Code, created.Body.String())
	}
	channelID := decodeTCPResponse(t, created)["channel"].(map[string]interface{})["channel_id"].(string)
	path := "/api/v1/tunnels/" + channelID
	get := performTCPRequest(t, service, http.MethodGet, path, nil, "", true)
	if get.Code != http.StatusOK || decodeTCPResponse(t, get)["channel"].(map[string]interface{})["type"] != "tcp" {
		t.Fatalf("get TCP: %d %s", get.Code, get.Body.String())
	}
	updated := performTCPRequest(t, service, http.MethodPut, path, map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "SSH 修改", "type": "tcp",
		"local_ip": "::1", "local_port": 2222, "remote_port": 37152,
		"expected_revision": 1, "note": "首次修改",
	}, "op-update", true)
	if updated.Code != http.StatusOK || decodeTCPResponse(t, updated)["revision"].(float64) != 2 {
		t.Fatalf("update TCP: %d %s", updated.Code, updated.Body.String())
	}
	patched := performTCPRequest(t, service, http.MethodPatch, path, map[string]interface{}{
		"note": "仅修改备注", "expected_revision": 2,
	}, "op-patch", true)
	patchedChannel := decodeTCPResponse(t, patched)["channel"].(map[string]interface{})
	if patched.Code != http.StatusOK || patchedChannel["note"] != "仅修改备注" || patchedChannel["local_port"].(float64) != 2222 || patchedChannel["remote_port"].(float64) != 37152 {
		t.Fatalf("patch TCP: %d %s", patched.Code, patched.Body.String())
	}
	stale := performTCPRequest(t, service, http.MethodPatch, path, map[string]interface{}{
		"note": "过期修改", "expected_revision": 1,
	}, "op-stale", true)
	if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), "revision_conflict") {
		t.Fatalf("stale CAS: %d %s", stale.Code, stale.Body.String())
	}
	for _, action := range []string{"disable", "enable"} {
		response := performTCPRequest(t, service, http.MethodPost, path+"/"+action, nil, "op-"+action, true)
		if response.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", action, response.Code, response.Body.String())
		}
	}
	deleted := performTCPRequest(t, service, http.MethodDelete, path, nil, "op-delete", true)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", deleted.Code, deleted.Body.String())
	}
	deletedRevision := decodeTCPResponse(t, deleted)["revision"]
	deletedReplay := performTCPRequest(t, service, http.MethodDelete, path, nil, "op-delete", true)
	if deletedReplay.Code != http.StatusOK || decodeTCPResponse(t, deletedReplay)["revision"] != deletedRevision {
		t.Fatalf("delete replay after removal: %d %s", deletedReplay.Code, deletedReplay.Body.String())
	}
	leases, err := service.channels.ListPortLeases(exchange.RelayInstance.RelayInstanceID)
	if err == nil && len(leases) > 0 {
		for _, lease := range leases {
			if lease.State != channels.LeaseReleasing {
				t.Fatalf("deleted lease is not releasing: %+v", lease)
			}
		}
	}
	missing := performTCPRequest(t, service, http.MethodGet, path, nil, "", true)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("deleted GET status=%d", missing.Code)
	}
}

func TestTCPValidationErrors(t *testing.T) {
	service, exchange := newTCPTestService(t)
	for _, test := range []struct {
		name       string
		typeName   string
		remotePort int
		status     int
		code       string
	}{
		{name: "unknown", typeName: "sctp", status: 400, code: "unsupported_channel_type"},
		{name: "outside", typeName: "tcp", remotePort: 37999, status: 400, code: "port_out_of_range"},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := map[string]interface{}{"device_id": exchange.DeviceID, "name": test.name, "type": test.typeName, "local_ip": "127.0.0.1", "local_port": 22}
			if test.typeName == "tcp" {
				payload["remote_port"] = test.remotePort
			} else {
				payload["custom_domain"] = "bad.example.test"
			}
			response := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", payload, "op-"+test.name, true)
			if response.Code != test.status || !strings.Contains(response.Body.String(), test.code) {
				t.Fatalf("validation status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestProbeExternalTCP(t *testing.T) {
	var listener net.Listener
	var err error
	for port := 37450; port <= 37499; port++ {
		listener, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			break
		}
	}
	if listener == nil {
		t.Fatal("no available 37xxx TCP probe listener")
	}
	address := listener.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = connection.Close()
		}
	}()
	probe := probeExternalTCP(context.Background(), address)
	if !probe.Reachable || probe.Source != "manager_external_tcp" || probe.URL != "tcp://"+address {
		t.Fatalf("unexpected TCP probe: %+v", probe)
	}
	<-done
	_ = listener.Close()
	probe = probeExternalTCP(context.Background(), address)
	if probe.Reachable || probe.Error == "" {
		t.Fatalf("closed TCP listener was reported reachable: %+v", probe)
	}
}

func TestTCPResponseDoesNotExposeDataSecrets(t *testing.T) {
	service, exchange := newTCPTestService(t)
	response := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "SSH", "type": "tcp", "local_ip": "127.0.0.1", "local_port": 22,
	}, "op-safe", true)
	if strings.Contains(response.Body.String(), exchange.DataToken) {
		t.Fatal("API response leaked the data-plane token")
	}
}
