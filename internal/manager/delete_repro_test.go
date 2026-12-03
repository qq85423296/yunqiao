package manager

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"yunqiao/internal/controlplane"
	"yunqiao/internal/protocol"
)

func TestRevokeThenDeleteDeviceFullCycle(t *testing.T) {
	dir := t.TempDir()
	config := Config{
		PublicURL: "http://127.0.0.1:37100", RelayAddr: "127.0.0.1",
		DBPath:   filepath.Join(dir, "manager.db"),
		DBSecret: controlplane.TestDBSecret,
		WorkDir:  dir, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: 37120, VhostPortStart: 37130, AdminPortStart: 37140,
		RemotePortStart: 37150, RemoteRangeSize: 10, MaxInstances: 5,
	}
	service, err := NewServiceWithDependencies(config, ServiceDependencies{DisableReconcile: true, SkipInitialRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close(t.Context())

	// 创建设备
	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret,
		AttemptID: "delete-repro", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	deviceID := exchange.DeviceID

	// 创建一条 HTTP 通道（模拟 aisql）
	payload := fmt.Sprintf(`{"device_id":%q,"name":"aisql","type":"http","local_ip":"127.0.0.1","local_port":18080,"custom_domain":"203.0.113.10:37099"}`, deviceID)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/tunnels", bytes.NewBufferString(payload))
	request.Header.Set("Authorization", "Bearer test-admin")
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create tunnel: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// 撤销设备
	revokeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+deviceID+"/revoke", nil)
	revokeRequest.Header.Set("Authorization", "Bearer test-admin")
	recorder = httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, revokeRequest)
	if recorder.Code != http.StatusOK && recorder.Code != http.StatusConflict {
		t.Fatalf("revoke: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// 删除设备 —— 这里复现 internal manager error
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/devices/"+deviceID+"/delete", nil)
	deleteRequest.Header.Set("Authorization", "Bearer test-admin")
	recorder = httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, deleteRequest)
	if recorder.Code != http.StatusOK {
		t.Fatalf("delete: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"deleted":true`) {
		t.Fatalf("delete body: %s", recorder.Body.String())
	}
}
