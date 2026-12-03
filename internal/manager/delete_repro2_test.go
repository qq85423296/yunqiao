package manager

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"yunqiao/internal/controlplane"
	"yunqiao/internal/protocol"
)

// 模拟升级后数据库：先插入 agent 上报数据，再执行删除。
func TestDeleteAfterAgentReport(t *testing.T) {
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

	enrollment, err := service.control.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret,
		AttemptID: "del-after-report", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	deviceID := exchange.DeviceID

	// 模拟连接端上报 agent 元数据（升级后正常会发生）
	if err := service.control.RecordAgentMetadata(deviceID, "0.4.13", []string{"http_tunnel", "tcp_tunnel"}, "running", []string{"windows_service"}, "connected"); err != nil {
		t.Fatalf("record metadata: %v", err)
	}

	// 撤销
	revokeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+deviceID+"/revoke", nil)
	revokeRequest.Header.Set("Authorization", "Bearer test-admin")
	recorder := httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, revokeRequest)
	if recorder.Code != http.StatusOK && recorder.Code != http.StatusConflict {
		t.Fatalf("revoke: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// 删除
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/devices/"+deviceID+"/delete", nil)
	deleteRequest.Header.Set("Authorization", "Bearer test-admin")
	recorder = httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, deleteRequest)
	if recorder.Code != http.StatusOK {
		t.Fatalf("delete after report: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	fmt.Println("delete after agent report: OK")
}
