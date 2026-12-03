package manager

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"yunqiao/internal/controlplane"
	"yunqiao/internal/protocol"
)

func TestImportHTTPDraftAndPublish(t *testing.T) {
	dir := t.TempDir()
	config := Config{
		PublicURL: "http://127.0.0.1:37100", RelayAddr: "127.0.0.1",
		DBPath: filepath.Join(dir, "manager.db"), DBSecret: controlplane.TestDBSecret,
		WorkDir: dir, PluginAddr: managerTestPluginAddr(t), SkipEngineStart: true,
		BindPortStart: 37120, VhostPortStart: 37130, AdminPortStart: 37140, FrpcAdminPortStart: 37210,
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
	exchange, err := service.control.Exchange(protocol.ExchangeRequest{EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret, AttemptID: "import-http-test", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"}})
	if err != nil {
		t.Fatal(err)
	}
	handler := service.Handler("test-admin")
	body := []byte(`{"import_id":"legacy-import","toml":"[[proxies]]\nname = \"旧相册服务\"\ntype = \"http\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 37161\ncustomDomains = [\"legacy.test\"]\n"}`)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+exchange.DeviceID+"/imports", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-admin")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create import status %d: %s", response.Code, response.Body.String())
	}
	publish := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+exchange.DeviceID+"/imports/legacy-import/publish", nil)
	publish.Header.Set("Authorization", "Bearer test-admin")
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, publish)
	if result.Code != http.StatusOK {
		t.Fatalf("publish import status %d: %s", result.Code, result.Body.String())
	}
}
