package manager

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"yunqiao/internal/controlplane"
	"yunqiao/internal/protocol"
)

func TestDeleteChannelWithMultiplePublicPorts(t *testing.T) {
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
		AttemptID: "delete-channel", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	deviceID := exchange.DeviceID

	ports := []int{37008, 37009, 37099, 37100}
	names := []string{"自动备份测试", "飞牛nas", "aisql", "pmp"}
	created := make([]string, 0, len(ports))
	for index, publicPort := range ports {
		payload := fmt.Sprintf(`{"device_id":%q,"name":%q,"type":"http","local_ip":"127.0.0.1","local_port":18080,"custom_domain":"203.0.113.10:%d"}`, deviceID, names[index], publicPort)
		request := httptest.NewRequest(http.MethodPost, "/api/v1/tunnels", bytes.NewBufferString(payload))
		request.Header.Set("Authorization", "Bearer test-admin")
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		service.Handler("test-admin").ServeHTTP(recorder, request)
		if recorder.Code != http.StatusCreated {
			t.Fatalf("create %s: status=%d body=%s", names[index], recorder.Code, recorder.Body.String())
		}
		var createdBody struct {
			Channel struct {
				ChannelID string `json:"channel_id"`
			} `json:"channel"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &createdBody); err != nil {
			t.Fatalf("decode create response: %v body=%s", err, recorder.Body.String())
		}
		created = append(created, createdBody.Channel.ChannelID)
	}
	t.Logf("created: %v", created)

	// 删除“自动备份测试”（ports[0]）
	target := created[0]
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/tunnels/"+target, nil)
	deleteRequest.Header.Set("Authorization", "Bearer test-admin")
	deleteRequest.Header.Set("Idempotency-Key", "op-delete-channel-1")
	deleteRequest.Header.Set("If-Match", "4")
	recorder := httptest.NewRecorder()
	service.Handler("test-admin").ServeHTTP(recorder, deleteRequest)
	t.Logf("delete status=%d body=%s", recorder.Code, recorder.Body.String())
	if recorder.Code != http.StatusOK {
		if strings.Contains(recorder.Body.String(), "internal") {
			t.Logf("REPRODUCED: internal manager error on channel delete")
		}
		t.Fatalf("delete failed")
	}
}
