package manager

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAppCenterFourKindsAndLifecycle(t *testing.T) {
	service, exchange := newTCPTestService(t)
	inputs := []map[string]interface{}{
		{"name": "相册", "type": "http", "local_ip": "127.0.0.1", "local_port": 8080, "custom_domain": "photos.example.test"},
		{"name": "数据库", "type": "tcp", "local_ip": "127.0.0.1", "local_port": 5432},
		{"name": "NAS SSH", "template_id": "ssh", "local_ip": "127.0.0.1", "username_hint": "root"},
		{"name": "Windows RDP", "template_id": "rdp", "local_ip": "127.0.0.1", "username_hint": `HOME\alice`, "display_mode": "fullscreen"},
	}
	ids := make([]string, 0, 4)
	for index, input := range inputs {
		input["device_id"] = exchange.DeviceID
		response := performTCPRequest(t, service, http.MethodPost, "/api/v1/apps", input, fmt.Sprintf("op-app-%d", index), true)
		if response.Code != http.StatusCreated {
			t.Fatalf("create app %d: %d %s", index, response.Code, response.Body.String())
		}
		app := decodeTCPResponse(t, response)["app"].(map[string]interface{})
		ids = append(ids, app["id"].(string))
	}
	listed := performTCPRequest(t, service, http.MethodGet, "/api/v1/apps", nil, "", true)
	if listed.Code != http.StatusOK {
		t.Fatalf("list apps: %d %s", listed.Code, listed.Body.String())
	}
	var listBody struct {
		Apps []struct {
			ID         string `json:"id"`
			LaunchKind string `json:"launch_kind"`
			Channel    struct {
				ChannelID string `json:"channel_id"`
			} `json:"channel"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if len(listBody.Apps) != 4 {
		t.Fatalf("app count = %d", len(listBody.Apps))
	}
	expectedKinds := []string{"browser", "endpoint", "command", "file"}
	expectedByID := make(map[string]string)
	for index, id := range ids {
		expectedByID[id] = expectedKinds[index]
	}
	for _, app := range listBody.Apps {
		if app.LaunchKind != expectedByID[app.ID] || app.Channel.ChannelID == "" {
			t.Errorf("app %s wrong launch mapping: %+v", app.ID, app)
		}
	}

	filtered := performTCPRequest(t, service, http.MethodGet, "/api/v1/apps?query=ssh&device_id="+exchange.DeviceID, nil, "", true)
	if !strings.Contains(filtered.Body.String(), "NAS SSH") || strings.Contains(filtered.Body.String(), "Windows RDP") {
		t.Fatalf("app query filter failed: %s", filtered.Body.String())
	}
	firstPage := performTCPRequest(t, service, http.MethodGet, "/api/v1/apps?limit=2", nil, "", true)
	var page struct {
		Apps []map[string]interface{} `json:"apps"`
		Next string                   `json:"next_cursor"`
	}
	if err := json.Unmarshal(firstPage.Body.Bytes(), &page); err != nil || len(page.Apps) != 2 || page.Next == "" {
		t.Fatalf("first app page: %+v %v", page, err)
	}
	secondPage := performTCPRequest(t, service, http.MethodGet, "/api/v1/apps?limit=2&cursor="+page.Next, nil, "", true)
	var second struct {
		Apps []map[string]interface{} `json:"apps"`
	}
	if err := json.Unmarshal(secondPage.Body.Bytes(), &second); err != nil || len(second.Apps) != 2 {
		t.Fatalf("second app page: %s %v", secondPage.Body.String(), err)
	}

	favorite := performTCPRequest(t, service, http.MethodPatch, "/api/v1/apps/"+ids[2], map[string]interface{}{"favorite": true, "sort_order": -1}, "op-favorite", true)
	if favorite.Code != http.StatusOK || !strings.Contains(favorite.Body.String(), `"favorite":true`) {
		t.Fatalf("favorite app: %d %s", favorite.Code, favorite.Body.String())
	}

	for index, id := range ids {
		response := performTCPRequest(t, service, http.MethodPost, "/api/v1/apps/"+id+"/launch", nil, "op-launch-"+id, true)
		if response.Code != http.StatusOK {
			t.Fatalf("launch %s: %d %s", expectedKinds[index], response.Code, response.Body.String())
		}
		body := decodeTCPResponse(t, response)
		if body["kind"] != expectedKinds[index] {
			t.Fatalf("launch kind = %v want %s", body["kind"], expectedKinds[index])
		}
		if index == 1 && body["endpoint"] == "" {
			t.Fatal("TCP launch lacks endpoint")
		}
		if index == 2 && body["command"] != "ssh -p 37151 root@127.0.0.1" {
			t.Fatalf("SSH launch command = %v", body["command"])
		}
		if index == 3 {
			token := body["launch_token"].(string)
			if len(token) != 64 || !strings.Contains(body["file_url"].(string), "format=rdp") {
				t.Fatalf("RDP launch response = %+v", body)
			}
			request := httptest.NewRequest(http.MethodGet, body["file_url"].(string), nil)
			request.Header.Set("X-Yunqiao-Launch", token)
			recorder := httptest.NewRecorder()
			service.Handler("test-admin").ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("launch grant download: %d %s", recorder.Code, recorder.Body.String())
			}
			now := time.Now().UTC()
			service.now = func() time.Time { return now.Add(2 * time.Minute) }
			expired := httptest.NewRecorder()
			request = httptest.NewRequest(http.MethodGet, body["file_url"].(string), nil)
			request.Header.Set("X-Yunqiao-Launch", token)
			service.Handler("test-admin").ServeHTTP(expired, request)
			if expired.Code != http.StatusUnauthorized {
				t.Fatalf("expired launch grant status=%d", expired.Code)
			}
		}
	}
	latest, err := service.channels.Latest(exchange.DeviceID)
	if err != nil || latest.Revision != 4 {
		t.Fatalf("launch duplicated configuration: %+v %v", latest, err)
	}
	deleted := performTCPRequest(t, service, http.MethodDelete, "/api/v1/apps/"+ids[1], nil, "op-delete-app", true)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete app: %d %s", deleted.Code, deleted.Body.String())
	}
	if _, err := service.channels.GetApp(ids[1]); err == nil {
		t.Fatal("deleted app remained in projection")
	}
	unauthorized := performTCPRequest(t, service, http.MethodGet, "/api/v1/apps", nil, "", false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized apps status=%d", unauthorized.Code)
	}
}

func TestAppRejectsUnsafeExternalScheme(t *testing.T) {
	service, exchange := newTCPTestService(t)
	response := performTCPRequest(t, service, http.MethodPost, "/api/v1/apps", map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "<img src=x>", "type": "http", "local_ip": "127.0.0.1", "local_port": 8080, "custom_domain": "javascript:alert(1)",
	}, "op-unsafe", true)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unsafe external scheme status=%d body=%s", response.Code, response.Body.String())
	}
}
