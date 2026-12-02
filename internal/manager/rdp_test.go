package manager

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"yunqiao/internal/apps"
)

func TestRDPTemplateAndAuthenticatedLaunchFile(t *testing.T) {
	service, exchange := newTCPTestService(t)
	templates := performTCPRequest(t, service, http.MethodGet, "/api/v1/app-templates", nil, "", true)
	if templates.Code != http.StatusOK || !strings.Contains(templates.Body.String(), `"id":"rdp"`) || !strings.Contains(templates.Body.String(), `"default_port":3389`) {
		t.Fatalf("RDP template missing: %d %s", templates.Code, templates.Body.String())
	}
	created := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "家庭 Windows", "template_id": "rdp",
		"local_ip": "127.0.0.1", "username_hint": `HOME\alice`, "display_mode": "fullscreen",
	}, "op-rdp-create", true)
	if created.Code != http.StatusCreated {
		t.Fatalf("create RDP: %d %s", created.Code, created.Body.String())
	}
	channel := decodeTCPResponse(t, created)["channel"].(map[string]interface{})
	if channel["type"] != "tcp" || channel["local_port"].(float64) != 3389 || channel["template_version"] != "1" || channel["app_id"] == "" {
		t.Fatalf("RDP defaults missing: %+v", channel)
	}
	appID := channel["app_id"].(string)
	path := "/api/v1/apps/" + appID + "/launch-file?format=rdp"
	unauthorized := performTCPRequest(t, service, http.MethodGet, path, nil, "", false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized RDP download status=%d", unauthorized.Code)
	}
	response := performTCPRequest(t, service, http.MethodGet, path, nil, "", true)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/rdp" {
		t.Fatalf("RDP download response: %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	expected, err := apps.RDPFile("127.0.0.1:37150", `HOME\alice`, "fullscreen")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response.Body.Bytes(), expected) {
		t.Fatal("RDP download bytes differ from the versioned template")
	}
	if !strings.Contains(response.Header().Get("Content-Disposition"), ".rdp") {
		t.Fatalf("RDP filename missing: %v", response.Header())
	}
	wrongFormat := performTCPRequest(t, service, http.MethodGet, "/api/v1/apps/"+appID+"/launch-file?format=txt", nil, "", true)
	if wrongFormat.Code != http.StatusBadRequest {
		t.Fatalf("wrong RDP format status=%d", wrongFormat.Code)
	}
	missing := performTCPRequest(t, service, http.MethodGet, "/api/v1/apps/app_missing/launch-file?format=rdp", nil, "", true)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unknown app status=%d", missing.Code)
	}
}

func TestRDPTemplateRejectsInvalidInput(t *testing.T) {
	service, exchange := newTCPTestService(t)
	for _, test := range []struct {
		name        string
		username    string
		displayMode string
		code        string
	}{
		{name: "directive", username: "alice\r\nprompt for credentials:i:0", displayMode: "windowed", code: "invalid_username_hint"},
		{name: "display", username: "alice", displayMode: "unknown", code: "invalid_display_mode"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", map[string]interface{}{
				"device_id": exchange.DeviceID, "name": test.name, "template_id": "rdp", "type": "tcp",
				"local_ip": "127.0.0.1", "local_port": 3389, "username_hint": test.username, "display_mode": test.displayMode,
			}, "op-rdp-"+test.name, true)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), test.code) {
				t.Fatalf("invalid RDP status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	items, err := service.channels.List(exchange.DeviceID)
	if err != nil || len(items) != 0 {
		t.Fatalf("invalid RDP channels persisted: %+v %v", items, err)
	}
}
