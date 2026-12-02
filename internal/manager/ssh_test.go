package manager

import (
	"net/http"
	"strings"
	"testing"
)

func TestSSHTemplateCreateAndLaunchCommand(t *testing.T) {
	service, exchange := newTCPTestService(t)
	templates := performTCPRequest(t, service, http.MethodGet, "/api/v1/app-templates", nil, "", true)
	if templates.Code != http.StatusOK || !strings.Contains(templates.Body.String(), `"id":"ssh"`) || !strings.Contains(templates.Body.String(), `"default_port":22`) {
		t.Fatalf("templates: %d %s", templates.Code, templates.Body.String())
	}
	unauthorized := performTCPRequest(t, service, http.MethodGet, "/api/v1/app-templates", nil, "", false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized templates status=%d", unauthorized.Code)
	}
	created := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", map[string]interface{}{
		"device_id": exchange.DeviceID, "name": "家庭 NAS SSH", "template_id": "ssh",
		"local_ip": "127.0.0.1", "username_hint": "root", "note": "使用原生 OpenSSH",
	}, "op-ssh-create", true)
	if created.Code != http.StatusCreated {
		t.Fatalf("create SSH: %d %s", created.Code, created.Body.String())
	}
	response := decodeTCPResponse(t, created)
	channel := response["channel"].(map[string]interface{})
	channelID := channel["channel_id"].(string)
	if channel["type"] != "tcp" || channel["local_port"].(float64) != 22 || channel["template_version"] != "1" {
		t.Fatalf("SSH defaults not applied: %+v", channel)
	}
	get := performTCPRequest(t, service, http.MethodGet, "/api/v1/tunnels/"+channelID, nil, "", true)
	command := decodeTCPResponse(t, get)["channel"].(map[string]interface{})["launch_command"]
	if command != "ssh -p 37150 root@127.0.0.1" {
		t.Fatalf("unexpected launch command: %v", command)
	}
	envelope, err := service.channels.Latest(exchange.DeviceID)
	if err != nil || !strings.Contains(envelope.FrpcTOML, "localPort = 22") {
		t.Fatalf("SSH config: %+v %v", envelope, err)
	}
	patched := performTCPRequest(t, service, http.MethodPatch, "/api/v1/tunnels/"+channelID, map[string]interface{}{
		"username_hint": "nas-admin", "expected_revision": 1,
	}, "op-ssh-patch", true)
	if patched.Code != http.StatusOK {
		t.Fatalf("patch SSH username: %d %s", patched.Code, patched.Body.String())
	}
	get = performTCPRequest(t, service, http.MethodGet, "/api/v1/tunnels/"+channelID, nil, "", true)
	command = decodeTCPResponse(t, get)["channel"].(map[string]interface{})["launch_command"]
	if command != "ssh -p 37150 nas-admin@127.0.0.1" {
		t.Fatalf("updated launch command: %v", command)
	}
}

func TestSSHTemplateRejectsInvalidInput(t *testing.T) {
	service, exchange := newTCPTestService(t)
	for _, test := range []struct {
		name    string
		payload map[string]interface{}
		code    string
	}{
		{name: "injection", payload: map[string]interface{}{"template_id": "ssh", "username_hint": "root;id"}, code: "invalid_username_hint"},
		{name: "substitution", payload: map[string]interface{}{"template_id": "ssh", "username_hint": "root$(id)"}, code: "invalid_username_hint"},
		{name: "wrong protocol", payload: map[string]interface{}{"template_id": "ssh", "type": "http", "custom_domain": "ssh.example.test"}, code: "template_protocol_mismatch"},
		{name: "unknown version", payload: map[string]interface{}{"template_id": "ssh", "template_version": "999"}, code: "unknown_template_version"},
		{name: "unknown template", payload: map[string]interface{}{"template_id": "telnet", "type": "tcp"}, code: "unknown_template"},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := map[string]interface{}{"device_id": exchange.DeviceID, "name": test.name, "local_ip": "127.0.0.1", "local_port": 22}
			for key, value := range test.payload {
				payload[key] = value
			}
			response := performTCPRequest(t, service, http.MethodPost, "/api/v1/tunnels", payload, "op-"+test.name, true)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), test.code) {
				t.Fatalf("invalid SSH template status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	items, err := service.channels.List(exchange.DeviceID)
	if err != nil || len(items) != 0 {
		t.Fatalf("invalid templates partially persisted: %+v, %v", items, err)
	}
}
