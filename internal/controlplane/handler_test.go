package controlplane

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"yunqiao/internal/protocol"
)

func recordRequest(handler http.Handler, method, path string, body []byte, adminToken string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if adminToken != "" {
		request.Header.Set("Authorization", "Bearer "+adminToken)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func decodeResponseBody[T any](t *testing.T, recorder *httptest.ResponseRecorder) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(recorder.Body.Bytes(), &value); err != nil {
		t.Fatalf("decode response %q: %v", recorder.Body.String(), err)
	}
	return value
}

func TestHandlerAdminAuthenticationAndHealth(t *testing.T) {
	service, _ := newTestService(t)
	handler := NewHandler(service, "admin-test-token")
	for _, path := range []string{"/api/v1/enrollments", "/api/v1/devices"} {
		method := http.MethodGet
		if path == "/api/v1/enrollments" {
			method = http.MethodPost
		}
		for _, token := range []string{"", "wrong-token"} {
			recorder := recordRequest(handler, method, path, nil, token)
			if recorder.Code != http.StatusUnauthorized {
				t.Fatalf("%s with token %q returned %d, want 401", path, token, recorder.Code)
			}
			body := decodeResponseBody[protocol.ErrorBody](t, recorder)
			if body.Error.Code != "unauthorized" {
				t.Fatalf("error code = %q, want unauthorized", body.Error.Code)
			}
		}
	}

	health := recordRequest(handler, http.MethodGet, "/api/health", nil, "")
	if health.Code != http.StatusOK || health.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("health status/security header = %d/%q", health.Code, health.Header().Get("X-Content-Type-Options"))
	}
	var healthBody map[string]interface{}
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil || healthBody["role"] != "manager" {
		t.Fatalf("health body = %s, error = %v", health.Body.String(), err)
	}
	created := recordRequest(handler, http.MethodPost, "/api/v1/enrollments", nil, "admin-test-token")
	if created.Code != http.StatusCreated {
		t.Fatalf("authorized enrollment creation returned %d: %s", created.Code, created.Body.String())
	}
	devices := recordRequest(handler, http.MethodGet, "/api/v1/devices", nil, "admin-test-token")
	if devices.Code != http.StatusOK {
		t.Fatalf("authorized device list returned %d", devices.Code)
	}
}

func TestHandlerExchangeAndDeviceListDoNotExposeSecrets(t *testing.T) {
	service, _ := newTestService(t)
	handler := NewHandler(service, "admin-test-token")
	enrollment := mustEnrollment(t, service)
	requestBody, err := json.Marshal(exchangeRequest(enrollment, "attempt-http-handler"))
	if err != nil {
		t.Fatal(err)
	}
	exchanged := recordRequest(handler, http.MethodPost, "/api/v1/enrollments/exchange", requestBody, "")
	if exchanged.Code != http.StatusOK {
		t.Fatalf("exchange returned %d: %s", exchanged.Code, exchanged.Body.String())
	}
	response := decodeResponseBody[protocol.ExchangeResponse](t, exchanged)
	listed := recordRequest(handler, http.MethodGet, "/api/v1/devices", nil, "admin-test-token")
	if listed.Code != http.StatusOK {
		t.Fatalf("device list returned %d: %s", listed.Code, listed.Body.String())
	}
	bodyText := listed.Body.String()
	for _, secret := range []string{enrollment.Secret, response.ControlToken, response.DataToken} {
		if strings.Contains(bodyText, secret) {
			t.Fatal("device list exposed a secret or token")
		}
	}
	for _, field := range []string{"control_token", "data_token", "secretHash", "secret_hash"} {
		if strings.Contains(bodyText, field) {
			t.Fatalf("device list exposed sensitive field %q", field)
		}
	}
	devices := decodeResponseBody[protocol.DeviceList](t, listed)
	if len(devices.Devices) != 1 {
		t.Fatalf("device count = %d, want 1", len(devices.Devices))
	}
	device := devices.Devices[0]
	if device.DeviceID != response.DeviceID || device.RelayInstance.RelayInstanceID != response.RelayInstance.RelayInstanceID {
		t.Fatal("device list does not match the exchange identity")
	}
	if device.DesiredRevision != 1 || device.ObservedRevision != 0 || device.RelayInstance.EngineState != "not_started" {
		t.Fatalf("device list has incorrect real state: %+v", device)
	}
}

func TestHandlerRejectsOversizedAndInvalidRequests(t *testing.T) {
	service, _ := newTestService(t)
	handler := NewHandler(service, "admin-test-token")
	oversized := recordRequest(handler, http.MethodPost, "/api/v1/enrollments/exchange", []byte(strings.Repeat(" ", exchangeBodyLimit+1)), "")
	if oversized.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized exchange returned %d, want 413: %s", oversized.Code, oversized.Body.String())
	}
	body := decodeResponseBody[protocol.ErrorBody](t, oversized)
	if body.Error.Code != "request_too_large" {
		t.Fatalf("oversized error code = %q", body.Error.Code)
	}

	invalid := recordRequest(handler, http.MethodPost, "/api/v1/enrollments/exchange", []byte(`{"enrollment_id":`), "")
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON returned %d, want 400", invalid.Code)
	}
	unknownField := recordRequest(handler, http.MethodPost, "/api/v1/enrollments", []byte(`{"unexpected":true}`), "admin-test-token")
	if unknownField.Code != http.StatusBadRequest {
		t.Fatalf("unknown enrollment field returned %d, want 400", unknownField.Code)
	}
}
