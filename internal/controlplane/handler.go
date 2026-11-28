package controlplane

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"yunqiao/internal/protocol"
)

const (
	exchangeBodyLimit   = 16 * 1024
	enrollmentBodyLimit = 4 * 1024
)

// Handler exposes the control plane without requiring a network listener.
type Handler struct {
	service        *Service
	adminTokenHash [sha256.Size]byte
}

// NewHandler constructs an API handler suitable for httptest.NewRecorder.
func NewHandler(service *Service, adminToken string) http.Handler {
	return &Handler{
		service:        service,
		adminTokenHash: sha256.Sum256([]byte(adminToken)),
	}
}

// ServeHTTP routes the fixed M1 API and applies security headers to every response.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	switch r.URL.Path {
	case "/api/health":
		if r.Method != http.MethodGet {
			writeError(w, &Error{Code: "method_not_allowed", Status: 405, Message: "method not allowed"}, http.MethodGet)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":       "ok",
			"role":         "manager",
			"frpConnected": false,
			"engineState":  "not_started",
		})
	case "/api/v1/enrollments":
		if r.Method != http.MethodPost {
			writeError(w, &Error{Code: "method_not_allowed", Status: 405, Message: "method not allowed"}, http.MethodPost)
			return
		}
		if !h.authorizeAdmin(r) {
			writeError(w, &Error{Code: "unauthorized", Status: 401, Message: "administrator authorization is required"}, "")
			return
		}
		var body struct{}
		if err := decodeJSON(w, r, &body, enrollmentBodyLimit, true); err != nil {
			writeError(w, err, "")
			return
		}
		enrollment, err := h.service.CreateEnrollmentFrom(sourceIP(r))
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, enrollment)
	case "/api/v1/enrollments/exchange":
		if r.Method != http.MethodPost {
			writeError(w, &Error{Code: "method_not_allowed", Status: 405, Message: "method not allowed"}, http.MethodPost)
			return
		}
		var request protocol.ExchangeRequest
		if err := decodeJSON(w, r, &request, exchangeBodyLimit, false); err != nil {
			err = h.service.rejectExchange(protocolExchangeIdentity{sourceIP: sourceIP(r)}, err)
			writeError(w, err, "")
			return
		}
		response, err := h.service.ExchangeFrom(request, sourceIP(r))
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, response)
	case "/api/v1/devices":
		if r.Method != http.MethodGet {
			writeError(w, &Error{Code: "method_not_allowed", Status: 405, Message: "method not allowed"}, http.MethodGet)
			return
		}
		if !h.authorizeAdmin(r) {
			writeError(w, &Error{Code: "unauthorized", Status: 401, Message: "administrator authorization is required"}, "")
			return
		}
		writeJSON(w, http.StatusOK, protocol.DeviceList{Devices: h.service.Devices()})
	default:
		writeError(w, &Error{Code: "not_found", Status: 404, Message: "endpoint not found"}, "")
	}
}

// sourceIP uses the direct peer only. Forwarded headers require explicit
// trusted-proxy configuration and are therefore intentionally ignored.
func sourceIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (h *Handler) authorizeAdmin(r *http.Request) bool {
	header := r.Header.Get("Authorization")
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return false
	}
	presentedHash := sha256.Sum256([]byte(parts[1]))
	return subtle.ConstantTimeCompare(h.adminTokenHash[:], presentedHash[:]) == 1
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination interface{}, limit int64, allowEmpty bool) *Error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return nil
		}
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return &Error{Code: "request_too_large", Status: 413, Message: "request body exceeds the size limit"}
		}
		return &Error{Code: "invalid_json", Status: 400, Message: "request body must be a single valid JSON object"}
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return &Error{Code: "request_too_large", Status: 413, Message: "request body exceeds the size limit"}
		}
		return &Error{Code: "invalid_json", Status: 400, Message: "request body must be a single valid JSON object"}
	}
	return nil
}

func writeServiceError(w http.ResponseWriter, err error) {
	var apiError *Error
	if errors.As(err, &apiError) {
		writeError(w, apiError, "")
		return
	}
	writeError(w, internalError(), "")
}

func writeError(w http.ResponseWriter, apiError *Error, allow string) {
	if apiError.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	if allow != "" {
		w.Header().Set("Allow", allow)
	}
	writeJSON(w, apiError.Status, protocol.ErrorBody{Error: protocol.APIError{
		Code:    apiError.Code,
		Message: apiError.Message,
	}})
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	encoded, err := json.Marshal(value)
	if err != nil {
		encoded = []byte(`{"error":{"code":"internal_error","message":"internal control plane error"}}`)
		status = http.StatusInternalServerError
	}
	encoded = append(encoded, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}
