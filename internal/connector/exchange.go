package connector

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"yunqiao/internal/protocol"
)

const exchangeResponseLimit = 1024 * 1024

// ExchangeParams contains the one-time material and device metadata for pairing.
type ExchangeParams struct {
	ManagerURL       string
	EnrollmentID     string
	EnrollmentSecret string
	AttemptID        string
	Device           protocol.DeviceMetadata
}

// Exchanger permits an in-memory exchange implementation in deterministic tests.
type Exchanger interface {
	Exchange(context.Context, ExchangeParams) (protocol.ExchangeResponse, error)
}

// HTTPExchanger calls the public manager exchange endpoint with a bounded client.
type HTTPExchanger struct {
	client *http.Client
}

// NewHTTPExchanger uses the supplied client or a standard-library timeout client.
func NewHTTPExchanger(client *http.Client) *HTTPExchanger {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPExchanger{client: client}
}

// RemoteError is a manager error reduced to non-secret status and code fields.
type RemoteError struct {
	Status int
	Code   string
}

func (e *RemoteError) Error() string {
	return fmt.Sprintf("manager exchange failed with HTTP %d and code %s", e.Status, e.Code)
}

// Exchange performs one real HTTP exchange without logging the enrollment secret.
func (c *HTTPExchanger) Exchange(ctx context.Context, params ExchangeParams) (protocol.ExchangeResponse, error) {
	managerURL, err := normalizeManagerURL(params.ManagerURL)
	if err != nil {
		return protocol.ExchangeResponse{}, err
	}
	if !validCredentialText(params.EnrollmentID, 1, 128) || !validAttemptID(params.AttemptID) {
		return protocol.ExchangeResponse{}, fmt.Errorf("pairing identifiers are invalid")
	}
	if len(params.EnrollmentSecret) != 64 {
		return protocol.ExchangeResponse{}, fmt.Errorf("enrollment secret must be 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(params.EnrollmentSecret); err != nil {
		return protocol.ExchangeResponse{}, fmt.Errorf("enrollment secret must be 64 hexadecimal characters")
	}
	requestBody, err := json.Marshal(protocol.ExchangeRequest{
		EnrollmentID: params.EnrollmentID,
		Secret:       params.EnrollmentSecret,
		AttemptID:    params.AttemptID,
		Device:       params.Device,
	})
	if err != nil {
		return protocol.ExchangeResponse{}, fmt.Errorf("encode exchange request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, managerURL+"/api/v1/enrollments/exchange", bytes.NewReader(requestBody))
	if err != nil {
		return protocol.ExchangeResponse{}, fmt.Errorf("create exchange request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return protocol.ExchangeResponse{}, fmt.Errorf("perform exchange request: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, exchangeResponseLimit+1))
	if err != nil {
		return protocol.ExchangeResponse{}, fmt.Errorf("read exchange response: %w", err)
	}
	if len(body) > exchangeResponseLimit {
		return protocol.ExchangeResponse{}, fmt.Errorf("exchange response exceeds the size limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		remoteError := &RemoteError{Status: response.StatusCode, Code: "http_error"}
		var errorBody protocol.ErrorBody
		if json.Unmarshal(body, &errorBody) == nil && validCredentialText(errorBody.Error.Code, 1, 128) {
			remoteError.Code = errorBody.Error.Code
		}
		return protocol.ExchangeResponse{}, remoteError
	}
	var exchangeResponse protocol.ExchangeResponse
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&exchangeResponse); err != nil {
		return protocol.ExchangeResponse{}, fmt.Errorf("decode exchange response: %w", err)
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return protocol.ExchangeResponse{}, fmt.Errorf("decode exchange response: trailing JSON data")
	}
	return exchangeResponse, nil
}

func normalizeManagerURL(value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("manager URL is required")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("manager URL must be an absolute http/https URL without credentials, query or fragment")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("manager URL must use http or https")
	}
	return strings.TrimRight(value, "/"), nil
}
