package controlplane

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/protocol"
)

func newRateTestService(t *testing.T, clock *testClock, rate RateLimitConfig) *Service {
	t.Helper()
	service, err := NewService(ServiceConfig{
		Allocator: AllocatorConfig{
			BindPortStart:      37100,
			VhostHTTPPortStart: 37200,
			RemotePortStart:    37300,
			RemoteRangeSize:    10,
			MaxInstances:       20,
		},
		Now:       clock.Now,
		RateLimit: rate,
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func unknownExchange(enrollment protocol.Enrollment, attemptID string) protocol.ExchangeRequest {
	request := exchangeRequest(enrollment, attemptID)
	request.EnrollmentID = "enr_unknown_" + attemptID
	return request
}

func TestExchangeIPRateLimitAndIdempotentBypass(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 4, 0, 0, 0, time.UTC)}
	service := newRateTestService(t, clock, RateLimitConfig{
		IPLimit:     2,
		GlobalLimit: 100,
	})
	enrollment := mustEnrollment(t, service)
	request := exchangeRequest(enrollment, "attempt-rate-original")
	first, err := service.ExchangeFrom(request, "203.0.113.1")
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 25; index++ {
		retry, err := service.ExchangeFrom(request, "203.0.113.1")
		if err != nil || !reflect.DeepEqual(retry, first) {
			t.Fatalf("legal idempotent retry %d was limited or changed: error=%v", index, err)
		}
	}
	_, err = service.ExchangeFrom(unknownExchange(enrollment, "attempt-rate-unknown-1"), "203.0.113.1")
	requireErrorCode(t, err, "enrollment_not_found")
	_, err = service.ExchangeFrom(unknownExchange(enrollment, "attempt-rate-unknown-2"), "203.0.113.1")
	requireErrorCode(t, err, "rate_limited")
	if err.(*Error).Status != http.StatusTooManyRequests {
		t.Fatalf("rate limit status = %d, want 429", err.(*Error).Status)
	}
	_, err = service.ExchangeFrom(unknownExchange(enrollment, "attempt-rate-other-ip"), "203.0.113.2")
	requireErrorCode(t, err, "enrollment_not_found")
	retry, err := service.ExchangeFrom(request, "203.0.113.1")
	if err != nil || !reflect.DeepEqual(retry, first) {
		t.Fatal("per-IP limit broke a legal same-attempt retry")
	}
	clock.Advance(10 * time.Minute)
	_, err = service.ExchangeFrom(unknownExchange(enrollment, "attempt-rate-after-window"), "203.0.113.1")
	requireErrorCode(t, err, "enrollment_not_found")
}

func TestExchangeGlobalRateLimit(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 4, 0, 0, 0, time.UTC)}
	service := newRateTestService(t, clock, RateLimitConfig{IPLimit: 10, GlobalLimit: 2})
	enrollment := mustEnrollment(t, service)
	for index, expected := range []string{"enrollment_not_found", "enrollment_not_found", "global_rate_limited"} {
		_, err := service.ExchangeFrom(unknownExchange(enrollment, fmt.Sprintf("attempt-global-%d", index)), fmt.Sprintf("203.0.113.%d", index+10))
		requireErrorCode(t, err, expected)
	}
}

func TestExchangeFiveFailuresLockAndLegalAttemptStillWorks(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 5, 0, 0, 0, time.UTC)}
	service := newRateTestService(t, clock, RateLimitConfig{IPLimit: 100, GlobalLimit: 1000})
	enrollment := mustEnrollment(t, service)
	request := exchangeRequest(enrollment, "attempt-lock-original")
	first, err := service.ExchangeFrom(request, "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 5; index++ {
		wrong := request
		wrong.Secret = strings.Repeat("0", 64)
		if wrong.Secret == enrollment.Secret {
			wrong.Secret = strings.Repeat("f", 64)
		}
		_, err := service.ExchangeFrom(wrong, fmt.Sprintf("203.0.113.%d", index+20))
		requireErrorCode(t, err, "invalid_enrollment_secret")
	}
	wrong := request
	wrong.Secret = strings.Repeat("0", 64)
	_, err = service.ExchangeFrom(wrong, "203.0.113.30")
	requireErrorCode(t, err, "enrollment_locked")
	if err.(*Error).Status != http.StatusTooManyRequests {
		t.Fatalf("enrollment lock status = %d, want 429", err.(*Error).Status)
	}
	retry, err := service.ExchangeFrom(request, "203.0.113.40")
	if err != nil || !reflect.DeepEqual(retry, first) {
		t.Fatal("enrollment lock broke legal idempotent retry with the correct secret")
	}
	different := exchangeRequest(enrollment, "attempt-lock-different")
	_, err = service.Exchange(different)
	requireErrorCode(t, err, "enrollment_locked")
	clock.Advance(10 * time.Minute)
	_, err = service.Exchange(different)
	requireErrorCode(t, err, "enrollment_used")
	entries, err := service.AuditEntries(0)
	if err != nil {
		t.Fatal(err)
	}
	var failures, locks, successes int
	for _, entry := range entries {
		switch entry.Result {
		case "failure":
			if entry.ErrorCode == "invalid_enrollment_secret" {
				failures++
			}
		case "rate_limited":
			if entry.ErrorCode == "enrollment_locked" {
				locks++
			}
		case "success":
			successes++
		}
	}
	if failures != 5 || locks < 2 || successes < 2 {
		t.Fatalf("audit failure/lock/success counts = %d/%d/%d", failures, locks, successes)
	}
	assertAuditSafeAndComplete(t, entries, enrollment.Secret, first.ControlToken, first.DataToken)
}

func TestSQLiteEnrollmentLockSurvivesRestart(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 6, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "rate.sqlite")
	config := persistentTestConfig(path, clock)
	config.EnrollmentTTL = time.Hour
	service, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := mustEnrollment(t, service)
	for index := 0; index < 5; index++ {
		request := exchangeRequest(enrollment, fmt.Sprintf("attempt-persistent-lock-%d", index))
		request.Secret = strings.Repeat("0", 64)
		if request.Secret == enrollment.Secret {
			request.Secret = strings.Repeat("f", 64)
		}
		_, err := service.ExchangeFrom(request, fmt.Sprintf("203.0.113.%d", index+50))
		requireErrorCode(t, err, "invalid_enrollment_secret")
	}
	closeService(t, service)

	restarted := newPersistentTestService(t, path, clock)
	request := exchangeRequest(enrollment, "attempt-persistent-lock-sixth")
	_, err = restarted.ExchangeFrom(request, "203.0.113.60")
	requireErrorCode(t, err, "enrollment_locked")
	clock.Advance(10 * time.Minute)
	if _, err := restarted.Exchange(request); err != nil {
		t.Fatalf("valid exchange after persisted lock window error = %v", err)
	}
	closeService(t, restarted)
}

func TestHandlerReturns429AndAuditsRateLimit(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 7, 0, 0, 0, time.UTC)}
	service := newRateTestService(t, clock, RateLimitConfig{IPLimit: 1, GlobalLimit: 100})
	handler := NewHandler(service, "admin-test-token")
	enrollment := mustEnrollment(t, service)
	body, _ := json.Marshal(exchangeRequest(enrollment, "attempt-handler-rate-first"))
	first := recordRequest(handler, http.MethodPost, "/api/v1/enrollments/exchange", body, "")
	if first.Code != http.StatusOK {
		t.Fatalf("first exchange status = %d: %s", first.Code, first.Body.String())
	}
	limitedBody, _ := json.Marshal(unknownExchange(enrollment, "attempt-handler-rate-limit"))
	limited := recordRequest(handler, http.MethodPost, "/api/v1/enrollments/exchange", limitedBody, "")
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("limited exchange status = %d, want 429: %s", limited.Code, limited.Body.String())
	}
	errorBody := decodeResponseBody[protocol.ErrorBody](t, limited)
	if errorBody.Error.Code != "rate_limited" {
		t.Fatalf("limited error code = %q, want rate_limited", errorBody.Error.Code)
	}
	entries, err := service.AuditEntries(0)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, entry := range entries {
		if entry.Result == "rate_limited" && entry.ErrorCode == "rate_limited" && entry.SourceIP == "192.0.2.1" {
			found = true
		}
	}
	if !found {
		t.Fatal("HTTP rate limit was not audited with its source IP")
	}
}

func TestHandlerMalformedExchangeIsLimitedAndSafelyAudited(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 7, 30, 0, 0, time.UTC)}
	service := newRateTestService(t, clock, RateLimitConfig{IPLimit: 1, GlobalLimit: 100})
	handler := NewHandler(service, "admin-test-token")
	const injected = "do-not-audit-this-as-an-identifier"
	body := []byte(`{"enrollment_id":"` + injected + `",`)
	first := recordRequest(handler, http.MethodPost, "/api/v1/enrollments/exchange", body, "")
	if first.Code != http.StatusBadRequest {
		t.Fatalf("first malformed exchange status = %d, want 400: %s", first.Code, first.Body.String())
	}
	second := recordRequest(handler, http.MethodPost, "/api/v1/enrollments/exchange", body, "")
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second malformed exchange status = %d, want 429: %s", second.Code, second.Body.String())
	}
	entries, err := service.AuditEntries(0)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(entries)
	if strings.Contains(string(encoded), injected) {
		t.Fatal("malformed request injected untrusted text into audit")
	}
	var failure, limited bool
	for _, entry := range entries {
		failure = failure || (entry.Result == "failure" && entry.ErrorCode == "invalid_json" && entry.ObjectID == "")
		limited = limited || (entry.Result == "rate_limited" && entry.ErrorCode == "rate_limited")
	}
	if !failure || !limited {
		t.Fatalf("malformed exchange audit failure/limit = %v/%v", failure, limited)
	}
}

func TestDefaultRateLimitConfig(t *testing.T) {
	config := DefaultRateLimitConfig()
	if config.IPLimit != 20 || config.IPWindow != 10*time.Minute || config.EnrollmentFailureLimit != 5 || config.EnrollmentLockout != 10*time.Minute {
		t.Fatalf("unexpected default rate policy: %+v", config)
	}
}
