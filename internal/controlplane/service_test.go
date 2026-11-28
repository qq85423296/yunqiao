package controlplane

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"yunqiao/internal/protocol"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

func newTestService(t *testing.T) (*Service, *testClock) {
	t.Helper()
	clock := &testClock{now: time.Date(2026, 11, 25, 1, 0, 0, 0, time.UTC)}
	service, err := NewService(ServiceConfig{
		PublicURL: "http://127.0.0.1:37000",
		Allocator: AllocatorConfig{
			BindPortStart:      37100,
			VhostHTTPPortStart: 37200,
			RemotePortStart:    37300,
			RemoteRangeSize:    10,
			MaxInstances:       20,
		},
		Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service, clock
}

func mustEnrollment(t *testing.T, service *Service) protocol.Enrollment {
	t.Helper()
	enrollment, err := service.CreateEnrollment()
	if err != nil {
		t.Fatalf("CreateEnrollment() error = %v", err)
	}
	return enrollment
}

func exchangeRequest(enrollment protocol.Enrollment, attemptID string) protocol.ExchangeRequest {
	return protocol.ExchangeRequest{
		EnrollmentID: enrollment.EnrollmentID,
		Secret:       enrollment.Secret,
		AttemptID:    attemptID,
		Device: protocol.DeviceMetadata{
			Name:     "home-nas",
			Platform: "fnos",
			Arch:     "amd64",
		},
	}
}

func mustExchange(t *testing.T, service *Service, request protocol.ExchangeRequest) protocol.ExchangeResponse {
	t.Helper()
	response, err := service.Exchange(request)
	if err != nil {
		t.Fatalf("Exchange() error = %v", err)
	}
	return response
}

func requireErrorCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", code)
	}
	apiError, ok := err.(*Error)
	if !ok {
		t.Fatalf("error type = %T, want *Error", err)
	}
	if apiError.Code != code {
		t.Fatalf("error code = %q, want %q", apiError.Code, code)
	}
}

func TestEnrollmentSecretHashAndTTL(t *testing.T) {
	service, clock := newTestService(t)
	enrollment := mustEnrollment(t, service)
	if len(enrollment.Secret) != 64 {
		t.Fatalf("secret length = %d, want 64", len(enrollment.Secret))
	}
	decoded, err := hex.DecodeString(enrollment.Secret)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("secret is not 32 random bytes encoded as hex: length=%d error=%v", len(decoded), err)
	}
	if !strings.HasPrefix(enrollment.EnrollmentID, "enr_") {
		t.Fatalf("enrollment ID = %q, want enr_ prefix", enrollment.EnrollmentID)
	}
	wantExpiry := clock.Now().Add(24 * time.Hour)
	if !enrollment.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("expires_at = %s, want %s", enrollment.ExpiresAt, wantExpiry)
	}
	record := service.enrollments[enrollment.EnrollmentID]
	wantHash := sha256.Sum256([]byte(enrollment.Secret))
	if record.secretHash != wantHash {
		t.Fatal("stored enrollment secret hash does not match SHA-256")
	}
	if strings.Contains(fmt.Sprintf("%#v", *record), enrollment.Secret) {
		t.Fatal("enrollment record contains the plaintext secret")
	}
}

func TestExchangeRejectsExpiredAndInvalidSecrets(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		service, clock := newTestService(t)
		enrollment := mustEnrollment(t, service)
		clock.Advance(24 * time.Hour)
		_, err := service.Exchange(exchangeRequest(enrollment, "attempt-expired"))
		requireErrorCode(t, err, "enrollment_expired")
		if service.DeviceCount() != 0 {
			t.Fatal("expired exchange created a device")
		}
	})
	t.Run("wrong secret", func(t *testing.T) {
		service, _ := newTestService(t)
		enrollment := mustEnrollment(t, service)
		request := exchangeRequest(enrollment, "attempt-wrong-secret")
		request.Secret = strings.Repeat("0", 64)
		if request.Secret == enrollment.Secret {
			request.Secret = strings.Repeat("f", 64)
		}
		_, err := service.Exchange(request)
		requireErrorCode(t, err, "invalid_enrollment_secret")
	})
	t.Run("unknown enrollment", func(t *testing.T) {
		service, _ := newTestService(t)
		enrollment := mustEnrollment(t, service)
		request := exchangeRequest(enrollment, "attempt-not-found")
		request.EnrollmentID = "enr_unknown"
		_, err := service.Exchange(request)
		requireErrorCode(t, err, "enrollment_not_found")
	})
}

func TestExchangeValidatesFieldLengths(t *testing.T) {
	service, _ := newTestService(t)
	enrollment := mustEnrollment(t, service)
	tests := []struct {
		name   string
		mutate func(*protocol.ExchangeRequest)
		code   string
	}{
		{name: "short attempt", mutate: func(r *protocol.ExchangeRequest) { r.AttemptID = "1234567" }, code: "invalid_attempt_id"},
		{name: "long attempt", mutate: func(r *protocol.ExchangeRequest) { r.AttemptID = strings.Repeat("a", 129) }, code: "invalid_attempt_id"},
		{name: "empty name", mutate: func(r *protocol.ExchangeRequest) { r.Device.Name = " " }, code: "invalid_device"},
		{name: "long platform", mutate: func(r *protocol.ExchangeRequest) { r.Device.Platform = strings.Repeat("p", 65) }, code: "invalid_device"},
		{name: "short secret", mutate: func(r *protocol.ExchangeRequest) { r.Secret = "abc" }, code: "invalid_enrollment_secret"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := exchangeRequest(enrollment, "attempt-validation")
			test.mutate(&request)
			_, err := service.Exchange(request)
			requireErrorCode(t, err, test.code)
		})
	}
}

func TestExchangeAttemptIdempotencyConflictAndReplay(t *testing.T) {
	service, clock := newTestService(t)
	enrollment := mustEnrollment(t, service)
	request := exchangeRequest(enrollment, "attempt-original")
	first := mustExchange(t, service, request)
	if len(first.ControlToken) != 64 || len(first.DataToken) != 64 || first.ControlToken == first.DataToken {
		t.Fatal("control and data tokens are not independent 32-byte hex values")
	}

	clock.Advance(11 * time.Minute)
	second := mustExchange(t, service, request)
	if !reflect.DeepEqual(second, first) {
		t.Fatal("same attempt did not return the original response after enrollment expiry")
	}
	if service.DeviceCount() != 1 {
		t.Fatalf("device count after idempotent retry = %d, want 1", service.DeviceCount())
	}

	conflicting := request
	conflicting.Device.Name = "different-nas"
	_, err := service.Exchange(conflicting)
	requireErrorCode(t, err, "attempt_conflict")
	if service.DeviceCount() != 1 {
		t.Fatal("conflicting attempt changed device state")
	}

	replay := exchangeRequest(enrollment, "attempt-different")
	_, err = service.Exchange(replay)
	requireErrorCode(t, err, "enrollment_used")
	if service.DeviceCount() != 1 {
		t.Fatal("different attempt replay created another device")
	}
}

func TestExchangeConcurrentSingleConsumption(t *testing.T) {
	service, _ := newTestService(t)
	enrollment := mustEnrollment(t, service)
	const callers = 16
	start := make(chan struct{})
	results := make(chan error, callers)
	var wait sync.WaitGroup
	for index := 0; index < callers; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			<-start
			_, err := service.Exchange(exchangeRequest(enrollment, fmt.Sprintf("attempt-%02d", index)))
			results <- err
		}(index)
	}
	close(start)
	wait.Wait()
	close(results)
	successes := 0
	used := 0
	for err := range results {
		if err == nil {
			successes++
			continue
		}
		requireErrorCode(t, err, "enrollment_used")
		used++
	}
	if successes != 1 || used != callers-1 {
		t.Fatalf("successes=%d used=%d, want 1 and %d", successes, used, callers-1)
	}
	if service.DeviceCount() != 1 {
		t.Fatalf("concurrent exchange created %d devices, want 1", service.DeviceCount())
	}
}

func TestMultipleDevicesHaveIsolatedAllocations(t *testing.T) {
	service, _ := newTestService(t)
	responses := make([]protocol.ExchangeResponse, 0, 8)
	deviceIDs := make(map[string]bool)
	relayIDs := make(map[string]bool)
	tokens := make(map[string]bool)
	for index := 0; index < 8; index++ {
		enrollment := mustEnrollment(t, service)
		response := mustExchange(t, service, exchangeRequest(enrollment, fmt.Sprintf("attempt-device-%02d", index)))
		if deviceIDs[response.DeviceID] || relayIDs[response.RelayInstance.RelayInstanceID] {
			t.Fatal("device or relay instance ID was reused")
		}
		deviceIDs[response.DeviceID] = true
		relayIDs[response.RelayInstance.RelayInstanceID] = true
		if tokens[response.ControlToken] || tokens[response.DataToken] || response.ControlToken == response.DataToken {
			t.Fatal("device credentials were reused")
		}
		tokens[response.ControlToken] = true
		tokens[response.DataToken] = true
		if response.RelayInstance.DesiredState != "desired_active" || response.RelayInstance.EngineState != "not_started" {
			t.Fatalf("unrealistic relay states: %+v", response.RelayInstance)
		}
		if response.DesiredRevision != 1 || response.ObservedRevision != 0 {
			t.Fatalf("initial revisions = %d/%d, want 1/0", response.DesiredRevision, response.ObservedRevision)
		}
		responses = append(responses, response)
	}
	for i := 0; i < len(responses); i++ {
		for j := i + 1; j < len(responses); j++ {
			a := responses[i].RelayInstance
			b := responses[j].RelayInstance
			if a.BindPort == b.BindPort || a.VhostHTTPPort == b.VhostHTTPPort || a.BindPort == b.VhostHTTPPort || a.VhostHTTPPort == b.BindPort {
				t.Fatalf("listener ports overlap between %s and %s", a.RelayInstanceID, b.RelayInstanceID)
			}
			if rangesOverlap(a.RemotePortRange.Start, a.RemotePortRange.End, b.RemotePortRange.Start, b.RemotePortRange.End) {
				t.Fatalf("remote port ranges overlap between %s and %s", a.RelayInstanceID, b.RelayInstanceID)
			}
			for _, listener := range []int{a.BindPort, a.VhostHTTPPort} {
				if listener >= b.RemotePortRange.Start && listener <= b.RemotePortRange.End {
					t.Fatalf("listener %d overlaps another remote range", listener)
				}
			}
			for _, listener := range []int{b.BindPort, b.VhostHTTPPort} {
				if listener >= a.RemotePortRange.Start && listener <= a.RemotePortRange.End {
					t.Fatalf("listener %d overlaps another remote range", listener)
				}
			}
		}
	}
}

func TestAllocatorConfiguration(t *testing.T) {
	defaults := DefaultAllocatorConfig()
	for _, port := range []int{defaults.BindPortStart, defaults.VhostHTTPPortStart, defaults.RemotePortStart} {
		if port >= 37000 && port <= 37999 {
			t.Fatalf("production default port %d unexpectedly uses local 37xxx range", port)
		}
	}
	_, err := NewAllocator(AllocatorConfig{
		BindPortStart:      37000,
		VhostHTTPPortStart: 37010,
		RemotePortStart:    37005,
		RemoteRangeSize:    10,
		MaxInstances:       5,
	})
	if err == nil {
		t.Fatal("NewAllocator() accepted overlapping pools")
	}
}
