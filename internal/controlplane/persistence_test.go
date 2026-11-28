package controlplane

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"yunqiao/internal/protocol"
)

func persistentTestConfig(path string, clock *testClock) ServiceConfig {
	return ServiceConfig{
		PublicURL: "http://127.0.0.1:37000",
		Allocator: AllocatorConfig{
			BindPortStart:      37100,
			VhostHTTPPortStart: 37200,
			RemotePortStart:    37300,
			RemoteRangeSize:    10,
			MaxInstances:       20,
		},
		Now:      clock.Now,
		DBPath:   path,
		DBSecret: TestDBSecret,
		RateLimit: RateLimitConfig{
			IPLimit:     100,
			GlobalLimit: 1000,
		},
	}
}

func newPersistentTestService(t *testing.T, path string, clock *testClock) *Service {
	t.Helper()
	service, err := NewService(persistentTestConfig(path, clock))
	if err != nil {
		t.Fatalf("NewService(DBPath) error = %v", err)
	}
	return service
}

func closeService(t *testing.T, service *Service) {
	t.Helper()
	if err := service.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestSQLiteRestartRestoresStateAttemptDecryptionAndAllocator(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 2, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "manager.sqlite")
	firstService := newPersistentTestService(t, path, clock)
	enrollment, err := firstService.CreateEnrollmentFrom("198.51.100.10")
	if err != nil {
		t.Fatal(err)
	}
	request := exchangeRequest(enrollment, "attempt-restart-original")
	first, err := firstService.ExchangeFrom(request, "203.0.113.20")
	if err != nil {
		t.Fatalf("persistent Exchange() error = %v", err)
	}
	if token, err := firstService.DataToken(first.DeviceID); err != nil || token != first.DataToken {
		t.Fatalf("private data token accessor mismatch: error=%v", err)
	}
	wantDevices := firstService.Devices()
	closeService(t, firstService)

	assertDatabaseDoesNotContainSecrets(t, path, enrollment.Secret, first.ControlToken, first.DataToken)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("database mode = %o, want 600", info.Mode().Perm())
	}

	clock.Advance(11 * time.Minute)
	secondService := newPersistentTestService(t, path, clock)
	if got := secondService.Devices(); !reflect.DeepEqual(got, wantDevices) {
		t.Fatalf("restored devices differ:\n got: %+v\nwant: %+v", got, wantDevices)
	}
	if token, err := secondService.DataToken(first.DeviceID); err != nil || token != first.DataToken {
		t.Fatalf("restored private data token mismatch: error=%v", err)
	}
	replayed, err := secondService.ExchangeFrom(request, "203.0.113.20")
	if err != nil {
		t.Fatalf("same attempt after restart/expiry error = %v", err)
	}
	if !reflect.DeepEqual(replayed, first) {
		t.Fatal("same attempt after restart did not decrypt the original response")
	}

	wrongSecret := request
	wrongSecret.Secret = strings.Repeat("0", 64)
	if wrongSecret.Secret == enrollment.Secret {
		wrongSecret.Secret = strings.Repeat("f", 64)
	}
	_, err = secondService.ExchangeFrom(wrongSecret, "203.0.113.21")
	requireErrorCode(t, err, "invalid_enrollment_secret")
	conflict := request
	conflict.Device.Name = "different-after-restart"
	_, err = secondService.ExchangeFrom(conflict, "203.0.113.20")
	requireErrorCode(t, err, "attempt_conflict")
	differentAttempt := exchangeRequest(enrollment, "attempt-restart-different")
	_, err = secondService.Exchange(differentAttempt)
	requireErrorCode(t, err, "enrollment_used")
	if secondService.DeviceCount() != 1 {
		t.Fatal("replay/conflict/wrong secret changed restored device state")
	}

	secondEnrollment := mustEnrollment(t, secondService)
	second := mustExchange(t, secondService, exchangeRequest(secondEnrollment, "attempt-restart-second"))
	assertNextAllocation(t, first, second)
	auditBefore, err := secondService.AuditEntries(0)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditSafeAndComplete(t, auditBefore, enrollment.Secret, first.ControlToken, first.DataToken, second.ControlToken, second.DataToken)
	closeService(t, secondService)

	thirdService := newPersistentTestService(t, path, clock)
	if thirdService.DeviceCount() != 2 {
		t.Fatalf("restored device count = %d, want 2", thirdService.DeviceCount())
	}
	thirdEnrollment := mustEnrollment(t, thirdService)
	third := mustExchange(t, thirdService, exchangeRequest(thirdEnrollment, "attempt-restart-third"))
	assertNextAllocation(t, second, third)
	auditAfter, err := thirdService.AuditEntries(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(auditAfter) <= len(auditBefore) {
		t.Fatalf("audit did not survive restart and new exchange: before=%d after=%d", len(auditBefore), len(auditAfter))
	}
	closeService(t, thirdService)

	wrongKeyConfig := persistentTestConfig(path, clock)
	wrongKeyConfig.DBSecret = TestDBSecret + "-wrong"
	wrongKeyService, err := NewService(wrongKeyConfig)
	if err == nil {
		_ = wrongKeyService.Close()
		t.Fatal("NewService() accepted a DBSecret that cannot decrypt device data tokens")
	}
	emptyKeyConfig := persistentTestConfig(filepath.Join(t.TempDir(), "empty-key.sqlite"), clock)
	emptyKeyConfig.DBSecret = ""
	if _, err := NewService(emptyKeyConfig); err == nil {
		t.Fatal("NewService() accepted persistent storage without DBSecret")
	}
}

func assertNextAllocation(t *testing.T, previous, next protocol.ExchangeResponse) {
	t.Helper()
	if next.RelayInstance.BindPort != previous.RelayInstance.BindPort+1 ||
		next.RelayInstance.VhostHTTPPort != previous.RelayInstance.VhostHTTPPort+1 ||
		next.RelayInstance.RemotePortRange.Start != previous.RelayInstance.RemotePortRange.End+1 {
		t.Fatalf("allocator reused or skipped restored cursor: previous=%+v next=%+v", previous.RelayInstance, next.RelayInstance)
	}
	if next.DeviceID == previous.DeviceID || next.RelayInstance.RelayInstanceID == previous.RelayInstance.RelayInstanceID {
		t.Fatal("device or relay identity was reused after restart")
	}
}

func assertDatabaseDoesNotContainSecrets(t *testing.T, path string, secrets ...string) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		contents, err := os.ReadFile(path + suffix)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if strings.Contains(string(contents), secret) {
				t.Fatalf("SQLite file %q contains a plaintext secret", path+suffix)
			}
		}
	}
}

func assertAuditSafeAndComplete(t *testing.T, entries []AuditEntry, secrets ...string) {
	t.Helper()
	encoded, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("audit contains a plaintext secret or token")
		}
	}
	var create, success, failure, source bool
	for _, entry := range entries {
		switch {
		case entry.Action == "enrollment_create" && entry.Result == "success":
			create = true
		case entry.Action == "enrollment_exchange" && entry.Result == "success":
			success = true
			if entry.DeviceID == "" || entry.RelayInstanceID == "" || entry.Revision == 0 || entry.AttemptID == "" {
				t.Fatalf("success audit lacks correlation fields: %+v", entry)
			}
			source = source || entry.SourceIP != ""
		case entry.Action == "enrollment_exchange" && entry.Result == "failure" && entry.ErrorCode != "":
			failure = true
		}
		if strings.Contains(strings.ToLower(entry.ErrorCode+entry.ObjectID+entry.ObjectType), "toml") {
			t.Fatal("audit unexpectedly contains TOML content")
		}
	}
	if !create || !success || !failure || !source {
		t.Fatalf("audit coverage create/success/failure/source = %v/%v/%v/%v", create, success, failure, source)
	}
}

func TestSQLiteConcurrentSingleConsumption(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 3, 30, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "concurrent.sqlite")
	service := newPersistentTestService(t, path, clock)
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
			request := exchangeRequest(enrollment, fmt.Sprintf("attempt-sqlite-concurrent-%02d", index))
			_, err := service.ExchangeFrom(request, "203.0.113.90")
			results <- err
		}(index)
	}
	close(start)
	wait.Wait()
	close(results)
	successes, used := 0, 0
	for err := range results {
		if err == nil {
			successes++
			continue
		}
		requireErrorCode(t, err, "enrollment_used")
		used++
	}
	if successes != 1 || used != callers-1 || service.DeviceCount() != 1 {
		t.Fatalf("persistent concurrent exchange successes/used/devices = %d/%d/%d", successes, used, service.DeviceCount())
	}
	closeService(t, service)
	restarted := newPersistentTestService(t, path, clock)
	defer closeService(t, restarted)
	if restarted.DeviceCount() != 1 || restarted.allocator.next != 1 {
		t.Fatalf("persistent concurrent commit restored devices/allocator = %d/%d", restarted.DeviceCount(), restarted.allocator.next)
	}
}

func TestSQLiteRevokeDevicePersistsIdempotentTombstone(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 11, 25, 3, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "revoke.sqlite")
	service := newPersistentTestService(t, path, clock)
	enrollment := mustEnrollment(t, service)
	response := mustExchange(t, service, exchangeRequest(enrollment, "attempt-revoke-original"))
	first, err := service.RevokeDeviceFrom(response.DeviceID, "198.51.100.30")
	if err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}
	assertRevocationResult(t, first, response)
	second, err := service.RevokeDevice(response.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(second, first) {
		t.Fatalf("repeated revoke changed result:\nfirst=%+v\nsecond=%+v", first, second)
	}
	_, err = service.DataToken(response.DeviceID)
	requireErrorCode(t, err, "device_revoked")
	if service.DeviceCount() != 1 {
		t.Fatal("revoke deleted the device instead of retaining a tombstone")
	}
	closeService(t, service)

	restarted := newPersistentTestService(t, path, clock)
	devices := restarted.Devices()
	if len(devices) != 1 {
		t.Fatalf("restored tombstone count = %d, want 1", len(devices))
	}
	device := devices[0]
	if device.Status != "revoked" || !device.StartDisabled || !device.ControlRevoked ||
		device.RevocationEpoch != 1 || device.DesiredRevision != 2 || device.ObservedRevision != 0 ||
		device.DataPlaneState != "stop_pending" || device.LocalCleanup != "unconfirmed" ||
		device.ExternalAccess != "unverified" || device.RelayInstance.DesiredState != "desired_stopped" {
		t.Fatalf("invalid restored tombstone: %+v", device)
	}
	third, err := restarted.RevokeDevice(response.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(third, first) {
		t.Fatal("revoke after restart advanced or damaged the tombstone")
	}
	newEnrollment := mustEnrollment(t, restarted)
	newDevice := mustExchange(t, restarted, exchangeRequest(newEnrollment, "attempt-after-revoke"))
	assertNextAllocation(t, response, newDevice)
	if restarted.DeviceCount() != 2 {
		t.Fatal("new device replaced the old tombstone")
	}
	entries, err := restarted.AuditEntries(0)
	if err != nil {
		t.Fatal(err)
	}
	var revokeSuccess, revokeNoop bool
	for _, entry := range entries {
		if entry.Action == "device_revoke" && entry.DeviceID == response.DeviceID && entry.RelayInstanceID == response.RelayInstance.RelayInstanceID && entry.Revision == 2 {
			revokeSuccess = revokeSuccess || entry.Result == "success"
			revokeNoop = revokeNoop || entry.Result == "noop"
		}
	}
	if !revokeSuccess || !revokeNoop {
		t.Fatalf("revoke audit success/noop = %v/%v", revokeSuccess, revokeNoop)
	}
	assertDatabaseDoesNotContainSecrets(t, path, enrollment.Secret, response.ControlToken, response.DataToken)
	closeService(t, restarted)
}

func assertRevocationResult(t *testing.T, result RevocationResult, original protocol.ExchangeResponse) {
	t.Helper()
	if result.DeviceID != original.DeviceID || result.RelayInstance.RelayInstanceID != original.RelayInstance.RelayInstanceID ||
		result.RelayInstance.BindPort != original.RelayInstance.BindPort || result.RelayInstance.VhostHTTPPort != original.RelayInstance.VhostHTTPPort {
		t.Fatalf("revocation lacks relay stop information: %+v", result)
	}
	if result.RevocationEpoch != 1 || result.DesiredRevision != 2 || result.ObservedRevision != 0 ||
		!result.StartDisabled || !result.ControlRevoked || result.DataPlaneState != "stop_pending" ||
		result.LocalCleanup != "unconfirmed" || result.ExternalAccess != "unverified" || result.RevokedAt.IsZero() {
		t.Fatalf("invalid revocation state: %+v", result)
	}
}
