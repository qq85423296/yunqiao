package controlplane

import (
	"path/filepath"
	"testing"

	"yunqiao/internal/protocol"
)

func TestDeviceAuthenticationProgressAndRevocation(t *testing.T) {
	service, err := NewService(ServiceConfig{PublicURL: "https://manager.test", Allocator: AllocatorConfig{MaxInstances: 4}})
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := service.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.Exchange(protocol.ExchangeRequest{EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret, AttemptID: "sync-auth-attempt", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AuthenticateDevice(exchange.DeviceID, "wrong"); err == nil {
		t.Fatal("expected wrong token to fail")
	}
	if _, err := service.AuthenticateDevice(exchange.DeviceID, exchange.ControlToken); err != nil {
		t.Fatal(err)
	}
	if err := service.SetDesiredRevision(exchange.DeviceID, 2); err != nil {
		t.Fatal(err)
	}
	if err := service.RecordObservedState(exchange.DeviceID, 2, "observed_healthy", ""); err != nil {
		t.Fatal(err)
	}
	device, found := service.DeviceByID(exchange.DeviceID)
	if !found || device.DesiredRevision != 2 || device.ObservedRevision != 2 {
		t.Fatalf("unexpected projection %+v", device)
	}
	if _, err := service.RevokeDevice(exchange.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AuthenticateDevice(exchange.DeviceID, exchange.ControlToken); err == nil {
		t.Fatal("expected revoked token to fail")
	}
	if err := service.MarkRelayStopped(exchange.DeviceID); err != nil {
		t.Fatal(err)
	}
	device, _ = service.DeviceByID(exchange.DeviceID)
	if device.DataPlaneState != "disabled_by_relay" || device.RelayInstance.EngineState != "stopped" {
		t.Fatalf("unexpected stop state %+v", device)
	}
}

func TestDeviceProgressSurvivesSQLiteRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "progress.db")
	config := ServiceConfig{PublicURL: "https://manager.test", Allocator: AllocatorConfig{MaxInstances: 4}, DBPath: path, DBSecret: TestDBSecret}
	service, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, _ := service.CreateEnrollment()
	exchange, err := service.Exchange(protocol.ExchangeRequest{EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret, AttemptID: "persistent-progress", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetDesiredRevision(exchange.DeviceID, 3); err != nil {
		t.Fatal(err)
	}
	if err := service.RecordObservedState(exchange.DeviceID, 3, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	device, found := reopened.DeviceByID(exchange.DeviceID)
	if !found || device.DesiredRevision != 3 || device.ObservedRevision != 3 {
		t.Fatalf("unexpected restored projection %+v", device)
	}
}
