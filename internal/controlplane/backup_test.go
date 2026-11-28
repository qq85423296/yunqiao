package controlplane

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"yunqiao/internal/protocol"
)

func TestSQLiteBackupAndCleanRestore(t *testing.T) {
	dir := t.TempDir()
	config := ServiceConfig{PublicURL: "https://manager.test", Allocator: AllocatorConfig{MaxInstances: 3}, DBPath: filepath.Join(dir, "source.db"), DBSecret: TestDBSecret}
	service, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := service.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := service.Exchange(protocol.ExchangeRequest{EnrollmentID: enrollment.EnrollmentID, Secret: enrollment.Secret, AttemptID: "backup-test", Device: protocol.DeviceMetadata{Name: "NAS", Platform: "linux", Arch: "amd64"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RevokeDevice(exchange.DeviceID); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "backup.db")
	hash, err := service.Backup(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	if hash == "" {
		t.Fatal("missing backup hash")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	restoredPath := filepath.Join(t.TempDir(), "restored.db")
	content, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restoredPath, content, 0600); err != nil {
		t.Fatal(err)
	}
	config.DBPath = restoredPath
	reopened, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	device, found := reopened.DeviceByID(exchange.DeviceID)
	if !found || device.Status != "revoked" || !device.StartDisabled || !device.ControlRevoked {
		t.Fatalf("revocation was not preserved after clean restore: %+v", device)
	}
	if _, err := reopened.AuthenticateDevice(exchange.DeviceID, exchange.ControlToken); err == nil {
		t.Fatal("revoked credential was restored as active")
	}
}
