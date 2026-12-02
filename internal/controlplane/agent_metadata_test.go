package controlplane

import (
	"testing"
	"time"
)

func TestAgentMetadataPersistsAndRejectsInvalidInput(t *testing.T) {
	path := t.TempDir() + "/manager.db"
	clock := &testClock{now: time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)}
	service := newPersistentTestService(t, path, clock)
	enrollment := mustEnrollment(t, service)
	exchange := mustExchange(t, service, exchangeRequest(enrollment, "metadata-test"))
	if err := service.RecordAgentMetadata(exchange.DeviceID, "0.3.0", []string{"http", "tcp"}, "running", []string{"dpapi", "job_object"}, "connected"); err != nil {
		t.Fatal(err)
	}
	device, _ := service.DeviceByID(exchange.DeviceID)
	if device.AgentVersion != "0.3.0" || device.ServiceState != "running" || len(device.Capabilities) != 2 || device.NetworkPhase != "connected" || len(device.PlatformCapabilities) != 2 {
		t.Fatalf("agent metadata missing: %+v", device)
	}
	if err := service.RecordAgentMetadata(exchange.DeviceID, "bad\nversion", []string{"tcp"}, "running", nil, "connected"); err == nil {
		t.Fatal("control-character metadata accepted")
	}
	closeService(t, service)
	restarted := newPersistentTestService(t, path, clock)
	defer closeService(t, restarted)
	device, _ = restarted.DeviceByID(exchange.DeviceID)
	if device.AgentVersion != "0.3.0" || len(device.Capabilities) != 2 || device.Capabilities[1] != "tcp" {
		t.Fatalf("agent metadata was not restored: %+v", device)
	}
}
