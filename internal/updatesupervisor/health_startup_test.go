package updatesupervisor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHealthWaitsForSocketPermissionInitializationWithoutDialingUnsafePath(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, &helperHealthBehavior{HealthSocketModeDelayMS: 150})
	initTestRelease(t, a)
	client := &fakeUpdateClient{}
	cancel, done, supervisor := newRunningSupervisor(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForChecks(t, client, 1, done)
	if !processAlive(readPIDFile(t, cfg, "v1.0.0")) {
		t.Fatal("child did not reach healthy state after socket chmod transient")
	}
	supervisor.mu.Lock()
	runDir := supervisor.activeRunDir
	supervisor.mu.Unlock()
	info, err := os.Lstat(filepath.Join(runDir, "health.sock"))
	if err != nil || info.Mode().Perm() != 0o600 || fileUID(info) != cfg.ChildUID {
		t.Fatalf("health succeeded with unsafe socket: %v %v", info, err)
	}
}
