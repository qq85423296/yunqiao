package updatesupervisor

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func startExternalDecoy(t *testing.T) *exec.Cmd {
	t.Helper()
	decoy := exec.Command("sleep", "300")
	if err := decoy.Start(); err != nil {
		t.Skipf("sleep helper unavailable: %v", err)
	}
	t.Cleanup(func() {
		_ = decoy.Process.Kill()
		_, _ = decoy.Process.Wait()
	})
	return decoy
}

func readFakeFRPPID(t *testing.T, cfg Config, version string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "fake-frp-pid-"+version))
	if err != nil {
		t.Fatal(err)
	}
	return atoiPID(string(raw))
}

func atoiPID(raw string) int {
	value := 0
	for _, character := range raw {
		if character < '0' || character > '9' {
			return 0
		}
		value = value*10 + int(character-'0')
	}
	return value
}

func registerFakeFRPCleanup(t *testing.T, appPID, frpPID int) {
	t.Helper()
	t.Cleanup(func() {
		if !processAlive(frpPID) {
			return
		}
		pgid, pgidErr := syscall.Getpgid(frpPID)
		executable, exeErr := os.Readlink(filepath.Join("/proc", itoa(frpPID), "exe"))
		if pgidErr == nil && pgid == appPID && exeErr == nil && filepath.Base(executable) == "sleep" {
			_ = syscall.Kill(frpPID, syscall.SIGKILL)
		}
	})
}

func TestPrivateGroupCleansFakeFRPOnNormalStopWithoutTouchingDecoy(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, &helperHealthBehavior{SpawnDescendant: true})
	initTestRelease(t, a)
	decoy := startExternalDecoy(t)
	client := &fakeUpdateClient{}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	waitForChecks(t, client, 1, done)
	appPID := readPIDFile(t, cfg, "v1.0.0")
	frpPID := readFakeFRPPID(t, cfg, "v1.0.0")
	registerFakeFRPCleanup(t, appPID, frpPID)
	pgid, err := syscall.Getpgid(frpPID)
	if err != nil || !processAlive(frpPID) || pgid != appPID {
		t.Fatalf("fake frp is not live in app private PGID: app=%d frp=%d", appPID, frpPID)
	}
	stopRunningSupervisor(t, cancel, done)
	waitForCondition(t, "fake frp cleanup after normal SIGTERM", func() bool { return !processAlive(frpPID) })
	if !processAlive(decoy.Process.Pid) {
		t.Fatal("private group cleanup killed external decoy")
	}
}

func TestPrivateGroupCleansFakeFRPOnUnexpectedChildExit(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, &helperHealthBehavior{SpawnDescendant: true, CrashOnFile: true})
	initTestRelease(t, a)
	decoy := startExternalDecoy(t)
	client := &fakeUpdateClient{}
	cancel, done, _ := newRunningSupervisor(t, cfg, client)
	finished := false
	defer func() {
		if !finished {
			stopRunningSupervisor(t, cancel, done)
		}
	}()
	waitForChecks(t, client, 1, done)
	appPID := readPIDFile(t, cfg, "v1.0.0")
	frpPID := readFakeFRPPID(t, cfg, "v1.0.0")
	registerFakeFRPCleanup(t, appPID, frpPID)
	pgid, err := syscall.Getpgid(frpPID)
	if err != nil || !processAlive(frpPID) || pgid != appPID {
		t.Fatalf("fake frp is not live in app private PGID: app=%d frp=%d", appPID, frpPID)
	}
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "crash-helper-now"), []byte("exit"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		finished = true
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("unexpected child exit error = %v, want recovery_required", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("supervisor did not observe child crash")
	}
	waitForCondition(t, "fake frp cleanup after crash before leader reap", func() bool { return !processAlive(frpPID) })
	if !processAlive(decoy.Process.Pid) {
		t.Fatal("crash group cleanup killed external decoy")
	}
}
