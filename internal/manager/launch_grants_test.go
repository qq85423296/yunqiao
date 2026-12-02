package manager

import (
	"testing"
	"time"
)

func TestLaunchGrantBindingAndExpiry(t *testing.T) {
	service, _ := newTCPTestService(t)
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return now }
	token, expires, err := service.issueLaunchGrant("app_one")
	if err != nil || len(token) != 64 || !expires.Equal(now.Add(time.Minute)) {
		t.Fatalf("unexpected launch grant: token length=%d expires=%v err=%v", len(token), expires, err)
	}
	if !service.validLaunchGrant("app_one", token) || service.validLaunchGrant("app_two", token) || service.validLaunchGrant("app_one", "wrong") {
		t.Fatal("launch grant was not bound to its application")
	}
	now = now.Add(time.Minute)
	if service.validLaunchGrant("app_one", token) {
		t.Fatal("expired launch grant was accepted")
	}
}

func TestRevokeLaunchGrants(t *testing.T) {
	service, _ := newTCPTestService(t)
	token, _, err := service.issueLaunchGrant("app_one")
	if err != nil {
		t.Fatal(err)
	}
	service.revokeLaunchGrants("app_one")
	if service.validLaunchGrant("app_one", token) {
		t.Fatal("deleted application grant remained valid")
	}
}
