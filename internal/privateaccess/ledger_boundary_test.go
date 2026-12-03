package privateaccess

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestLedgerLeaseGrantBoundary(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "t"}); err != nil {
		t.Fatal(err)
	}
	g := LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:g", ExpiresAt: now.Add(-time.Second)}
	if err = s.CreateGrant(g); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("past direct %v", err)
	}
	op := LedgerOperation{Actor: "a", Interface: "grant", Target: "g", Key: "k", OperationID: "op"}
	if _, err = s.Apply(op, LedgerCommand{Kind: LedgerCreateGrant, Grant: g}); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("past apply %v", err)
	}
	g.ExpiresAt = now.Add(time.Second)
	if err = s.CreateGrant(g); err != nil {
		t.Fatal(err)
	}
	deadline, err := s.RecordLease("g", "d", 1, 30*time.Second)
	if err != nil || deadline.After(g.ExpiresAt) {
		t.Fatalf("lease %v %v", deadline, err)
	}
	other, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	other.now = func() time.Time { return now }
	if _, err = other.RecordLease("g", "d", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("other instance %v", err)
	}
	if _, err = s.RevokeGrant("g", 1); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RecordLease("g", "d", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("revoked %v", err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if err = other.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.RecordLease("g", "d", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("restart %v", err)
	}
}
func TestLedgerLeaseRestartAndCrossInstanceRevocation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db")
	a, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err = a.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "t"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"g", "h"} {
		if err = a.CreateGrant(LedgerGrant{ID: id, ServiceID: "s", ClientID: "c", SecretRef: "vault:g", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = b.RecordLease("h", "d", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("restart with active grant %v", err)
	}
	if _, err = b.RevokeGrant("g", 1); err != nil {
		t.Fatal(err)
	}
	if _, err = a.RecordLease("g", "d", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("stale instance after db revoke %v", err)
	}
	if err = b.RevokeDevice("d"); err != nil {
		t.Fatal(err)
	}
	if _, err = a.RecordLease("h", "d", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("stale instance after device revoke %v", err)
	}
}

func TestLedgerServiceRepeatRevoke(t *testing.T) {
	s, err := OpenLedger(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "t"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:g", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	op := LedgerOperation{Actor: "a", Interface: "delete", Target: "s", Key: "one", OperationID: "one"}
	r, err := s.Apply(op, LedgerCommand{Kind: LedgerRevokeService, ID: "s", ExpectedRevision: 1})
	if err != nil {
		t.Fatal(err)
	}
	op.Key = "two"
	op.OperationID = "two"
	again, err := s.Apply(op, LedgerCommand{Kind: LedgerRevokeService, ID: "s", ExpectedRevision: r.Service.Revision})
	if err != nil || again.Service != r.Service {
		t.Fatalf("repeat %+v %v", again, err)
	}
	if err = s.RevokeService("s", r.Service.Revision); err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeService("s", 1); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("old revision %v", err)
	}
	g, err := s.Grant("g")
	if err != nil || g.Epoch != 2 || g.Revision != 2 || !g.EnforcementPending {
		t.Fatalf("grant %+v %v", g, err)
	}
}

func TestLedgerDeviceTombstoneAndRepeatRevoke(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "t"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:g", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	first, err := s.RevokeGrant("g", 1)
	if err != nil {
		t.Fatal(err)
	}
	op := LedgerOperation{Actor: "a", Interface: "delete", Target: "g", Key: "new", OperationID: "op"}
	r, err := s.Apply(op, LedgerCommand{Kind: LedgerRevokeGrant, ID: "g", ExpectedRevision: first.Revision})
	if err != nil || r.Grant != first {
		t.Fatalf("repeat %+v %v", r, err)
	}
	if err = s.AcknowledgeEvidence(LedgerRevocationEvidence{GrantID: "g", DeviceID: "d", Epoch: first.Epoch, Kind: LedgerEvidenceACK, ObservedAt: time.Now().Add(time.Millisecond)}); err == nil {
		t.Fatal("future evidence accepted")
	}
	if err = s.AcknowledgeEvidence(LedgerRevocationEvidence{GrantID: "g", DeviceID: "d", Epoch: first.Epoch, Kind: LedgerEvidenceACK, ObservedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	replay, err := s.Apply(op, LedgerCommand{Kind: LedgerRevokeGrant, ID: "g", ExpectedRevision: first.Revision})
	if err != nil || !replay.Grant.EnforcementPending {
		t.Fatalf("original replay %+v %v", replay, err)
	}
	op.Key = "after-ack"
	r, err = s.Apply(op, LedgerCommand{Kind: LedgerRevokeGrant, ID: "g", ExpectedRevision: first.Revision})
	if err != nil || r.Grant.EnforcementPending {
		t.Fatalf("repeat after ack %+v %v", r, err)
	}
	op.Key = "old"
	if _, err = s.Apply(op, LedgerCommand{Kind: LedgerRevokeGrant, ID: "g", ExpectedRevision: 1}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("old revision %v", err)
	}
	if err = s.RevokeDevice("d"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.CreateService(LedgerService{ID: "new", DeviceID: "d", Name: "n", Target: "t"}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("tombstone %v", err)
	}
	op.Key = "service"
	if _, err = s.Apply(op, LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "new", DeviceID: "d", Name: "n", Target: "t"}}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("apply tombstone %v", err)
	}
}
