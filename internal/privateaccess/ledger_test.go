package privateaccess

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLedgerRevocationPersistsAndFences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "ledger.db")
	s, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "app", Target: "127.0.0.1:22"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if err = s.CreateGrant(LedgerGrant{ID: id, ServiceID: "s", ClientID: id, SecretRef: "vault:" + id, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	g, err := s.RevokeGrant("a", 1)
	if err != nil || g.Epoch != 2 || !g.EnforcementPending {
		t.Fatalf("revoke: %+v %v", g, err)
	}
	if err = s.AcknowledgeEvidence(LedgerRevocationEvidence{GrantID: "a", DeviceID: "d", Epoch: 1, Kind: LedgerEvidenceACK, ObservedAt: time.Now()}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("old ack: %v", err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err = s.Grant("a")
	if err != nil || !g.Revoked || !g.EnforcementPending {
		t.Fatalf("restart: %+v %v", g, err)
	}
	if err = s.AcknowledgeEvidence(LedgerRevocationEvidence{GrantID: "a", DeviceID: "d", Epoch: g.Epoch, Kind: LedgerEvidenceACK, ObservedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	b, err := s.Grant("b")
	if err != nil || b.Revoked {
		t.Fatalf("other: %+v %v", b, err)
	}
	if _, err = s.RenewGrant("a", g.Revision, now.Add(2*time.Hour)); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("revoked renewal: %v", err)
	}
}

func TestLedgerMigrationAndCAS(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE old_data (value TEXT); INSERT INTO old_data VALUES ('keep')`); err != nil {
		t.Fatal(err)
	}
	s, err := OpenLedgerDB(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = OpenLedgerDB(db); err != nil {
		t.Fatal(err)
	}
	var old string
	if err = db.QueryRow(`SELECT value FROM old_data`).Scan(&old); err != nil || old != "keep" {
		t.Fatalf("old data: %s %v", old, err)
	}
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "localhost:22"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:ref", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := s.RevokeGrant("g", 1); results <- err }()
	}
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrLedgerConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("CAS success=%d conflict=%d", success, conflict)
	}
}

func TestLedgerMigrationRollback(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE access_grants (legacy TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenLedgerDB(db); err == nil {
		t.Fatal("expected migration failure")
	}
	var count int
	if err = db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('private_services','private_ledger_schema')`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial migration: %d %v", count, err)
	}
}

func TestLedgerRestartDoesNotRenew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "localhost:22"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:ref", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.RenewGrant("g", 1, time.Now().Add(2*time.Hour)); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("recovered renewal: %v", err)
	}
}

func TestLedgerIdempotencyAndExpiration(t *testing.T) {
	s, err := OpenLedger(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	op := LedgerOperation{Actor: "owner", Interface: "create", Target: "x", Key: "key", OperationID: "op"}
	cmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "x", DeviceID: "d", Name: "n", Target: "target"}}
	got, err := s.Apply(op, cmd)
	if err != nil || got.OperationID != "op" {
		t.Fatalf("record: %+v %v", got, err)
	}
	op.OperationID = "other"
	got, err = s.Apply(op, cmd)
	if err != nil || got.OperationID != "op" {
		t.Fatalf("replay: %+v %v", got, err)
	}
	cmd.Service.Name = "changed"
	if _, err = s.Apply(op, cmd); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "127.0.0.1:22"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:g", ExpiresAt: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if _, err = s.RenewGrant("g", 1, now.Add(time.Hour)); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("expired renewal: %v", err)
	}
}
