package privateaccess

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLedgerApplyAtomicIdempotency(t *testing.T) {
	s, err := OpenLedger(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	op := LedgerOperation{Actor: "a", Interface: "create", Target: "s", Key: "k", OperationID: "op"}
	cmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "localhost:22"}}
	var wg sync.WaitGroup
	results := make(chan LedgerResult, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r, e := s.Apply(op, cmd); results <- r; errs <- e }()
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	for r := range results {
		if r.OperationID != "op" || r.Service.ID != "s" {
			t.Fatalf("result %+v", r)
		}
	}
	cmd.Service.Name = "changed"
	if _, err = s.Apply(op, cmd); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("payload conflict: %v", err)
	}
	// A failed mutation must not reserve its key; retry a corrected command with the same key.
	bad := LedgerCommand{Kind: LedgerCreateGrant, Grant: LedgerGrant{ID: "g", ServiceID: "missing", ClientID: "c", SecretRef: "vault:g", ExpiresAt: time.Now().Add(time.Hour)}}
	op2 := LedgerOperation{Actor: "a", Interface: "grant", Target: "g", Key: "k", OperationID: "bad"}
	if _, err = s.Apply(op2, bad); err == nil {
		t.Fatal("expected failed grant")
	}
	bad.Grant.ServiceID = "s"
	if _, err = s.Apply(op2, bad); err != nil {
		t.Fatal(err)
	}
	// An operation insert failure must roll back the business mutation.
	if _, err = s.db.Exec(`CREATE TRIGGER fail_operation BEFORE INSERT ON private_ledger_operations BEGIN SELECT RAISE(ABORT,'fail'); END`); err != nil {
		t.Fatal(err)
	}
	op3 := LedgerOperation{Actor: "a", Interface: "create", Target: "rollback", Key: "k", OperationID: "rollback"}
	cmd.Service.ID = "rollback"
	if _, err = s.Apply(op3, cmd); err == nil {
		t.Fatal("expected insert failure")
	}
	if _, err = s.Service("rollback"); !errors.Is(err, ErrLedgerNotFound) {
		t.Fatalf("business rollback %v", err)
	}
}

func TestLedgerV1MigrationPreservesRecords(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{`CREATE TABLE private_ledger_schema (version INTEGER NOT NULL)`, `INSERT INTO private_ledger_schema VALUES (1)`, `CREATE TABLE private_services (id TEXT PRIMARY KEY, device_id TEXT NOT NULL, name TEXT NOT NULL, target TEXT NOT NULL, revision INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)`, `CREATE TABLE access_grants (id TEXT PRIMARY KEY, service_id TEXT NOT NULL, client_id TEXT NOT NULL, secret_ref TEXT NOT NULL, expires_at INTEGER NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, enforcement_pending INTEGER NOT NULL DEFAULT 0)`, `CREATE TABLE private_ledger_operations (actor TEXT NOT NULL, interface TEXT NOT NULL, target TEXT NOT NULL, key TEXT NOT NULL, digest TEXT NOT NULL, operation_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(actor,interface,target,key))`, `INSERT INTO private_services VALUES ('s','d','n','target',1,0)`} {
		if _, err = db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s, err := OpenLedgerDB(db)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Service("s")
	if err != nil || v.DeviceID != "d" {
		t.Fatalf("service %+v %v", v, err)
	}
	var version int
	if err = db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil || version != 3 {
		t.Fatalf("version %d %v", version, err)
	}
}

func TestLedgerApplyConcurrentConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	a, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	op := LedgerOperation{Actor: "a", Interface: "create", Target: "s", Key: "k", OperationID: "op"}
	cmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "x"}}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, s := range []*Ledger{a, b} {
		wg.Add(1)
		go func(s *Ledger) {
			defer wg.Done()
			r, err := s.Apply(op, cmd)
			if err == nil && r.OperationID != "op" {
				err = fmt.Errorf("wrong result: %+v", r)
			}
			errs <- err
		}(s)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestLedgerOperationScopeAndRetention(t *testing.T) {
	s, err := OpenLedger(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	s.now = func() time.Time { return now }
	for i, scope := range []LedgerOperation{{Actor: "a", Interface: "x", Target: "x", Key: "k"}, {Actor: "b", Interface: "x", Target: "x", Key: "k"}, {Actor: "a", Interface: "y", Target: "x", Key: "k"}, {Actor: "a", Interface: "x", Target: "y", Key: "k"}} {
		scope.OperationID = fmt.Sprint(i)
		cmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: fmt.Sprint(i), DeviceID: "d", Name: "n", Target: "target"}}
		if _, err = s.Apply(scope, cmd); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(24 * time.Hour)
	op := LedgerOperation{Actor: "a", Interface: "x", Target: "x", Key: "k", OperationID: "new"}
	cmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "new", DeviceID: "d", Name: "n", Target: "target"}}
	if _, err = s.Apply(op, cmd); err != nil {
		t.Fatal(err)
	}
}

func TestLedgerLeaseEvidenceWaitsForDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "x"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:g", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	deadline, err := s.RecordLease("g", "d", 1, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var stored int64
	if err = s.db.QueryRow(`SELECT deadline FROM private_ledger_leases WHERE grant_id='g'`).Scan(&stored); err != nil || stored != deadline.UnixNano() {
		t.Fatalf("deadline %d %v", stored, err)
	}
	g, err := s.Apply(LedgerOperation{Actor: "a", Interface: "revoke", Target: "g", Key: "k", OperationID: "r"}, LedgerCommand{Kind: LedgerRevokeGrant, ID: "g", ExpectedRevision: 1})
	if err != nil {
		t.Fatal(err)
	}
	e := LedgerRevocationEvidence{GrantID: "g", DeviceID: "d", Epoch: g.Grant.Epoch, Kind: LedgerEvidenceLeaseExpired, ObservedAt: now}
	if err = s.AcknowledgeEvidence(e); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("premature lease: %v", err)
	}
	now = deadline
	e.ObservedAt = now
	if err = s.AcknowledgeEvidence(e); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("lease deadline is not source evidence: %v", err)
	}
	grant, err := s.Grant("g")
	if err != nil || !grant.EnforcementPending {
		t.Fatalf("pending grant %+v %v", grant, err)
	}
	e.Kind = LedgerEvidenceACK
	if err = s.AcknowledgeEvidence(e); err != nil {
		t.Fatal(err)
	}
	grant, err = s.Grant("g")
	if err != nil || grant.EnforcementPending {
		t.Fatalf("acknowledged grant %+v %v", grant, err)
	}
	var kind string
	if err = s.db.QueryRow(`SELECT kind FROM private_ledger_evidence WHERE grant_id='g'`).Scan(&kind); err != nil || kind != LedgerEvidenceACK {
		t.Fatalf("evidence %s %v", kind, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLedgerLeaseDoesNotRecoverFromWallClock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "x"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: "vault:g", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordLease("g", "d", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.RevokeGrant("g", 1)
	if err != nil {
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
	now := time.Now().Add(time.Hour)
	s.now = func() time.Time { return now }
	e := LedgerRevocationEvidence{GrantID: "g", DeviceID: "d", Epoch: g.Epoch, Kind: LedgerEvidenceLeaseExpired, ObservedAt: now}
	if err = s.AcknowledgeEvidence(e); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("recovered lease %v", err)
	}
	g, err = s.Grant("g")
	if err != nil || !g.EnforcementPending {
		t.Fatalf("pending %+v %v", g, err)
	}
}

func TestLedgerApplyCascadeAndReplayAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if err = s.CreateService(LedgerService{ID: id, DeviceID: "d", Name: "n", Target: "x"}); err != nil {
			t.Fatal(err)
		}
		if err = s.CreateGrant(LedgerGrant{ID: id, ServiceID: id, ClientID: "c", SecretRef: "vault:x", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	op := LedgerOperation{Actor: "a", Interface: "device", Target: "d", Key: "k", OperationID: "op"}
	cmd := LedgerCommand{Kind: LedgerRevokeDevice, ID: "d"}
	if _, err = s.Apply(op, cmd); err != nil {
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
	op.OperationID = "different"
	r, err := s.Apply(op, cmd)
	if err != nil || r.OperationID != "op" {
		t.Fatalf("replay %+v %v", r, err)
	}
	for _, id := range []string{"a", "b"} {
		g, err := s.Grant(id)
		if err != nil || !g.Revoked || !g.EnforcementPending || g.Epoch != 2 {
			t.Fatalf("grant %+v %v", g, err)
		}
	}
}

func TestLedgerEvidenceAndServicePagination(t *testing.T) {
	s, err := OpenLedger(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < 51; i++ {
		if err = s.CreateService(LedgerService{ID: fmt.Sprintf("s%02d", i), DeviceID: "d", Name: "n", Target: "target"}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListServices("", 0)
	if err != nil || len(list) != 50 {
		t.Fatalf("page %d %v", len(list), err)
	}
	list, err = s.ListServices(list[49].ID, 200)
	if err != nil || len(list) != 1 {
		t.Fatalf("next %d %v", len(list), err)
	}
	if _, err = s.ListServices("", 201); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatal(err)
	}
	if err = s.CreateGrant(LedgerGrant{ID: "g", ServiceID: "s00", ClientID: "c", SecretRef: "vault:g", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	g, err := s.RevokeGrant("g", 1)
	if err != nil {
		t.Fatal(err)
	}
	e := LedgerRevocationEvidence{GrantID: "g", DeviceID: "wrong", Epoch: g.Epoch, Kind: LedgerEvidenceACK, ObservedAt: time.Now()}
	if err = s.AcknowledgeEvidence(e); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("wrong device %v", err)
	}
	e.DeviceID = "d"
	e.Epoch--
	if err = s.AcknowledgeEvidence(e); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("old epoch %v", err)
	}
	e.Epoch++
	e.Kind = "unknown"
	if err = s.AcknowledgeEvidence(e); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("bad kind %v", err)
	}
	e.Kind = LedgerEvidenceACK
	e.ObservedAt = time.Now()
	if err = s.AcknowledgeEvidence(e); err != nil {
		t.Fatal(err)
	}
}
