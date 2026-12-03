package privateaccess

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func setupDeviceTransactionLedger(t *testing.T, s *Ledger, now time.Time) {
	t.Helper()
	for _, endpoint := range []ExperimentalEndpoint{
		{Role: EndpointProvider, DeviceID: "provider", OwnerID: "owner", PrivatePreview: true, Experimental: true},
		{Role: EndpointVisitor, DeviceID: "visitor", ClientID: "client", OwnerID: "owner", PrivatePreview: true, Experimental: true},
		{Role: EndpointVisitor, DeviceID: "other-visitor", ClientID: "other-client", OwnerID: "owner", PrivatePreview: true, Experimental: true},
	} {
		if err := s.RegisterExperimentalEndpoint(endpoint); err != nil {
			t.Fatal(err)
		}
	}
	serviceOp := responseTestOperation("service", "device-tx-service")
	if _, err := s.StrictApply("owner", serviceOp, LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "service", DeviceID: "provider", Name: "name", Target: "127.0.0.1:80"}}); err != nil {
		t.Fatal(err)
	}
	for _, grant := range []LedgerGrant{
		{ID: "grant", ServiceID: "service", ClientID: "client", SecretRef: "vault:grant", ExpiresAt: now.Add(time.Hour)},
		{ID: "other-grant", ServiceID: "service", ClientID: "other-client", SecretRef: "vault:other-grant", ExpiresAt: now.Add(time.Hour)},
	} {
		op := responseTestOperation(grant.ID, "device-tx-"+grant.ID)
		if _, err := s.StrictApply("owner", op, LedgerCommand{Kind: LedgerCreateGrant, ExpectedServiceRevision: 1, Grant: grant}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRevokeDeviceInTxCommitIsBidirectionalAndIdempotent(t *testing.T) {
	for _, target := range []string{"provider", "visitor"} {
		target := target
		t.Run(target, func(t *testing.T) {
			now := time.Date(2026, 12, 3, 2, 3, 4, 0, time.UTC)
			s, err := OpenLedgerWithClock(filepath.Join(t.TempDir(), "ledger.db"), func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			setupDeviceTransactionLedger(t, s, now)
			for attempt := 0; attempt < 2; attempt++ {
				tx, err := s.db.BeginTx(context.Background(), nil)
				if err != nil {
					t.Fatal(err)
				}
				if err = RevokeDeviceInTx(context.Background(), tx, target, now); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if err = tx.Commit(); err != nil {
					t.Fatal(err)
				}
			}
			revoked, err := s.Grant("grant")
			if err != nil || !revoked.Revoked || !revoked.EnforcementPending || revoked.Epoch != 2 || revoked.Revision != 2 {
				t.Fatalf("target grant=%+v error=%v", revoked, err)
			}
			other, err := s.Grant("other-grant")
			if err != nil {
				t.Fatal(err)
			}
			service, err := s.Service("service")
			if err != nil {
				t.Fatal(err)
			}
			switch target {
			case "visitor":
				if other.Revoked || other.Epoch != 1 || service.Revoked {
					t.Fatalf("visitor revoke crossed boundary other=%+v service=%+v", other, service)
				}
			case "provider":
				if !other.Revoked || other.Epoch != 2 || !service.Revoked || service.Revision != 2 {
					t.Fatalf("provider revoke did not cascade other=%+v service=%+v", other, service)
				}
			}
			endpoint, err := s.ExperimentalEndpointByID(map[string]string{"provider": EndpointProvider, "visitor": EndpointVisitor}[target], map[string]string{"provider": "provider", "visitor": "client"}[target])
			if err != nil || !endpoint.Revoked || endpoint.Revision != 2 {
				t.Fatalf("endpoint=%+v error=%v", endpoint, err)
			}
			var tombstones int
			if err = s.db.QueryRow(`SELECT count(*) FROM private_ledger_device_tombstones WHERE device_id=?`, target).Scan(&tombstones); err != nil || tombstones != 1 {
				t.Fatalf("tombstones=%d error=%v", tombstones, err)
			}
		})
	}
}

func TestRevokeDeviceInTxSQLFailureRollsBackCallerTransaction(t *testing.T) {
	now := time.Date(2026, 12, 3, 2, 3, 4, 0, time.UTC)
	s, err := OpenLedgerWithClock(filepath.Join(t.TempDir(), "ledger.db"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	setupDeviceTransactionLedger(t, s, now)
	if _, err = s.db.Exec(`CREATE TABLE tx_sentinel(value TEXT)`); err != nil {
		t.Fatal(err)
	}
	// The grants and registry updates precede this forced service failure. A
	// caller rollback must therefore undo real earlier writes, not just a no-op.
	if _, err = s.db.Exec(`CREATE TRIGGER fail_private_service_revoke BEFORE UPDATE ON private_services BEGIN SELECT RAISE(ABORT,'forced service failure'); END`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`INSERT INTO tx_sentinel VALUES('caller')`); err != nil {
		t.Fatal(err)
	}
	if err = RevokeDeviceInTx(context.Background(), tx, "provider", now); err == nil {
		_ = tx.Rollback()
		t.Fatal("expected forced SQL failure")
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var sentinels, tombstones int
	if err = s.db.QueryRow(`SELECT count(*) FROM tx_sentinel`).Scan(&sentinels); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT count(*) FROM private_ledger_device_tombstones`).Scan(&tombstones); err != nil {
		t.Fatal(err)
	}
	grant, grantErr := s.Grant("grant")
	service, serviceErr := s.Service("service")
	endpoint, endpointErr := s.ExperimentalEndpointByID(EndpointProvider, "provider")
	if sentinels != 0 || tombstones != 0 || grantErr != nil || serviceErr != nil || endpointErr != nil || grant.Revoked || grant.Epoch != 1 || service.Revoked || service.Revision != 1 || endpoint.Revoked || endpoint.Revision != 1 {
		t.Fatalf("rollback sentinels=%d tombstones=%d grant=%+v/%v service=%+v/%v endpoint=%+v/%v", sentinels, tombstones, grant, grantErr, service, serviceErr, endpoint, endpointErr)
	}
}

func TestRevokeDeviceInTxMissingSchemaFailsAndRollsBack(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, query := range []string{
		`CREATE TABLE private_ledger_schema(version INTEGER NOT NULL)`,
		`INSERT INTO private_ledger_schema VALUES(4)`,
		`CREATE TABLE private_ledger_device_tombstones(device_id TEXT PRIMARY KEY,revoked_at INTEGER NOT NULL)`,
		`CREATE TABLE tx_sentinel(value TEXT)`,
	} {
		if _, err = db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`INSERT INTO tx_sentinel VALUES('caller')`); err != nil {
		t.Fatal(err)
	}
	// access_grants is deliberately absent. The tombstone insert succeeds first,
	// and the subsequent missing-table error must be returned, never swallowed.
	if err = RevokeDeviceInTx(context.Background(), tx, "provider", time.Now()); err == nil {
		_ = tx.Rollback()
		t.Fatal("expected missing-table failure")
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var sentinels, tombstones int
	if err = db.QueryRow(`SELECT count(*) FROM tx_sentinel`).Scan(&sentinels); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(`SELECT count(*) FROM private_ledger_device_tombstones`).Scan(&tombstones); err != nil {
		t.Fatal(err)
	}
	if sentinels != 0 || tombstones != 0 {
		t.Fatalf("rollback sentinels=%d tombstones=%d", sentinels, tombstones)
	}
}

func TestRevokeDeviceInTxRejectsInvalidArguments(t *testing.T) {
	now := time.Now()
	if err := RevokeDeviceInTx(context.Background(), nil, "device", now); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("nil transaction error=%v", err)
	}
	s, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, test := range []struct {
		device string
		now    time.Time
	}{{"", now}, {"device", time.Time{}}} {
		if err = RevokeDeviceInTx(context.Background(), tx, test.device, test.now); !errors.Is(err, ErrLedgerInvalid) {
			t.Fatalf("invalid arguments %+v error=%v", test, err)
		}
	}
}
