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
		testCompleteGrant("grant", "service", "client", now.Add(time.Hour)),
		testCompleteGrant("other-grant", "service", "other-client", now.Add(time.Hour)),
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

func TestRevokeDeviceInTxCounterExhaustionRollsBackEveryWrite(t *testing.T) {
	counters := []struct {
		name         string
		update       string
		check        string
		trigger      string
		ignoreChecks bool
	}{
		{name: "grant epoch", update: `UPDATE access_grants SET epoch=? WHERE id='grant'`, check: `SELECT typeof(epoch),quote(epoch) FROM access_grants WHERE id='grant'`, trigger: "private_grant_epoch_no_downgrade"},
		{name: "grant revision", update: `UPDATE access_grants SET revision=? WHERE id='grant'`, check: `SELECT typeof(revision),quote(revision) FROM access_grants WHERE id='grant'`},
		{name: "endpoint revision", update: `UPDATE private_experimental_endpoints SET revision=? WHERE role='provider' AND device_id='provider'`, check: `SELECT typeof(revision),quote(revision) FROM private_experimental_endpoints WHERE role='provider' AND device_id='provider'`},
		{name: "service revision", update: `UPDATE private_services SET revision=? WHERE id='service'`, check: `SELECT typeof(revision),quote(revision) FROM private_services WHERE id='service'`},
		{name: "instance generation", update: `UPDATE private_relay_instances SET generation=? WHERE instance_id='instance'`, check: `SELECT typeof(generation),quote(generation) FROM private_relay_instances WHERE instance_id='instance'`, trigger: "private_instance_generation_no_downgrade", ignoreChecks: true},
		{name: "instance revocation epoch", update: `UPDATE private_relay_instances SET revocation_epoch=? WHERE instance_id='instance'`, check: `SELECT typeof(revocation_epoch),quote(revocation_epoch) FROM private_relay_instances WHERE instance_id='instance'`, trigger: "private_instance_epoch_no_downgrade", ignoreChecks: true},
	}
	for _, test := range counters {
		for _, variant := range []struct {
			name, valueType, quoted string
			value                   any
		}{
			{name: "max", valueType: "integer", quoted: "9223372036854775807", value: int64(9223372036854775807)},
			{name: "real", valueType: "real", quoted: "1.5", value: 1.5},
		} {
			t.Run(test.name+"/"+variant.name, func(t *testing.T) {
				now := time.Date(2026, 12, 3, 2, 3, 4, 0, time.UTC)
				ledger, err := OpenLedgerWithClock(filepath.Join(t.TempDir(), "ledger.db"), func() time.Time { return now })
				if err != nil {
					t.Fatal(err)
				}
				defer ledger.Close()
				setupDeviceTransactionLedger(t, ledger, now)
				if err := ledger.CreatePrivateRelayInstance("owner", PrivateRelayInstance{InstanceID: "instance", DeviceID: "provider", AdmissionCredentialRef: "vault:admission", PluginCredentialRef: "vault:plugin", BindPort: 37081}); err != nil {
					t.Fatal(err)
				}
				if _, err := ledger.db.Exec(`CREATE TABLE tx_sentinel(value TEXT)`); err != nil {
					t.Fatal(err)
				}
				if variant.name == "real" {
					if test.trigger != "" {
						if _, err := ledger.db.Exec(`DROP TRIGGER ` + test.trigger); err != nil {
							t.Fatal(err)
						}
					}
					if test.ignoreChecks {
						if _, err := ledger.db.Exec(`PRAGMA ignore_check_constraints=ON`); err != nil {
							t.Fatal(err)
						}
					}
				}
				if _, err := ledger.db.Exec(test.update, variant.value); err != nil {
					t.Fatal(err)
				}
				tx, err := ledger.db.BeginTx(context.Background(), nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(`INSERT INTO tx_sentinel VALUES('caller')`); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if err := RevokeDeviceInTx(context.Background(), tx, "provider", now); !errors.Is(err, ErrLedgerConflict) {
					_ = tx.Rollback()
					t.Fatalf("invalid counter error=%v, want ErrLedgerConflict", err)
				}
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
				var value, valueType string
				if err := ledger.db.QueryRow(test.check).Scan(&valueType, &value); err != nil || valueType != variant.valueType || value != variant.quoted {
					t.Fatalf("invalid value changed to %s/%s error=%v", valueType, value, err)
				}
				var sentinels, tombstones, fencedGrants, changedOtherGrants, changedOtherEndpoints int
				for query, target := range map[string]*int{
					`SELECT count(*) FROM tx_sentinel`:                                                                           &sentinels,
					`SELECT count(*) FROM private_ledger_device_tombstones`:                                                      &tombstones,
					`SELECT count(*) FROM access_grants WHERE revoked=1 OR enforcement_pending=1 OR revoked_at<>0`:               &fencedGrants,
					`SELECT count(*) FROM access_grants WHERE id<>'grant' AND (epoch<>1 OR revision<>1)`:                         &changedOtherGrants,
					`SELECT count(*) FROM private_experimental_endpoints WHERE role<>'provider' AND (revoked<>0 OR revision<>1)`: &changedOtherEndpoints,
				} {
					if err := ledger.db.QueryRow(query).Scan(target); err != nil {
						t.Fatal(err)
					}
				}
				var endpointRevision, serviceRevision, instanceGeneration, instanceEpoch, grantEpoch, grantRevision string
				var endpointRevoked, serviceRevoked, instanceRevoked bool
				var instanceRevokedAt int64
				if err := ledger.db.QueryRow(`SELECT quote(epoch),quote(revision) FROM access_grants WHERE id='grant'`).Scan(&grantEpoch, &grantRevision); err != nil {
					t.Fatal(err)
				}
				if err := ledger.db.QueryRow(`SELECT quote(revision),revoked FROM private_experimental_endpoints WHERE role='provider' AND device_id='provider'`).Scan(&endpointRevision, &endpointRevoked); err != nil {
					t.Fatal(err)
				}
				if err := ledger.db.QueryRow(`SELECT quote(revision),revoked FROM private_services WHERE id='service'`).Scan(&serviceRevision, &serviceRevoked); err != nil {
					t.Fatal(err)
				}
				if err := ledger.db.QueryRow(`SELECT quote(generation),quote(revocation_epoch),revoked,revoked_at FROM private_relay_instances WHERE instance_id='instance'`).Scan(&instanceGeneration, &instanceEpoch, &instanceRevoked, &instanceRevokedAt); err != nil {
					t.Fatal(err)
				}
				expectedEndpoint, expectedService, expectedGeneration, expectedEpoch := "1", "1", "1", "1"
				expectedGrantEpoch, expectedGrantRevision := "1", "1"
				switch test.name {
				case "grant epoch":
					expectedGrantEpoch = variant.quoted
				case "grant revision":
					expectedGrantRevision = variant.quoted
				case "endpoint revision":
					expectedEndpoint = variant.quoted
				case "service revision":
					expectedService = variant.quoted
				case "instance generation":
					expectedGeneration = variant.quoted
				case "instance revocation epoch":
					expectedEpoch = variant.quoted
				}
				if sentinels != 0 || tombstones != 0 || fencedGrants != 0 || changedOtherGrants != 0 || changedOtherEndpoints != 0 || endpointRevoked || serviceRevoked || instanceRevoked || instanceRevokedAt != 0 || grantEpoch != expectedGrantEpoch || grantRevision != expectedGrantRevision || endpointRevision != expectedEndpoint || serviceRevision != expectedService || instanceGeneration != expectedGeneration || instanceEpoch != expectedEpoch {
					t.Fatalf("rollback sentinels=%d tombstones=%d grants=%d/%d endpoints=%d grant=%s/%s endpoint=%s/%v service=%s/%v instance=%s/%s/%v/%d", sentinels, tombstones, fencedGrants, changedOtherGrants, changedOtherEndpoints, grantEpoch, grantRevision, endpointRevision, endpointRevoked, serviceRevision, serviceRevoked, instanceGeneration, instanceEpoch, instanceRevoked, instanceRevokedAt)
				}
			})
		}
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
	// access_grants is deliberately absent. Counter validation must fail before
	// the tombstone insert, and the caller rollback removes its own sentinel.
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
