package privateaccess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func testCompleteGrant(id, serviceID, clientID string, expiresAt time.Time) LedgerGrant {
	return LedgerGrant{
		ID: id, ServiceID: serviceID, ClientID: clientID,
		SecretRef: "vault:secret-" + id, ProviderCredentialRef: "vault:provider-" + id,
		VisitorCredentialRef: "vault:visitor-" + id, ExpiresAt: expiresAt,
	}
}

func TestLedgerV4MigrationRestrictsActiveGrantsWithoutInventingCredentials(t *testing.T) {
	now := time.Date(2026, 12, 3, 14, 30, 0, 123456789, time.UTC)
	path := filepath.Join(t.TempDir(), "ledger.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`CREATE TABLE private_ledger_schema(version INTEGER NOT NULL)`,
		`INSERT INTO private_ledger_schema VALUES(4)`,
		`CREATE TABLE private_services(id TEXT PRIMARY KEY,device_id TEXT NOT NULL,name TEXT NOT NULL,target TEXT NOT NULL,revision INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE access_grants(id TEXT PRIMARY KEY,service_id TEXT NOT NULL REFERENCES private_services(id),client_id TEXT NOT NULL,secret_ref TEXT NOT NULL,expires_at INTEGER NOT NULL,epoch INTEGER NOT NULL,revision INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,enforcement_pending INTEGER NOT NULL DEFAULT 0,revoked_at INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE private_ledger_operations(actor TEXT NOT NULL,interface TEXT NOT NULL,target TEXT NOT NULL,key TEXT NOT NULL,digest TEXT NOT NULL,operation_id TEXT NOT NULL,created_at INTEGER NOT NULL,result TEXT NOT NULL DEFAULT '',PRIMARY KEY(actor,interface,target,key))`,
		`CREATE TABLE private_ledger_evidence(grant_id TEXT NOT NULL,device_id TEXT NOT NULL,epoch INTEGER NOT NULL,kind TEXT NOT NULL,observed_at INTEGER NOT NULL,lease_deadline INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE private_ledger_leases(grant_id TEXT PRIMARY KEY,device_id TEXT NOT NULL,epoch INTEGER NOT NULL,deadline INTEGER NOT NULL)`,
		`CREATE TABLE private_ledger_device_tombstones(device_id TEXT PRIMARY KEY,revoked_at INTEGER NOT NULL)`,
		`CREATE TABLE private_experimental_endpoints(role TEXT NOT NULL CHECK(role IN ('provider','visitor')),device_id TEXT NOT NULL,client_id TEXT NOT NULL,owner_id TEXT NOT NULL,private_preview INTEGER NOT NULL,experimental INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(role,device_id,client_id))`,
		`INSERT INTO private_services VALUES('service','device','legacy','127.0.0.1:80',1,0)`,
		`INSERT INTO private_experimental_endpoints VALUES('provider','device','','owner',1,1,0,1)`,
		`INSERT INTO private_experimental_endpoints VALUES('visitor','visitor-device','client','owner',1,1,0,1)`,
		`INSERT INTO access_grants VALUES('active','service','client','vault:legacy-secret',?,3,4,0,0,0)`,
		`INSERT INTO access_grants VALUES('already-revoked','service','client','vault:old-secret',?,5,6,1,1,7)`,
	} {
		if query == `INSERT INTO access_grants VALUES('active','service','client','vault:legacy-secret',?,3,4,0,0,0)` {
			_, err = db.Exec(query, time.Now().Add(time.Hour).UnixNano())
		} else if query == `INSERT INTO access_grants VALUES('already-revoked','service','client','vault:old-secret',?,5,6,1,1,7)` {
			_, err = db.Exec(query, time.Now().Add(time.Hour).UnixNano())
		} else {
			_, err = db.Exec(query)
		}
		if err != nil {
			t.Fatalf("v4 fixture: %v", err)
		}
	}
	legacyCommand := LedgerCommand{Kind: LedgerCreateGrant, ID: "legacy-request-digest", ExpectedServiceRevision: 1, Grant: LedgerGrant{ID: "active", ServiceID: "service", ClientID: "client", SecretRef: "vault:legacy-secret", ExpiresAt: now.Add(time.Hour)}}
	legacyPayload, err := json.Marshal(legacyCommand)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(legacyPayload)
	legacyBody := []byte("{\"grant\":{\"id\":\"active\",\"state\":\"authorized\",\"epoch\":1}}\n")
	legacyStored, err := json.Marshal(ledgerStoredResult{LedgerResult: LedgerResult{OperationID: "legacy-operation", Grant: legacyCommand.Grant}, Response: &ledgerPersistedResponse{Status: 201, ETag: `"1"`, Body: legacyBody}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO private_ledger_operations(actor,interface,target,key,digest,operation_id,created_at,result) VALUES('owner','POST /api/v1/access-grants','/api/v1/access-grants','legacy-key',?,'legacy-operation',?,?)`, hex.EncodeToString(digest[:]), now.UnixNano(), string(legacyStored)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	for attempt := 0; attempt < 2; attempt++ {
		ledger, err := OpenLedgerWithClock(path, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		active, err := ledger.Grant("active")
		if err != nil {
			t.Fatal(err)
		}
		if !active.Revoked || !active.EnforcementPending || active.Epoch != 4 || active.Revision != 5 {
			t.Fatalf("legacy active grant was not fenced once: %+v", active)
		}
		var activeRevokedAt int64
		if err := ledger.db.QueryRow(`SELECT revoked_at FROM access_grants WHERE id='active'`).Scan(&activeRevokedAt); err != nil || activeRevokedAt != now.UnixNano() {
			t.Fatalf("legacy revocation time=%d error=%v", activeRevokedAt, err)
		}
		if active.SecretRef != "vault:legacy-secret" || active.ProviderCredentialRef != "" || active.VisitorCredentialRef != "" {
			t.Fatalf("migration invented or rewrote credentials: %+v", active)
		}
		already, err := ledger.Grant("already-revoked")
		if err != nil || !already.Revoked || already.Epoch != 5 || already.Revision != 6 || already.ProviderCredentialRef != "" || already.VisitorCredentialRef != "" {
			t.Fatalf("terminal legacy grant changed: %+v error=%v", already, err)
		}
		var terminalRevokedAt int64
		if err := ledger.db.QueryRow(`SELECT revoked_at FROM access_grants WHERE id='already-revoked'`).Scan(&terminalRevokedAt); err != nil || terminalRevokedAt != 7 {
			t.Fatalf("terminal legacy revocation time=%d error=%v", terminalRevokedAt, err)
		}
		var version int
		if err := ledger.db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil || version != 6 {
			t.Fatalf("schema version=%d error=%v", version, err)
		}
		var instances int
		if err := ledger.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='private_relay_instances'`).Scan(&instances); err != nil || instances != 1 {
			t.Fatalf("private instance table count=%d error=%v", instances, err)
		}
		replayed, response, err := ledger.StrictApplyWithResponse("owner", LedgerOperation{Actor: "owner", Interface: "POST /api/v1/access-grants", Target: "/api/v1/access-grants", Key: "legacy-key", OperationID: "different-request-id"}, legacyCommand, func(LedgerResult) (LedgerStoredResponse, error) {
			t.Fatal("legacy replay regenerated its response")
			return LedgerStoredResponse{}, nil
		})
		if err != nil || replayed.OperationID != "legacy-operation" || response.Status != 201 || response.ETag != `"1"` || !bytes.Equal(response.Body, legacyBody) {
			t.Fatalf("legacy response replay result=%+v response=%+v error=%v", replayed, response, err)
		}
		current, err := ledger.Grant("active")
		if err != nil || !current.Revoked || current.Epoch != 4 {
			t.Fatalf("raw legacy response became current authorization: %+v error=%v", current, err)
		}
		ledger.deadlines["active"] = now.Add(time.Hour)
		if _, err := ledger.RecordLease("active", "device", current.Epoch, time.Second); !errors.Is(err, ErrLedgerConflict) {
			t.Fatalf("legacy response enabled a new lease: %v", err)
		}
		if err := ledger.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLedgerV5MigrationFailureAndOverflowRollback(t *testing.T) {
	for _, test := range []struct {
		name             string
		conflictingTable bool
		exhaustedEpoch   bool
	}{
		{name: "instance table failure rolls back columns and grant fence", conflictingTable: true},
		{name: "legacy epoch exhaustion fails before migration", exhaustedEpoch: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ledger.db")
			ledger, err := OpenLedger(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := ledger.CreateService(LedgerService{ID: "service", DeviceID: "device", Name: "service", Target: "127.0.0.1:80"}); err != nil {
				t.Fatal(err)
			}
			if err := ledger.CreateGrant(testCompleteGrant("grant", "service", "client", time.Now().Add(time.Hour))); err != nil {
				t.Fatal(err)
			}
			for _, query := range []string{
				`DROP TABLE private_relay_instances`,
				`DROP TRIGGER private_grant_epoch_no_downgrade`,
				`ALTER TABLE access_grants DROP COLUMN provider_credential_ref`,
				`ALTER TABLE access_grants DROP COLUMN visitor_credential_ref`,
				`UPDATE private_ledger_schema SET version=4`,
			} {
				if _, err := ledger.db.Exec(query); err != nil {
					t.Fatal(err)
				}
			}
			if test.conflictingTable {
				if _, err := ledger.db.Exec(`CREATE TABLE private_relay_instances(legacy TEXT)`); err != nil {
					t.Fatal(err)
				}
			}
			if test.exhaustedEpoch {
				if _, err := ledger.db.Exec(`UPDATE access_grants SET epoch=9223372036854775807 WHERE id='grant'`); err != nil {
					t.Fatal(err)
				}
			}
			if err := ledger.Close(); err != nil {
				t.Fatal(err)
			}
			failed, err := OpenLedger(path)
			if err == nil || failed != nil {
				if failed != nil {
					_ = failed.Close()
				}
				t.Fatal("invalid v4 database migrated instead of failing closed")
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			var version, newColumns, revoked, revision int
			var epoch, revokedAt int64
			if err := db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('access_grants') WHERE name IN ('provider_credential_ref','visitor_credential_ref')`).Scan(&newColumns); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`SELECT revoked,epoch,revision,revoked_at FROM access_grants WHERE id='grant'`).Scan(&revoked, &epoch, &revision, &revokedAt); err != nil {
				t.Fatal(err)
			}
			expectedEpoch := int64(1)
			if test.exhaustedEpoch {
				expectedEpoch = 9223372036854775807
			}
			if version != 4 || newColumns != 0 || revoked != 0 || epoch != expectedEpoch || revision != 1 || revokedAt != 0 {
				t.Fatalf("partial migration version=%d columns=%d revoked=%d epoch=%d revision=%d revoked_at=%d", version, newColumns, revoked, epoch, revision, revokedAt)
			}
			if test.conflictingTable {
				if _, err := db.Exec(`DROP TABLE private_relay_instances`); err != nil {
					t.Fatal(err)
				}
			} else {
				// Repair the synthetic legacy fixture to prove a subsequent valid
				// migration follows the same explicit terminal fence path.
				if _, err := db.Exec(`UPDATE access_grants SET epoch=1 WHERE id='grant'`); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			ledger, err = OpenLedger(path)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := ledger.Grant("grant")
			if err != nil || !grant.Revoked || grant.Epoch != 2 || grant.ProviderCredentialRef != "" || grant.VisitorCredentialRef != "" {
				t.Fatalf("repaired migration grant=%+v error=%v", grant, err)
			}
			if err := ledger.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func makeLegacyV5InstanceFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ledger.db")
	ledger, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, deviceID := range []string{"legacy-active", "legacy-terminal"} {
		if err := ledger.RegisterExperimentalEndpoint(ExperimentalEndpoint{Role: EndpointProvider, DeviceID: deviceID, OwnerID: "owner", PrivatePreview: true, Experimental: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := ledger.CreateService(LedgerService{ID: "legacy-service", DeviceID: "legacy-active", Name: "service", Target: "127.0.0.1:80"}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.CreateGrant(testCompleteGrant("legacy-grant", "legacy-service", "client", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	// This downgrade helper works before and after the v6 implementation. The
	// resulting database has the exact v5 shape and no plugin credential column.
	for _, query := range []string{
		`DROP TRIGGER IF EXISTS private_instance_credentials_insert`,
		`DROP TRIGGER IF EXISTS private_instance_credentials_update`,
		`DROP INDEX IF EXISTS private_instance_plugin_credential`,
	} {
		if _, err := ledger.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	var pluginColumns int
	if err := ledger.db.QueryRow(`SELECT count(*) FROM pragma_table_info('private_relay_instances') WHERE name='plugin_credential_ref'`).Scan(&pluginColumns); err != nil {
		t.Fatal(err)
	}
	if pluginColumns == 1 {
		if _, err := ledger.db.Exec(`ALTER TABLE private_relay_instances DROP COLUMN plugin_credential_ref`); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{
		`UPDATE private_ledger_schema SET version=5`,
		`INSERT INTO private_relay_instances(instance_id,device_id,purpose,admission_credential_ref,bind_port,generation,revocation_epoch,revoked,revoked_at) VALUES('active-instance','legacy-active','private-access','vault:legacy-active-admission',37061,3,4,0,0)`,
		`INSERT INTO private_relay_instances(instance_id,device_id,purpose,admission_credential_ref,bind_port,generation,revocation_epoch,revoked,revoked_at) VALUES('terminal-instance','legacy-terminal','private-access','vault:legacy-terminal-admission',37062,7,8,1,11)`,
		`UPDATE private_experimental_endpoints SET revoked=1,revision=2 WHERE role='provider' AND device_id='legacy-terminal'`,
		`INSERT INTO private_ledger_device_tombstones VALUES('legacy-terminal',11)`,
	} {
		if _, err := ledger.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLedgerV5InstanceMigrationFencesActiveAndPreservesTerminal(t *testing.T) {
	now := time.Date(2026, 12, 3, 16, 45, 0, 123456789, time.UTC)
	path := makeLegacyV5InstanceFixture(t)
	for attempt := 0; attempt < 2; attempt++ {
		ledger, err := OpenLedgerWithClock(path, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		var version, pluginColumns int
		if err := ledger.db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil || version != 6 {
			t.Fatalf("schema version=%d error=%v", version, err)
		}
		if err := ledger.db.QueryRow(`SELECT count(*) FROM pragma_table_info('private_relay_instances') WHERE name='plugin_credential_ref'`).Scan(&pluginColumns); err != nil || pluginColumns != 1 {
			t.Fatalf("plugin columns=%d error=%v", pluginColumns, err)
		}
		active, err := ledger.PrivateRelayInstanceByDevice("legacy-active")
		if err != nil || !active.Revoked || active.Generation != 4 || active.RevocationEpoch != 5 || active.RevokedAt.UnixNano() != now.UnixNano() || active.PluginCredentialRef != "" {
			t.Fatalf("migrated active instance=%+v error=%v", active, err)
		}
		terminal, err := ledger.PrivateRelayInstanceByDevice("legacy-terminal")
		if err != nil || !terminal.Revoked || terminal.Generation != 7 || terminal.RevocationEpoch != 8 || terminal.RevokedAt.UnixNano() != 11 || terminal.PluginCredentialRef != "" {
			t.Fatalf("terminal legacy instance changed=%+v error=%v", terminal, err)
		}
		for _, deviceID := range []string{"legacy-active", "legacy-terminal"} {
			var pluginRef string
			if err := ledger.db.QueryRow(`SELECT plugin_credential_ref FROM private_relay_instances WHERE device_id=?`, deviceID).Scan(&pluginRef); err != nil || pluginRef != "" {
				t.Fatalf("migration invented plugin ref for %s: %q error=%v", deviceID, pluginRef, err)
			}
		}
		grant, err := ledger.Grant("legacy-grant")
		if err != nil || !grant.Revoked || !grant.EnforcementPending || grant.Epoch != 2 || grant.Revision != 2 {
			t.Fatalf("legacy active device grant was not atomically fenced: %+v error=%v", grant, err)
		}
		service, err := ledger.Service("legacy-service")
		if err != nil || !service.Revoked || service.Revision != 2 {
			t.Fatalf("legacy active device service was not atomically fenced: %+v error=%v", service, err)
		}
		var activeTombstone, terminalTombstone int64
		if err := ledger.db.QueryRow(`SELECT revoked_at FROM private_ledger_device_tombstones WHERE device_id='legacy-active'`).Scan(&activeTombstone); err != nil || activeTombstone != now.UnixNano() {
			t.Fatalf("active tombstone=%d error=%v", activeTombstone, err)
		}
		if err := ledger.db.QueryRow(`SELECT revoked_at FROM private_ledger_device_tombstones WHERE device_id='legacy-terminal'`).Scan(&terminalTombstone); err != nil || terminalTombstone != 11 {
			t.Fatalf("terminal tombstone=%d error=%v", terminalTombstone, err)
		}
		if err := ledger.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLedgerV5InstanceMigrationFailureRollsBackAtomically(t *testing.T) {
	for _, test := range []struct {
		name             string
		counter          string
		value            any
		wantCounter      string
		wantType         string
		inconsistent     string
		wantEndpoint     bool
		wantTombstoneCnt int
	}{
		{name: "maximum generation", counter: "generation", value: int64(9223372036854775807), wantCounter: "9223372036854775807", wantType: "integer"},
		{name: "real revocation epoch", counter: "revocation_epoch", value: 1.5, wantCounter: "1.5", wantType: "real"},
		{name: "endpoint already revoked", inconsistent: "endpoint", wantEndpoint: true},
		{name: "tombstone already exists", inconsistent: "tombstone", wantTombstoneCnt: 1},
		{name: "DDL failure after private fence", inconsistent: "late DDL"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := makeLegacyV5InstanceFixture(t)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if test.counter != "" {
				if test.wantType == "real" {
					for _, query := range []string{`DROP TRIGGER private_instance_epoch_no_downgrade`, `PRAGMA ignore_check_constraints=ON`} {
						if _, err := db.Exec(query); err != nil {
							t.Fatal(err)
						}
					}
				}
				if _, err := db.Exec(`UPDATE private_relay_instances SET `+test.counter+`=? WHERE instance_id='active-instance'`, test.value); err != nil {
					t.Fatal(err)
				}
			}
			switch test.inconsistent {
			case "endpoint":
				if _, err := db.Exec(`UPDATE private_experimental_endpoints SET revoked=1 WHERE role='provider' AND device_id='legacy-active'`); err != nil {
					t.Fatal(err)
				}
			case "tombstone":
				if _, err := db.Exec(`INSERT INTO private_ledger_device_tombstones VALUES('legacy-active',19)`); err != nil {
					t.Fatal(err)
				}
			case "late DDL":
				if _, err := db.Exec(`CREATE INDEX private_instance_plugin_credential ON private_ledger_device_tombstones(device_id)`); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			failed, err := OpenLedger(path)
			if err == nil || failed != nil {
				if failed != nil {
					_ = failed.Close()
				}
				t.Fatal("invalid legacy active instance migrated instead of failing closed")
			}
			db, err = sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var version, pluginColumns, revoked, revokedAt, tombstones int
			var counter, counterType string
			if err := db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('private_relay_instances') WHERE name='plugin_credential_ref'`).Scan(&pluginColumns); err != nil {
				t.Fatal(err)
			}
			if test.counter == "" {
				test.counter, test.wantCounter = "generation", "3"
			}
			if err := db.QueryRow(`SELECT quote(`+test.counter+`),typeof(`+test.counter+`),revoked,revoked_at FROM private_relay_instances WHERE instance_id='active-instance'`).Scan(&counter, &counterType, &revoked, &revokedAt); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`SELECT count(*) FROM private_ledger_device_tombstones WHERE device_id='legacy-active'`).Scan(&tombstones); err != nil {
				t.Fatal(err)
			}
			var endpointRevoked bool
			if err := db.QueryRow(`SELECT revoked FROM private_experimental_endpoints WHERE role='provider' AND device_id='legacy-active'`).Scan(&endpointRevoked); err != nil {
				t.Fatal(err)
			}
			grant, grantErr := scanLedgerGrant(db.QueryRow(`SELECT ` + ledgerGrantColumns + ` FROM access_grants WHERE id='legacy-grant'`))
			service, serviceErr := scanLedgerService(db.QueryRow(`SELECT id,device_id,name,target,revision,revoked FROM private_services WHERE id='legacy-service'`))
			if version != 5 || pluginColumns != 0 || revoked != 0 || revokedAt != 0 || counter != test.wantCounter || (test.wantType != "" && counterType != test.wantType) || tombstones != test.wantTombstoneCnt || endpointRevoked != test.wantEndpoint || grantErr != nil || serviceErr != nil || grant.Revoked || grant.Epoch != 1 || grant.Revision != 1 || service.Revoked || service.Revision != 1 {
				t.Fatalf("partial migration version=%d columns=%d counter=%s/%s instance=%d/%d endpoint=%v tombstones=%d grant=%+v/%v service=%+v/%v", version, pluginColumns, counter, counterType, revoked, revokedAt, endpointRevoked, tombstones, grant, grantErr, service, serviceErr)
			}
		})
	}
}

func TestLedgerV5MultiDeviceMigrationWithoutFaultFencesEveryDevice(t *testing.T) {
	path := makeLegacyV5MultiDeviceInstanceFixture(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotLegacyV5MultiDeviceState(t, db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 9, 30, 0, 123456789, time.UTC)
	ledger, err := OpenLedgerWithClock(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	var version, pluginColumns int
	if err := ledger.db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := ledger.db.QueryRow(`SELECT count(*) FROM pragma_table_info('private_relay_instances') WHERE name='plugin_credential_ref'`).Scan(&pluginColumns); err != nil {
		t.Fatal(err)
	}
	if version != 6 || pluginColumns != 1 {
		t.Fatalf("valid multi-device fixture did not migrate: version=%d plugin columns=%d", version, pluginColumns)
	}
	for _, expected := range []struct {
		deviceID   string
		instanceID string
		generation int64
		epoch      int64
		serviceID  string
		grantID    string
	}{
		{deviceID: "legacy-active", instanceID: "active-instance", generation: 4, epoch: 5, serviceID: "legacy-service", grantID: "legacy-grant"},
		{deviceID: "legacy-z-invalid", instanceID: "later-instance", generation: 6, epoch: 7, serviceID: "later-service", grantID: "later-grant"},
	} {
		instance, err := ledger.PrivateRelayInstanceByDevice(expected.deviceID)
		if err != nil || instance.InstanceID != expected.instanceID || !instance.Revoked || instance.Generation != expected.generation || instance.RevocationEpoch != expected.epoch || instance.RevokedAt.UnixNano() != now.UnixNano() || instance.PluginCredentialRef != "" {
			t.Fatalf("control instance %s=%+v error=%v", expected.deviceID, instance, err)
		}
		endpoint, err := ledger.ExperimentalEndpointByID(EndpointProvider, expected.deviceID)
		if err != nil || !endpoint.Revoked || endpoint.Revision != 2 {
			t.Fatalf("control endpoint %s=%+v error=%v", expected.deviceID, endpoint, err)
		}
		service, err := ledger.Service(expected.serviceID)
		if err != nil || !service.Revoked || service.Revision != 2 {
			t.Fatalf("control service %s=%+v error=%v", expected.serviceID, service, err)
		}
		grant, err := ledger.Grant(expected.grantID)
		if err != nil || !grant.Revoked || !grant.EnforcementPending || grant.Epoch != 2 || grant.Revision != 2 {
			t.Fatalf("control grant %s=%+v error=%v", expected.grantID, grant, err)
		}
		var grantRevokedAt int64
		if err := ledger.db.QueryRow(`SELECT revoked_at FROM access_grants WHERE id=?`, expected.grantID).Scan(&grantRevokedAt); err != nil || grantRevokedAt != now.UnixNano() {
			t.Fatalf("control grant revocation time %s=%d error=%v", expected.grantID, grantRevokedAt, err)
		}
		var tombstone int64
		if err := ledger.db.QueryRow(`SELECT revoked_at FROM private_ledger_device_tombstones WHERE device_id=?`, expected.deviceID).Scan(&tombstone); err != nil || tombstone != now.UnixNano() {
			t.Fatalf("control tombstone %s=%d error=%v", expected.deviceID, tombstone, err)
		}
	}
	afterPublicDevices := readLegacyV5MultiDeviceRows(t, ledger.db, `SELECT quote(device_id)||'|'||quote(status)||'|'||quote(desired_revision) FROM devices ORDER BY device_id`)
	afterPublicRelays := readLegacyV5MultiDeviceRows(t, ledger.db, `SELECT quote(relay_instance_id)||'|'||quote(device_id)||'|'||quote(desired_state) FROM relay_allocations ORDER BY relay_instance_id`)
	afterPublicAudit := readLegacyV5MultiDeviceRows(t, ledger.db, `SELECT quote(id)||'|'||quote(action)||'|'||quote(result) FROM audit ORDER BY id`)
	if !reflect.DeepEqual(afterPublicDevices, before.PublicDevices) || !reflect.DeepEqual(afterPublicRelays, before.PublicRelays) || !reflect.DeepEqual(afterPublicAudit, before.PublicAudit) {
		t.Fatalf("control changed public state: devices=%v/%v relays=%v/%v audit=%v/%v", before.PublicDevices, afterPublicDevices, before.PublicRelays, afterPublicRelays, before.PublicAudit, afterPublicAudit)
	}
}

func TestLedgerV5MultiDeviceMigrationFailureRollsBackEarlierFence(t *testing.T) {
	for _, test := range []struct {
		name        string
		table       string
		where       string
		poisonValue string
	}{
		{name: "grant revision max", table: "access_grants", where: "id='later-grant'", poisonValue: "9223372036854775807"},
		{name: "grant revision real", table: "access_grants", where: "id='later-grant'", poisonValue: "1.5"},
		{name: "service revision max", table: "private_services", where: "id='later-service'", poisonValue: "9223372036854775807"},
		{name: "service revision real", table: "private_services", where: "id='later-service'", poisonValue: "1.5"},
		{name: "endpoint revision max", table: "private_experimental_endpoints", where: "role='provider' AND device_id='legacy-z-invalid'", poisonValue: "9223372036854775807"},
		{name: "endpoint revision real", table: "private_experimental_endpoints", where: "role='provider' AND device_id='legacy-z-invalid'", poisonValue: "1.5"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := makeLegacyV5MultiDeviceInstanceFixture(t)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			// The later counter is valid during the migration-wide instance
			// preflight. Only the first device's real instance fence arms the
			// failure, so an early global rejection cannot make this test pass.
			trigger := `CREATE TRIGGER legacy_v5_multidevice_fence_probe
				AFTER UPDATE OF revoked ON private_relay_instances
				WHEN OLD.device_id='legacy-active' AND OLD.revoked=0 AND NEW.revoked=1
				 AND NEW.generation=OLD.generation+1 AND NEW.revocation_epoch=OLD.revocation_epoch+1
				 AND NOT EXISTS(SELECT 1 FROM legacy_v5_multidevice_probe)
				 AND EXISTS(SELECT 1 FROM ` + test.table + ` WHERE ` + test.where + ` AND revoked=0 AND revision=1 AND typeof(revision)='integer')
				BEGIN
				 INSERT INTO legacy_v5_multidevice_probe VALUES('first fence armed later counter');
				 UPDATE ` + test.table + ` SET revision=` + test.poisonValue + ` WHERE ` + test.where + `;
				END`
			if _, err := db.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			before := snapshotLegacyV5MultiDeviceState(t, db)
			activeDevices := readLegacyV5MultiDeviceRows(t, db, `SELECT quote(device_id) FROM private_relay_instances WHERE revoked=0 ORDER BY device_id`)
			if want := []string{`'legacy-active'`, `'legacy-z-invalid'`}; !reflect.DeepEqual(activeDevices, want) {
				t.Fatalf("active device order=%v want=%v", activeDevices, want)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			now := time.Date(2026, 12, 4, 9, 30, 0, 123456789, time.UTC)
			failed, err := OpenLedgerWithClock(path, func() time.Time { return now })
			if failed != nil {
				_ = failed.Close()
				t.Fatal("failed migration returned an open ledger")
			}
			// The armed counter is the only ErrLedgerConflict source in this
			// fixture. Reaching it proves the later device entered its private
			// revocation after the first device's fence trigger had executed.
			if !errors.Is(err, ErrLedgerConflict) {
				t.Fatalf("later device counter error=%v, want ErrLedgerConflict", err)
			}

			db, err = sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			after := snapshotLegacyV5MultiDeviceState(t, db)
			if !reflect.DeepEqual(after, before) {
				t.Fatalf("multi-device migration left partial state:\nbefore=%#v\nafter=%#v", before, after)
			}
			if after.Version != 5 || after.PluginColumns != 0 {
				t.Fatalf("partial schema migration version=%d plugin columns=%d", after.Version, after.PluginColumns)
			}
			// Zero alone would not prove execution; together with the
			// trigger-armed ErrLedgerConflict above it proves both that the first
			// fence ran and that even this probe write was rolled back.
			if len(after.Probe) != 0 {
				t.Fatalf("fence probe survived rollback: %v", after.Probe)
			}
		})
	}
}

type legacyV5MultiDeviceSnapshot struct {
	Version       int
	PluginColumns int
	Objects       []string
	Instances     []string
	Endpoints     []string
	Tombstones    []string
	Grants        []string
	Services      []string
	Operations    []string
	Evidence      []string
	Leases        []string
	PublicDevices []string
	PublicRelays  []string
	PublicAudit   []string
	Probe         []string
}

func makeLegacyV5MultiDeviceInstanceFixture(t *testing.T) string {
	t.Helper()
	path := makeLegacyV5InstanceFixture(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`INSERT INTO private_experimental_endpoints VALUES('provider','legacy-z-invalid','','owner',1,1,0,1)`,
		`INSERT INTO private_services VALUES('later-service','legacy-z-invalid','later','127.0.0.1:81',1,0)`,
		`INSERT INTO access_grants(id,service_id,client_id,secret_ref,expires_at,epoch,revision,revoked,enforcement_pending,revoked_at,provider_credential_ref,visitor_credential_ref) VALUES('later-grant','later-service','later-client','vault:later-secret',4102444800000000000,1,1,0,0,0,'vault:later-provider','vault:later-visitor')`,
		`INSERT INTO private_relay_instances(instance_id,device_id,purpose,admission_credential_ref,bind_port,generation,revocation_epoch,revoked,revoked_at) VALUES('later-instance','legacy-z-invalid','private-access','vault:later-admission',37063,5,6,0,0)`,
		`CREATE TABLE devices(device_id TEXT PRIMARY KEY,status TEXT NOT NULL,desired_revision INTEGER NOT NULL)`,
		`INSERT INTO devices VALUES('public-device','ready',7)`,
		`CREATE TABLE relay_allocations(relay_instance_id TEXT PRIMARY KEY,device_id TEXT NOT NULL,desired_state TEXT NOT NULL)`,
		`INSERT INTO relay_allocations VALUES('public-relay','public-device','desired_running')`,
		`CREATE TABLE audit(id INTEGER PRIMARY KEY,action TEXT NOT NULL,result TEXT NOT NULL)`,
		`CREATE TABLE legacy_v5_multidevice_probe(event TEXT NOT NULL)`,
	} {
		if _, err := db.Exec(query); err != nil {
			_ = db.Close()
			t.Fatalf("multi-device v5 fixture: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func readLegacyV5MultiDeviceRows(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func snapshotLegacyV5MultiDeviceState(t *testing.T, db *sql.DB) legacyV5MultiDeviceSnapshot {
	t.Helper()
	var state legacyV5MultiDeviceSnapshot
	if err := db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&state.Version); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('private_relay_instances') WHERE name='plugin_credential_ref'`).Scan(&state.PluginColumns); err != nil {
		t.Fatal(err)
	}
	queries := []struct {
		query string
		rows  *[]string
	}{
		{`SELECT quote(type)||'|'||quote(name)||'|'||quote(coalesce(sql,'')) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name`, &state.Objects},
		{`SELECT quote(instance_id)||'|'||quote(device_id)||'|'||quote(purpose)||'|'||quote(admission_credential_ref)||'|'||quote(bind_port)||'|'||quote(generation)||'|'||quote(revocation_epoch)||'|'||quote(revoked)||'|'||quote(revoked_at) FROM private_relay_instances ORDER BY device_id`, &state.Instances},
		{`SELECT quote(role)||'|'||quote(device_id)||'|'||quote(client_id)||'|'||quote(owner_id)||'|'||quote(private_preview)||'|'||quote(experimental)||'|'||quote(revoked)||'|'||quote(revision) FROM private_experimental_endpoints ORDER BY role,device_id,client_id`, &state.Endpoints},
		{`SELECT quote(device_id)||'|'||quote(revoked_at) FROM private_ledger_device_tombstones ORDER BY device_id`, &state.Tombstones},
		{`SELECT quote(id)||'|'||quote(service_id)||'|'||quote(client_id)||'|'||quote(secret_ref)||'|'||quote(expires_at)||'|'||quote(epoch)||'|'||quote(revision)||'|'||quote(revoked)||'|'||quote(enforcement_pending)||'|'||quote(revoked_at)||'|'||quote(provider_credential_ref)||'|'||quote(visitor_credential_ref) FROM access_grants ORDER BY id`, &state.Grants},
		{`SELECT quote(id)||'|'||quote(device_id)||'|'||quote(name)||'|'||quote(target)||'|'||quote(revision)||'|'||quote(revoked) FROM private_services ORDER BY id`, &state.Services},
		{`SELECT quote(actor)||'|'||quote(interface)||'|'||quote(target)||'|'||quote(key)||'|'||quote(digest)||'|'||quote(operation_id)||'|'||quote(created_at)||'|'||quote(result) FROM private_ledger_operations ORDER BY actor,interface,target,key`, &state.Operations},
		{`SELECT quote(grant_id)||'|'||quote(device_id)||'|'||quote(epoch)||'|'||quote(kind)||'|'||quote(observed_at)||'|'||quote(lease_deadline) FROM private_ledger_evidence ORDER BY grant_id,device_id,epoch,kind,observed_at`, &state.Evidence},
		{`SELECT quote(grant_id)||'|'||quote(device_id)||'|'||quote(epoch)||'|'||quote(deadline) FROM private_ledger_leases ORDER BY grant_id`, &state.Leases},
		{`SELECT quote(device_id)||'|'||quote(status)||'|'||quote(desired_revision) FROM devices ORDER BY device_id`, &state.PublicDevices},
		{`SELECT quote(relay_instance_id)||'|'||quote(device_id)||'|'||quote(desired_state) FROM relay_allocations ORDER BY relay_instance_id`, &state.PublicRelays},
		{`SELECT quote(id)||'|'||quote(action)||'|'||quote(result) FROM audit ORDER BY id`, &state.PublicAudit},
		{`SELECT quote(event) FROM legacy_v5_multidevice_probe ORDER BY event`, &state.Probe},
	}
	for _, query := range queries {
		*query.rows = readLegacyV5MultiDeviceRows(t, db, query.query)
	}
	return state
}

func TestPrivateRelayInstanceConstraintsAndDeviceFence(t *testing.T) {
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	input := PrivateRelayInstance{InstanceID: "instance-a", DeviceID: "device-a", AdmissionCredentialRef: "vault:admission-a", PluginCredentialRef: "vault:plugin-a", BindPort: 37011}
	if err := ledger.RegisterExperimentalEndpoint(ExperimentalEndpoint{Role: EndpointProvider, DeviceID: "device-a", OwnerID: "owner", PrivatePreview: true, Experimental: true}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.CreatePrivateRelayInstance("owner", input); err != nil {
		t.Fatal(err)
	}
	created, err := ledger.PrivateRelayInstanceByDevice("device-a")
	if err != nil || created.InstanceID != input.InstanceID || created.DeviceID != input.DeviceID || created.Purpose != PrivatePurpose || created.AdmissionCredentialRef != input.AdmissionCredentialRef || created.PluginCredentialRef != input.PluginCredentialRef || created.BindPort != input.BindPort || created.Generation != 1 || created.RevocationEpoch != 1 || created.Revoked {
		t.Fatalf("created instance=%+v error=%v", created, err)
	}
	encoded, err := json.Marshal(created)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(created.PluginCredentialRef)) || bytes.Contains(encoded, []byte("PluginCredentialRef")) || bytes.Contains(encoded, []byte("plugin_credential_ref")) {
		t.Fatalf("plugin credential reference escaped JSON: %s", encoded)
	}
	for _, otherDevice := range []string{"device-b", "device-c"} {
		if err := ledger.RegisterExperimentalEndpoint(ExperimentalEndpoint{Role: EndpointProvider, DeviceID: otherDevice, OwnerID: "owner", PrivatePreview: true, Experimental: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, duplicate := range []PrivateRelayInstance{
		{InstanceID: "instance-b", DeviceID: "device-a", AdmissionCredentialRef: "vault:admission-b", PluginCredentialRef: "vault:plugin-b", BindPort: 37012},
		{InstanceID: "instance-a", DeviceID: "device-b", AdmissionCredentialRef: "vault:admission-b", PluginCredentialRef: "vault:plugin-b", BindPort: 37012},
		{InstanceID: "instance-b", DeviceID: "device-b", AdmissionCredentialRef: "vault:admission-b", PluginCredentialRef: "vault:plugin-b", BindPort: 37011},
		{InstanceID: "instance-b", DeviceID: "device-b", AdmissionCredentialRef: "vault:admission-a", PluginCredentialRef: "vault:plugin-b", BindPort: 37012},
		{InstanceID: "instance-b", DeviceID: "device-b", AdmissionCredentialRef: "vault:admission-b", PluginCredentialRef: "vault:plugin-a", BindPort: 37012},
		{InstanceID: "instance-b", DeviceID: "device-b", AdmissionCredentialRef: "vault:plugin-a", PluginCredentialRef: "vault:plugin-b", BindPort: 37012},
		{InstanceID: "instance-b", DeviceID: "device-b", AdmissionCredentialRef: "vault:admission-b", PluginCredentialRef: "vault:admission-a", BindPort: 37012},
		{InstanceID: "instance-b", DeviceID: "device-b", AdmissionCredentialRef: "vault:secret-used", PluginCredentialRef: "vault:plugin-b", BindPort: 37012},
	} {
		if duplicate.AdmissionCredentialRef == "vault:secret-used" {
			if err := ledger.CreateService(LedgerService{ID: "service", DeviceID: "provider", Name: "service", Target: "127.0.0.1:80"}); err != nil {
				t.Fatal(err)
			}
			if err := ledger.CreateGrant(testCompleteGrant("grant", "service", "client", time.Now().Add(time.Hour))); err != nil {
				t.Fatal(err)
			}
			duplicate.AdmissionCredentialRef = "vault:secret-grant"
		}
		if err := ledger.CreatePrivateRelayInstance("owner", duplicate); !errors.Is(err, ErrLedgerConflict) {
			t.Fatalf("duplicate/conflicting instance=%+v error=%v", duplicate, err)
		}
	}
	for _, ref := range []string{created.AdmissionCredentialRef, created.PluginCredentialRef} {
		for column := 0; column < 3; column++ {
			candidate := testCompleteGrant("blocked-by-instance", "service", "other-client", time.Now().Add(time.Hour))
			switch column {
			case 0:
				candidate.SecretRef = ref
			case 1:
				candidate.ProviderCredentialRef = ref
			case 2:
				candidate.VisitorCredentialRef = ref
			}
			if err := ledger.CreateGrant(candidate); !errors.Is(err, ErrLedgerConflict) {
				t.Fatalf("grant reused instance ref %q in column %d: %v", ref, column, err)
			}
		}
	}
	for _, ref := range []string{"vault:secret-grant", "vault:provider-grant", "vault:visitor-grant"} {
		for column := 0; column < 2; column++ {
			candidate := PrivateRelayInstance{InstanceID: "blocked-by-grant", DeviceID: "device-b", AdmissionCredentialRef: "vault:new-admission", PluginCredentialRef: "vault:new-plugin", BindPort: 37012}
			if column == 0 {
				candidate.AdmissionCredentialRef = ref
			} else {
				candidate.PluginCredentialRef = ref
			}
			if err := ledger.CreatePrivateRelayInstance("owner", candidate); !errors.Is(err, ErrLedgerConflict) {
				t.Fatalf("instance reused grant ref %q in column %d: %v", ref, column, err)
			}
		}
	}
	if err := ledger.CreatePrivateRelayInstance("other-owner", PrivateRelayInstance{InstanceID: "other", DeviceID: "device-b", AdmissionCredentialRef: "vault:other", PluginCredentialRef: "vault:other-plugin", BindPort: 37012}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("cross-owner instance creation error=%v", err)
	}
	if err := ledger.CreatePrivateRelayInstance("owner", PrivateRelayInstance{InstanceID: "unregistered", DeviceID: "missing", AdmissionCredentialRef: "vault:unregistered", PluginCredentialRef: "vault:unregistered-plugin", BindPort: 37012}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("unregistered provider error=%v", err)
	}
	if err := ledger.RevokeDevice("device-c"); err != nil {
		t.Fatal(err)
	}
	if err := ledger.CreatePrivateRelayInstance("owner", PrivateRelayInstance{InstanceID: "revoked", DeviceID: "device-c", AdmissionCredentialRef: "vault:revoked", PluginCredentialRef: "vault:revoked-plugin", BindPort: 37012}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("revoked/tombstoned provider error=%v", err)
	}
	for _, invalid := range []PrivateRelayInstance{
		{},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", PluginCredentialRef: "vault:plugin", BindPort: 0},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", PluginCredentialRef: "vault:plugin", BindPort: 65536},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "not-a-ref", PluginCredentialRef: "vault:plugin", BindPort: 37012},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", BindPort: 37012},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", PluginCredentialRef: "not-a-ref", BindPort: 37012},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", PluginCredentialRef: "vault:ref", BindPort: 37012},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", PluginCredentialRef: "vault:plugin", BindPort: 37012, Generation: 2},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", PluginCredentialRef: "vault:plugin", BindPort: 37012, RevocationEpoch: 2},
		{InstanceID: "i", DeviceID: "d", AdmissionCredentialRef: "vault:ref", PluginCredentialRef: "vault:plugin", BindPort: 37012, Revoked: true},
	} {
		if err := ledger.CreatePrivateRelayInstance("owner", invalid); !errors.Is(err, ErrLedgerInvalid) {
			t.Fatalf("invalid instance=%+v error=%v", invalid, err)
		}
	}

	if err := ledger.RevokeDevice("device-a"); err != nil {
		t.Fatal(err)
	}
	fenced, err := ledger.PrivateRelayInstanceByDevice("device-a")
	if err != nil || !fenced.Revoked || fenced.Generation != 2 || fenced.RevocationEpoch != 2 || fenced.RevokedAt.IsZero() {
		t.Fatalf("fenced instance=%+v error=%v", fenced, err)
	}
	if err := ledger.RevokeDevice("device-a"); err != nil {
		t.Fatal(err)
	}
	repeated, err := ledger.PrivateRelayInstanceByDevice("device-a")
	if err != nil || repeated != fenced {
		t.Fatalf("repeat fence advanced state: before=%+v after=%+v error=%v", fenced, repeated, err)
	}
	for _, ref := range []string{fenced.AdmissionCredentialRef, fenced.PluginCredentialRef} {
		candidate := testCompleteGrant("blocked-by-terminal-instance", "service", "other-client", time.Now().Add(time.Hour))
		candidate.ProviderCredentialRef = ref
		if err := ledger.CreateGrant(candidate); !errors.Is(err, ErrLedgerConflict) {
			t.Fatalf("grant reused terminal instance ref %q: %v", ref, err)
		}
		for column := 0; column < 2; column++ {
			instance := PrivateRelayInstance{InstanceID: "blocked-by-terminal", DeviceID: "device-b", AdmissionCredentialRef: "vault:terminal-new-admission", PluginCredentialRef: "vault:terminal-new-plugin", BindPort: 37013}
			if column == 0 {
				instance.AdmissionCredentialRef = ref
			} else {
				instance.PluginCredentialRef = ref
			}
			if err := ledger.CreatePrivateRelayInstance("owner", instance); !errors.Is(err, ErrLedgerConflict) {
				t.Fatalf("new instance reused terminal ref %q in column %d: %v", ref, column, err)
			}
		}
	}
	for _, query := range []string{
		`UPDATE private_relay_instances SET generation=1 WHERE instance_id='instance-a'`,
		`UPDATE private_relay_instances SET revocation_epoch=1 WHERE instance_id='instance-a'`,
		`UPDATE private_relay_instances SET revoked=0 WHERE instance_id='instance-a'`,
	} {
		if _, err := ledger.db.Exec(query); err == nil {
			t.Fatalf("unsafe instance downgrade succeeded: %s", query)
		}
	}
	if err := ledger.CreatePrivateRelayInstance("owner", PrivateRelayInstance{InstanceID: "instance-b", DeviceID: "device-b", AdmissionCredentialRef: "vault:admission-b", PluginCredentialRef: "vault:plugin-b", BindPort: 37011}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("revoked instance port was reused: %v", err)
	}
}

func TestGrantRequiresIndependentCredentialReferences(t *testing.T) {
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	if err := ledger.CreateService(LedgerService{ID: "service", DeviceID: "device", Name: "service", Target: "127.0.0.1:80"}); err != nil {
		t.Fatal(err)
	}
	valid := testCompleteGrant("first", "service", "client", time.Now().Add(time.Hour))
	for _, invalid := range []LedgerGrant{
		valid,
		func() LedgerGrant { g := valid; g.ProviderCredentialRef = ""; return g }(),
		func() LedgerGrant { g := valid; g.VisitorCredentialRef = ""; return g }(),
		func() LedgerGrant { g := valid; g.ProviderCredentialRef = g.SecretRef; return g }(),
		func() LedgerGrant { g := valid; g.VisitorCredentialRef = g.SecretRef; return g }(),
		func() LedgerGrant { g := valid; g.VisitorCredentialRef = g.ProviderCredentialRef; return g }(),
	} {
		if invalid.ProviderCredentialRef != "" && invalid.VisitorCredentialRef != "" && invalid.SecretRef != invalid.ProviderCredentialRef && invalid.SecretRef != invalid.VisitorCredentialRef && invalid.ProviderCredentialRef != invalid.VisitorCredentialRef {
			continue
		}
		invalid.ID = "invalid"
		if err := ledger.CreateGrant(invalid); !errors.Is(err, ErrLedgerInvalid) {
			t.Fatalf("invalid credentials=%+v error=%v", invalid, err)
		}
	}
	if err := ledger.CreateGrant(valid); err != nil {
		t.Fatal(err)
	}
	stored, err := ledger.Grant(valid.ID)
	if err != nil || stored.ProviderCredentialRef != valid.ProviderCredentialRef || stored.VisitorCredentialRef != valid.VisitorCredentialRef {
		t.Fatalf("stored grant=%+v error=%v", stored, err)
	}
	second := testCompleteGrant("second", "service", "client-2", time.Now().Add(time.Hour))
	for _, ref := range [3]string{valid.SecretRef, valid.ProviderCredentialRef, valid.VisitorCredentialRef} {
		for column := 0; column < 3; column++ {
			candidate := second
			switch column {
			case 0:
				candidate.SecretRef = ref
			case 1:
				candidate.ProviderCredentialRef = ref
			case 2:
				candidate.VisitorCredentialRef = ref
			}
			if err := ledger.CreateGrant(candidate); !errors.Is(err, ErrLedgerConflict) {
				t.Fatalf("reused ref %q in column %d: %v", ref, column, err)
			}
		}
	}

	// Simulate damaged/restored data bypassing creation validation. Lease issuance
	// must independently reject a superficially active grant with missing refs.
	if _, err := ledger.db.Exec(`INSERT INTO access_grants(id,service_id,client_id,secret_ref,expires_at,epoch,revision,revoked,enforcement_pending,revoked_at,provider_credential_ref,visitor_credential_ref) VALUES('damaged','service','client','vault:damaged',?,1,1,0,0,0,'','')`, time.Now().Add(time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	ledger.deadlines["damaged"] = time.Now().Add(time.Hour)
	if _, err := ledger.RecordLease("damaged", "device", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("incomplete active grant obtained a lease: %v", err)
	}
	terminal := testCompleteGrant("terminal", "service", "client", time.Now().Add(time.Hour))
	if _, err := ledger.db.Exec(`INSERT INTO access_grants(id,service_id,client_id,secret_ref,provider_credential_ref,visitor_credential_ref,expires_at,epoch,revision,revoked,enforcement_pending,revoked_at) VALUES(?,?,?,?,?,?,?,1,1,1,1,1)`, terminal.ID, terminal.ServiceID, terminal.ClientID, terminal.SecretRef, terminal.ProviderCredentialRef, terminal.VisitorCredentialRef, terminal.ExpiresAt.UnixNano()); err != nil {
		t.Fatal(err)
	}
	ledger.deadlines[terminal.ID] = time.Now().Add(time.Hour)
	if _, err := ledger.RecordLease(terminal.ID, "device", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("terminal legacy grant obtained a new lease: %v", err)
	}
}

func TestPrivateFenceIntegerOverflowFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name     string
		counter  string
		maxGrant bool
	}{
		{name: "instance generation", counter: "generation"},
		{name: "instance revocation epoch", counter: "revocation_epoch"},
		{name: "grant epoch", maxGrant: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer ledger.Close()
			if err := ledger.RegisterExperimentalEndpoint(ExperimentalEndpoint{Role: EndpointProvider, DeviceID: "device", OwnerID: "owner", PrivatePreview: true, Experimental: true}); err != nil {
				t.Fatal(err)
			}
			if err := ledger.CreateService(LedgerService{ID: "service", DeviceID: "device", Name: "service", Target: "127.0.0.1:80"}); err != nil {
				t.Fatal(err)
			}
			if err := ledger.CreateGrant(testCompleteGrant("grant", "service", "client", time.Now().Add(time.Hour))); err != nil {
				t.Fatal(err)
			}
			if err := ledger.CreatePrivateRelayInstance("owner", PrivateRelayInstance{InstanceID: "instance", DeviceID: "device", AdmissionCredentialRef: "vault:admission", PluginCredentialRef: "vault:plugin", BindPort: 37071}); err != nil {
				t.Fatal(err)
			}
			const maximum = int64(9223372036854775807)
			if test.maxGrant {
				if _, err := ledger.db.Exec(`UPDATE access_grants SET epoch=? WHERE id='grant'`, maximum); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := ledger.db.Exec(`UPDATE private_relay_instances SET `+test.counter+`=? WHERE instance_id='instance'`, maximum); err != nil {
					t.Fatal(err)
				}
			}
			if err := ledger.RevokeDevice("device"); !errors.Is(err, ErrLedgerConflict) {
				t.Fatalf("exhausted fence error=%v", err)
			}
			grant, err := ledger.Grant("grant")
			if err != nil || grant.Revoked || (!test.maxGrant && grant.Epoch != 1) || (test.maxGrant && grant.Epoch != maximum) || grant.Revision != 1 {
				t.Fatalf("partial grant fence committed: %+v error=%v", grant, err)
			}
			instance, err := ledger.PrivateRelayInstanceByDevice("device")
			expectedGeneration, expectedEpoch := int64(1), int64(1)
			if test.counter == "generation" {
				expectedGeneration = maximum
			} else if test.counter == "revocation_epoch" {
				expectedEpoch = maximum
			}
			if err != nil || instance.Revoked || instance.Generation != expectedGeneration || instance.RevocationEpoch != expectedEpoch {
				t.Fatalf("partial instance fence committed: %+v error=%v", instance, err)
			}
			var tombstones int
			if err := ledger.db.QueryRow(`SELECT count(*) FROM private_ledger_device_tombstones WHERE device_id='device'`).Scan(&tombstones); err != nil || tombstones != 0 {
				t.Fatalf("failed fence left tombstone=%d error=%v", tombstones, err)
			}
			if test.maxGrant {
				if _, err := ledger.db.Exec(`UPDATE access_grants SET epoch=1 WHERE id='grant'`); err == nil {
					t.Fatal("grant epoch downgrade succeeded")
				}
			}
		})
	}
}

func TestRevokeDeviceInTxRequiresPrivateInstanceSchema(t *testing.T) {
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	if _, err := ledger.db.Exec(`DROP TABLE private_relay_instances`); err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := RevokeDeviceInTx(context.Background(), tx, "device", time.Now()); err == nil {
		t.Fatal("device revocation accepted an incomplete v5 schema")
	}
}
