package privateaccess

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistryMigrationRollbackAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CreateService(LedgerService{ID: "service", DeviceID: "device", Name: "name", Target: "target"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(testCompleteGrant("grant", "service", "client", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`INSERT INTO private_ledger_device_tombstones VALUES('revoked-device',1)`); err != nil {
		t.Fatal(err)
	}
	// Recreate a v3 fixture. A conflicting index lets table creation succeed and
	// the following index creation fail, proving partial v4 DDL is rolled back.
	for _, query := range []string{
		`DROP TABLE private_relay_instances`,
		`DROP TRIGGER private_grant_epoch_no_downgrade`,
		`ALTER TABLE access_grants DROP COLUMN provider_credential_ref`,
		`ALTER TABLE access_grants DROP COLUMN visitor_credential_ref`,
		`DROP INDEX private_endpoint_provider`,
		`DROP INDEX private_endpoint_visitor`,
		`DROP TABLE private_experimental_endpoints`,
		`UPDATE private_ledger_schema SET version=3`,
		`CREATE UNIQUE INDEX private_endpoint_provider ON private_services(id)`,
	} {
		if _, err = s.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenLedger(path); err == nil {
		t.Fatal("expected failed migration")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var version, endpointTables, tombstones int
	if err = db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil || version != 3 {
		t.Fatalf("rollback %d %v", version, err)
	}
	if err = db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='private_experimental_endpoints'`).Scan(&endpointTables); err != nil || endpointTables != 0 {
		t.Fatalf("partial endpoint table count=%d error=%v", endpointTables, err)
	}
	if err = db.QueryRow(`SELECT count(*) FROM private_ledger_device_tombstones WHERE device_id='revoked-device'`).Scan(&tombstones); err != nil || tombstones != 1 {
		t.Fatalf("preserved tombstones=%d error=%v", tombstones, err)
	}
	if _, err = db.Exec(`DROP INDEX private_endpoint_provider`); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		s, err = OpenLedger(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.db.QueryRow(`SELECT version FROM private_ledger_schema`).Scan(&version); err != nil || version != 6 {
			t.Fatalf("version %d %v", version, err)
		}
		service, serviceErr := s.Service("service")
		grant, grantErr := s.Grant("grant")
		if serviceErr != nil || grantErr != nil || service.ID != "service" || service.DeviceID != "device" || grant.ID != "grant" || grant.Epoch != 2 || !grant.Revoked || grant.ProviderCredentialRef != "" || grant.VisitorCredentialRef != "" {
			t.Fatalf("preserved service=%+v/%v grant=%+v/%v", service, serviceErr, grant, grantErr)
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLeaseRejectsVisitorTombstoneIndependently(t *testing.T) {
	s, err := OpenLedger(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.RegisterExperimentalEndpoint(ExperimentalEndpoint{Role: EndpointVisitor, DeviceID: "v", ClientID: "c", OwnerID: "o", PrivatePreview: true, Experimental: true}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateService(LedgerService{ID: "s", DeviceID: "p", Name: "n", Target: "t"}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateGrant(testCompleteGrant("g", "s", "c", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`INSERT INTO private_ledger_device_tombstones VALUES('v',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RecordLease("g", "p", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("tombstone lease %v", err)
	}
}

func TestProviderRevocationCascadesAndVisitorIsolation(t *testing.T) {
	s, err := OpenLedger(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, e := range []ExperimentalEndpoint{{Role: EndpointProvider, DeviceID: "p", OwnerID: "o", PrivatePreview: true, Experimental: true}, {Role: EndpointVisitor, DeviceID: "v1", ClientID: "c1", OwnerID: "o", PrivatePreview: true, Experimental: true}, {Role: EndpointVisitor, DeviceID: "v2", ClientID: "c2", OwnerID: "o", PrivatePreview: true, Experimental: true}} {
		if err = s.RegisterExperimentalEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	op := func(k string) LedgerOperation {
		return LedgerOperation{Actor: "a", Interface: "i", Target: k, Key: k, OperationID: k}
	}
	_, err = s.StrictApply("o", op("s"), LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "s", DeviceID: "p", Name: "n", Target: "127.0.0.1:80"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"c1", "c2"} {
		_, err = s.StrictApply("o", op(c), LedgerCommand{Kind: LedgerCreateGrant, ExpectedServiceRevision: 1, Grant: testCompleteGrant(c, "s", c, time.Now().Add(time.Hour))})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = s.RevokeDevice("v1"); err != nil {
		t.Fatal(err)
	}
	g, _ := s.Grant("c2")
	if g.Revoked {
		t.Fatal("unrelated visitor revoked")
	}
	if _, err = s.RecordLease("c2", "p", g.Epoch, time.Second); err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeDevice("p"); err != nil {
		t.Fatal(err)
	}
	g, _ = s.Grant("c2")
	if !g.Revoked || !g.EnforcementPending || g.Epoch != 2 {
		t.Fatalf("provider cascade %+v", g)
	}
	if err = s.RevokeDevice("p"); err != nil {
		t.Fatal(err)
	}
	again, _ := s.Grant("c2")
	if again.Epoch != g.Epoch {
		t.Fatal("repeated revoke advanced epoch")
	}
}

func TestExperimentalRegistryStrictAndDeviceRevocation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db")
	s, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	provider := ExperimentalEndpoint{Role: EndpointProvider, DeviceID: "p", OwnerID: "owner", PrivatePreview: true, Experimental: true}
	visitor := ExperimentalEndpoint{Role: EndpointVisitor, DeviceID: "v", ClientID: "client", OwnerID: "owner", PrivatePreview: true, Experimental: true}
	op := func(key string) LedgerOperation {
		return LedgerOperation{Actor: "a", Interface: "create", Target: key, Key: key, OperationID: key}
	}
	svc := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "s", DeviceID: "p", Name: "name", Target: "127.0.0.1:8080"}}
	if _, err = s.StrictApply("owner", op("missing"), svc); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("unregistered %v", err)
	}
	bad := provider
	bad.PrivatePreview = false
	if err = s.RegisterExperimentalEndpoint(bad); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("capability %v", err)
	}
	if err = s.RegisterExperimentalEndpoint(provider); err != nil {
		t.Fatal(err)
	}
	if err = s.RegisterExperimentalEndpoint(visitor); err != nil {
		t.Fatal(err)
	}
	if _, err = s.StrictApply("other", op("owner"), svc); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("owner %v", err)
	}
	badSvc := svc
	badSvc.Service.Target = "localhost:8080"
	if _, err = s.StrictApply("owner", op("target"), badSvc); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("target %v", err)
	}
	if _, err = s.StrictApply("owner", op("s"), svc); err != nil {
		t.Fatal(err)
	}
	grant := LedgerCommand{Kind: LedgerCreateGrant, ExpectedServiceRevision: 1, Grant: testCompleteGrant("g", "s", "unknown", time.Now().Add(time.Hour))}
	if _, err = s.StrictApply("owner", op("unknown"), grant); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("client %v", err)
	}
	grant.Grant.ClientID = "client"
	missing := grant
	missing.ExpectedServiceRevision = 0
	if _, err = s.StrictApply("owner", op("missing-revision"), missing); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("missing revision %v", err)
	}
	stale := grant
	stale.ExpectedServiceRevision = 2
	if _, err = s.StrictApply("owner", op("stale"), stale); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("stale service revision %v", err)
	}
	if _, err = s.Grant("g"); !errors.Is(err, ErrLedgerNotFound) {
		t.Fatalf("stale grant persisted %v", err)
	}
	if _, err = s.Apply(op("low-stale"), stale); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("low-level CAS %v", err)
	}
	if _, err = s.StrictApply("owner", op("g"), grant); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RecordLease("g", "p", 1, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err = s.StrictApply("other", op("wrong-revoke"), LedgerCommand{Kind: LedgerRevokeGrant, ID: "g", ExpectedRevision: 1}); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("wrong owner revoke %v", err)
	}
	if got, err := s.OwnerGrants("other", "", 50); err != nil || len(got) != 0 {
		t.Fatalf("owner visibility %+v %v", got, err)
	}
	if got, err := s.OwnerGrants("owner", "", 50); err != nil || len(got) != 1 {
		t.Fatalf("owner grants %+v %v", got, err)
	}
	if err = s.RevokeDevice("v"); err != nil {
		t.Fatal(err)
	}
	if replay, err := s.StrictApply("owner", op("g"), grant); err != nil || replay.OperationID != "g" {
		t.Fatalf("replay after revoke %+v %v", replay, err)
	}
	g, err := s.Grant("g")
	if err != nil || !g.Revoked || !g.EnforcementPending {
		t.Fatalf("visitor revoke %+v %v", g, err)
	}
	service, err := s.Service("s")
	if err != nil || service.Revoked {
		t.Fatalf("service %+v %v", service, err)
	}
	if _, err = s.RecordLease("g", "p", 1, time.Second); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("lease %v", err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	visitor.DeviceID = "other"
	if err = s.RegisterExperimentalEndpoint(visitor); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("rebind %v", err)
	}
	visitor.ClientID = "other"
	visitor.DeviceID = "v"
	if err = s.RegisterExperimentalEndpoint(visitor); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("tombstone %v", err)
	}
	if err = s.RevokeDevice("v"); err != nil {
		t.Fatal(err)
	}
	again, _ := s.Grant("g")
	if again.Epoch != g.Epoch {
		t.Fatalf("repeat %+v", again)
	}
	if err = s.RevokeDevice("p"); err != nil {
		t.Fatal(err)
	}
	service, _ = s.Service("s")
	if !service.Revoked {
		t.Fatal("provider did not revoke service")
	}
}
