package persist

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/privateaccess"
)

const (
	privateRevocationProviderDevice = "provider-device"
	privateRevocationVisitorDevice  = "visitor-device"
	privateRevocationOtherDevice    = "other-visitor-device"
)

type privateRevocationServiceState struct {
	DeviceID string
	Revoked  bool
	Revision int64
}

type privateRevocationEndpointState struct {
	Role     string
	DeviceID string
	ClientID string
	Revoked  bool
	Revision int64
}

type privateRevocationGrantState struct {
	ServiceID          string
	ClientID           string
	Revoked            bool
	EnforcementPending bool
	Epoch              int64
	Revision           int64
	RevokedAt          int64
}

type privateRevocationSnapshot struct {
	Services   map[string]privateRevocationServiceState
	Endpoints  map[string]privateRevocationEndpointState
	Grants     map[string]privateRevocationGrantState
	Tombstones map[string]int64
}

func TestRevokeDevicePrivateProviderAndVisitor(t *testing.T) {
	for _, test := range []struct {
		name     string
		deviceID string
		expected func(time.Time) privateRevocationSnapshot
	}{
		{name: "provider", deviceID: privateRevocationProviderDevice, expected: expectedPrivateProviderRevocation},
		{name: "visitor", deviceID: privateRevocationVisitorDevice, expected: expectedPrivateVisitorRevocation},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := newPrivateRevocationStore(t, test.deviceID)
			seedPrivateRevocationLedger(t, store)
			now := time.Date(2026, 12, 3, 13, 30, 0, 123456789, time.UTC)

			device, err := store.RevokeDevice(test.deviceID, now, AuditEntry{SourceIP: "192.0.2.10"})
			if err != nil {
				t.Fatalf("RevokeDevice() error = %v", err)
			}
			assertPrivateRevokedPublicDevice(t, device, now)
			stored := privateRevocationPublicDevice(t, store, test.deviceID)
			if !reflect.DeepEqual(device, stored) {
				t.Fatalf("returned device differs from stored device:\nreturned: %+v\nstored:   %+v", device, stored)
			}
			assertPrivateRevocationSnapshot(t, store.db, test.expected(now))
			assertPrivateRevocationAudit(t, store, 1, "success", 8, now)
		})
	}
}

func TestRevokeDevicePrivateFailureRollsBackEverything(t *testing.T) {
	for _, test := range []struct {
		name      string
		statement string
		wantError string
	}{
		{
			name: "private SQL failure after public writes",
			statement: `CREATE TRIGGER private_revocation_fail_endpoint
				BEFORE UPDATE ON private_experimental_endpoints
				WHEN NEW.device_id = 'provider-device' AND NEW.revoked = 1
				BEGIN SELECT RAISE(ABORT, 'injected private endpoint failure'); END`,
			wantError: "injected private endpoint failure",
		},
		{
			name: "public audit failure after private writes",
			statement: `CREATE TRIGGER private_revocation_fail_audit
				BEFORE INSERT ON audit
				BEGIN SELECT RAISE(ABORT, 'injected public audit failure'); END`,
			wantError: "injected public audit failure",
		},
		{
			name:      "missing private tombstone table",
			statement: `DROP TABLE private_ledger_device_tombstones`,
			wantError: "private_ledger_device_tombstones",
		},
		{
			name:      "dropped schema marker with live grants and endpoints",
			statement: `DROP TABLE private_ledger_schema`,
			wantError: "private ledger schema marker missing or invalid",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := newPrivateRevocationStore(t, privateRevocationProviderDevice)
			seedPrivateRevocationLedger(t, store)
			beforePublic := privateRevocationPublicDevice(t, store, privateRevocationProviderDevice)
			beforePrivate := privateRevocationState(t, store.db)
			if _, err := store.db.Exec(test.statement); err != nil {
				t.Fatalf("inject SQLite failure: %v", err)
			}

			_, err := store.RevokeDevice(privateRevocationProviderDevice,
				time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC), AuditEntry{})
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("RevokeDevice() error = %v, want error containing %q", err, test.wantError)
			}
			afterPublic := privateRevocationPublicDevice(t, store, privateRevocationProviderDevice)
			if !reflect.DeepEqual(afterPublic, beforePublic) {
				t.Fatalf("public device changed after rollback:\nbefore: %+v\nafter:  %+v", beforePublic, afterPublic)
			}
			afterPrivate := privateRevocationState(t, store.db)
			if !reflect.DeepEqual(afterPrivate, beforePrivate) {
				t.Fatalf("private ledger changed after rollback:\nbefore: %+v\nafter:  %+v", beforePrivate, afterPrivate)
			}
			assertPrivateRevocationAuditCount(t, store, 0)
		})
	}
}

func TestRevokeDeviceAlreadyRevokedRepairsPrivateLedger(t *testing.T) {
	store := newPrivateRevocationStore(t, privateRevocationProviderDevice)
	firstNow := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	first, err := store.RevokeDevice(privateRevocationProviderDevice, firstNow, AuditEntry{})
	if err != nil {
		t.Fatalf("initial legacy RevokeDevice() error = %v", err)
	}
	assertPrivateRevokedPublicDevice(t, first, firstNow)
	assertPrivateLedgerSchemaExists(t, store.db, false)

	// Simulate a legacy public revocation followed by creation/restoration of an
	// inconsistent private ledger. A public no-op must still repair every private
	// tombstone, endpoint, service and provider/visitor grant in the same commit.
	seedPrivateRevocationLedger(t, store)
	repairNow := firstNow.Add(time.Hour)
	repaired, err := store.RevokeDevice(privateRevocationProviderDevice, repairNow, AuditEntry{})
	if err != nil {
		t.Fatalf("repairing RevokeDevice() error = %v", err)
	}
	if !reflect.DeepEqual(repaired, first) {
		t.Fatalf("public no-op advanced or changed device:\nfirst:    %+v\nrepaired: %+v", first, repaired)
	}
	assertPrivateRevocationSnapshot(t, store.db, expectedPrivateProviderRevocation(repairNow))
	assertPrivateRevocationAudit(t, store, 2, "noop", first.DesiredRevision, repairNow)

	// A further repeat must not advance either public or private revisions/epochs,
	// and must preserve the original private tombstone and grant revocation times.
	repeatNow := repairNow.Add(time.Hour)
	repeated, err := store.RevokeDevice(privateRevocationProviderDevice, repeatNow, AuditEntry{})
	if err != nil {
		t.Fatalf("repeated RevokeDevice() error = %v", err)
	}
	if !reflect.DeepEqual(repeated, first) {
		t.Fatalf("repeated public no-op changed device:\nfirst:    %+v\nrepeated: %+v", first, repeated)
	}
	assertPrivateRevocationSnapshot(t, store.db, expectedPrivateProviderRevocation(repairNow))
	assertPrivateRevocationAudit(t, store, 3, "noop", first.DesiredRevision, repeatNow)
}

func TestRevokeDeviceWithoutPrivateSchemaCompatibility(t *testing.T) {
	store := newPrivateRevocationStore(t, "legacy-device")
	firstNow := time.Date(2026, 12, 3, 16, 0, 0, 0, time.UTC)
	first, err := store.RevokeDevice("legacy-device", firstNow, AuditEntry{})
	if err != nil {
		t.Fatalf("RevokeDevice() without private schema error = %v", err)
	}
	assertPrivateRevokedPublicDevice(t, first, firstNow)
	assertPrivateRevocationAudit(t, store, 1, "success", 8, firstNow)
	assertPrivateLedgerSchemaExists(t, store.db, false)

	secondNow := firstNow.Add(time.Hour)
	second, err := store.RevokeDevice("legacy-device", secondNow, AuditEntry{})
	if err != nil {
		t.Fatalf("repeated RevokeDevice() without private schema error = %v", err)
	}
	if !reflect.DeepEqual(second, first) {
		t.Fatalf("legacy no-op changed device:\nfirst:  %+v\nsecond: %+v", first, second)
	}
	assertPrivateRevocationAudit(t, store, 2, "noop", 8, secondNow)
	assertPrivateLedgerSchemaExists(t, store.db, false)
}

func newPrivateRevocationStore(t *testing.T, deviceID string) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "revocation.sqlite"))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})

	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = byte(i + 1)
	}
	if _, err := store.db.Exec(`INSERT INTO enrollments (enrollment_id, secret_hash, expires_at)
		VALUES (?, ?, ?)`, "enrollment-"+deviceID, hash,
		time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()); err != nil {
		t.Fatalf("insert enrollment: %v", err)
	}
	if _, err := store.db.Exec(`INSERT INTO devices (
		device_id, enrollment_id, name, platform, arch, created_at,
		control_token_hash, data_token_hash, data_token_nonce, data_token_ciphertext,
		status, start_disabled, revocation_epoch, desired_revision, observed_revision,
		last_error, local_cleanup, data_plane_state, control_revoked, external_access
	) VALUES (?, ?, ?, 'linux', 'amd64', ?, ?, ?, ?, ?,
		'ready', 0, 3, 7, 7, '', 'confirmed', 'running', 0, 'enabled')`,
		deviceID, "enrollment-"+deviceID, "device-"+deviceID,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano(),
		hash, hash, []byte{1, 2, 3}, []byte{4, 5, 6}); err != nil {
		t.Fatalf("insert device: %v", err)
	}
	if _, err := store.db.Exec(`INSERT INTO relay_allocations (
		relay_instance_id, device_id, allocation_index, bind_port, vhost_http_port,
		remote_port_start, remote_port_end, desired_state, engine_state
	) VALUES (?, ?, 0, 37000, 37001, 37100, 37109, 'desired_running', 'running')`,
		"relay-"+deviceID, deviceID); err != nil {
		t.Fatalf("insert relay allocation: %v", err)
	}
	return store
}

func seedPrivateRevocationLedger(t *testing.T, store *Store) {
	t.Helper()
	ledger, err := privateaccess.OpenLedgerDB(store.db)
	if err != nil {
		t.Fatalf("OpenLedgerDB() error = %v", err)
	}
	for _, endpoint := range []privateaccess.ExperimentalEndpoint{
		{Role: privateaccess.EndpointProvider, DeviceID: privateRevocationProviderDevice, OwnerID: "owner", PrivatePreview: true, Experimental: true},
		{Role: privateaccess.EndpointVisitor, DeviceID: privateRevocationVisitorDevice, ClientID: "client-target", OwnerID: "owner", PrivatePreview: true, Experimental: true},
		{Role: privateaccess.EndpointVisitor, DeviceID: privateRevocationOtherDevice, ClientID: "client-other", OwnerID: "owner", PrivatePreview: true, Experimental: true},
	} {
		if err := ledger.RegisterExperimentalEndpoint(endpoint); err != nil {
			t.Fatalf("RegisterExperimentalEndpoint(%s/%s) error = %v", endpoint.Role, endpoint.DeviceID, err)
		}
	}
	operation := func(key string) privateaccess.LedgerOperation {
		return privateaccess.LedgerOperation{Actor: "test", Interface: "seed", Target: key, Key: key, OperationID: key}
	}
	if _, err := ledger.StrictApply("owner", operation("service"), privateaccess.LedgerCommand{
		Kind: privateaccess.LedgerCreateService,
		Service: privateaccess.LedgerService{
			ID: "service", DeviceID: privateRevocationProviderDevice, Name: "service", Target: "127.0.0.1:37110",
		},
	}); err != nil {
		t.Fatalf("create private service: %v", err)
	}
	for _, grant := range []privateaccess.LedgerGrant{
		{ID: "grant-target", ServiceID: "service", ClientID: "client-target", SecretRef: "vault:target", ExpiresAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)},
		{ID: "grant-other", ServiceID: "service", ClientID: "client-other", SecretRef: "vault:other", ExpiresAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		if _, err := ledger.StrictApply("owner", operation(grant.ID), privateaccess.LedgerCommand{
			Kind: privateaccess.LedgerCreateGrant, ExpectedServiceRevision: 1, Grant: grant,
		}); err != nil {
			t.Fatalf("create private grant %s: %v", grant.ID, err)
		}
	}
}

func privateRevocationPublicDevice(t *testing.T, store *Store, deviceID string) Device {
	t.Helper()
	devices, err := store.LoadDevices()
	if err != nil {
		t.Fatalf("LoadDevices() error = %v", err)
	}
	if len(devices) != 1 || devices[0].DeviceID != deviceID {
		t.Fatalf("LoadDevices() = %+v, want only %q", devices, deviceID)
	}
	return devices[0]
}

func assertPrivateRevokedPublicDevice(t *testing.T, device Device, now time.Time) {
	t.Helper()
	if device.Status != "revoked" || !device.StartDisabled || !device.ControlRevoked ||
		device.RevocationEpoch != 4 || device.DesiredRevision != 8 || device.ObservedRevision != 7 ||
		device.DataPlaneState != "stop_pending" || device.LocalCleanup != "unconfirmed" ||
		device.Relay.DesiredState != "desired_stopped" || device.Relay.EngineState != "running" ||
		!device.RevokedAt.Equal(now.UTC()) {
		t.Fatalf("revoked public device has wrong state: %+v", device)
	}
	if device.ControlTokenHash != ([32]byte{}) || device.DataTokenHash != ([32]byte{}) ||
		len(device.DataTokenNonce) != 0 || len(device.DataTokenCiphertext) != 0 {
		t.Fatalf("revoked public device retained reusable credentials: %+v", device)
	}
}

func assertPrivateRevocationAudit(t *testing.T, store *Store, count int, result string, revision uint64, now time.Time) {
	t.Helper()
	assertPrivateRevocationAuditCount(t, store, count)
	entries, err := store.ListAudit(1)
	if err != nil {
		t.Fatalf("ListAudit() error = %v", err)
	}
	entry := entries[0]
	if entry.Action != "device_revoke" || entry.ObjectType != "device" ||
		entry.ObjectID != entry.DeviceID || entry.Result != result || entry.Revision != revision ||
		entry.ErrorCode != "" || !entry.CreatedAt.Equal(now.UTC()) {
		t.Fatalf("latest audit = %+v, want result=%q revision=%d now=%s", entry, result, revision, now)
	}
}

func assertPrivateRevocationAuditCount(t *testing.T, store *Store, want int) {
	t.Helper()
	var got int
	if err := store.db.QueryRow(`SELECT count(*) FROM audit`).Scan(&got); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if got != want {
		t.Fatalf("audit count = %d, want %d", got, want)
	}
}

func assertPrivateLedgerSchemaExists(t *testing.T, db *sql.DB, want bool) {
	t.Helper()
	var got bool
	if err := db.QueryRow(`SELECT EXISTS(
		SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'private_ledger_schema'
	)`).Scan(&got); err != nil {
		t.Fatalf("check private ledger schema: %v", err)
	}
	if got != want {
		t.Fatalf("private ledger schema exists = %v, want %v", got, want)
	}
}

func privateRevocationState(t *testing.T, db *sql.DB) privateRevocationSnapshot {
	t.Helper()
	state := privateRevocationSnapshot{
		Services:   make(map[string]privateRevocationServiceState),
		Endpoints:  make(map[string]privateRevocationEndpointState),
		Grants:     make(map[string]privateRevocationGrantState),
		Tombstones: make(map[string]int64),
	}

	rows, err := db.Query(`SELECT id, device_id, revoked, revision FROM private_services`)
	if err != nil {
		t.Fatalf("read private services: %v", err)
	}
	for rows.Next() {
		var id string
		var value privateRevocationServiceState
		if err := rows.Scan(&id, &value.DeviceID, &value.Revoked, &value.Revision); err != nil {
			rows.Close()
			t.Fatalf("scan private service: %v", err)
		}
		state.Services[id] = value
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("iterate private services: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close private services: %v", err)
	}

	rows, err = db.Query(`SELECT role, device_id, client_id, revoked, revision FROM private_experimental_endpoints`)
	if err != nil {
		t.Fatalf("read private endpoints: %v", err)
	}
	for rows.Next() {
		var value privateRevocationEndpointState
		if err := rows.Scan(&value.Role, &value.DeviceID, &value.ClientID, &value.Revoked, &value.Revision); err != nil {
			rows.Close()
			t.Fatalf("scan private endpoint: %v", err)
		}
		state.Endpoints[value.Role+"/"+value.DeviceID] = value
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("iterate private endpoints: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close private endpoints: %v", err)
	}

	rows, err = db.Query(`SELECT id, service_id, client_id, revoked, enforcement_pending, epoch, revision, revoked_at FROM access_grants`)
	if err != nil {
		t.Fatalf("read private grants: %v", err)
	}
	for rows.Next() {
		var id string
		var value privateRevocationGrantState
		if err := rows.Scan(&id, &value.ServiceID, &value.ClientID, &value.Revoked,
			&value.EnforcementPending, &value.Epoch, &value.Revision, &value.RevokedAt); err != nil {
			rows.Close()
			t.Fatalf("scan private grant: %v", err)
		}
		state.Grants[id] = value
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("iterate private grants: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close private grants: %v", err)
	}

	var tombstoneTable bool
	if err := db.QueryRow(`SELECT EXISTS(
		SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'private_ledger_device_tombstones'
	)`).Scan(&tombstoneTable); err != nil {
		t.Fatalf("check private tombstone table: %v", err)
	}
	if tombstoneTable {
		rows, err = db.Query(`SELECT device_id, revoked_at FROM private_ledger_device_tombstones`)
		if err != nil {
			t.Fatalf("read private tombstones: %v", err)
		}
		for rows.Next() {
			var id string
			var revokedAt int64
			if err := rows.Scan(&id, &revokedAt); err != nil {
				rows.Close()
				t.Fatalf("scan private tombstone: %v", err)
			}
			state.Tombstones[id] = revokedAt
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatalf("iterate private tombstones: %v", err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close private tombstones: %v", err)
		}
	}
	return state
}

func assertPrivateRevocationSnapshot(t *testing.T, db *sql.DB, want privateRevocationSnapshot) {
	t.Helper()
	got := privateRevocationState(t, db)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("private ledger state mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func expectedPrivateProviderRevocation(now time.Time) privateRevocationSnapshot {
	revokedAt := now.UTC().UnixNano()
	return privateRevocationSnapshot{
		Services: map[string]privateRevocationServiceState{
			"service": {DeviceID: privateRevocationProviderDevice, Revoked: true, Revision: 2},
		},
		Endpoints: map[string]privateRevocationEndpointState{
			"provider/" + privateRevocationProviderDevice: {Role: "provider", DeviceID: privateRevocationProviderDevice, Revoked: true, Revision: 2},
			"visitor/" + privateRevocationVisitorDevice:   {Role: "visitor", DeviceID: privateRevocationVisitorDevice, ClientID: "client-target", Revoked: false, Revision: 1},
			"visitor/" + privateRevocationOtherDevice:     {Role: "visitor", DeviceID: privateRevocationOtherDevice, ClientID: "client-other", Revoked: false, Revision: 1},
		},
		Grants: map[string]privateRevocationGrantState{
			"grant-target": {ServiceID: "service", ClientID: "client-target", Revoked: true, EnforcementPending: true, Epoch: 2, Revision: 2, RevokedAt: revokedAt},
			"grant-other":  {ServiceID: "service", ClientID: "client-other", Revoked: true, EnforcementPending: true, Epoch: 2, Revision: 2, RevokedAt: revokedAt},
		},
		Tombstones: map[string]int64{privateRevocationProviderDevice: revokedAt},
	}
}

func expectedPrivateVisitorRevocation(now time.Time) privateRevocationSnapshot {
	revokedAt := now.UTC().UnixNano()
	return privateRevocationSnapshot{
		Services: map[string]privateRevocationServiceState{
			"service": {DeviceID: privateRevocationProviderDevice, Revoked: false, Revision: 1},
		},
		Endpoints: map[string]privateRevocationEndpointState{
			"provider/" + privateRevocationProviderDevice: {Role: "provider", DeviceID: privateRevocationProviderDevice, Revoked: false, Revision: 1},
			"visitor/" + privateRevocationVisitorDevice:   {Role: "visitor", DeviceID: privateRevocationVisitorDevice, ClientID: "client-target", Revoked: true, Revision: 2},
			"visitor/" + privateRevocationOtherDevice:     {Role: "visitor", DeviceID: privateRevocationOtherDevice, ClientID: "client-other", Revoked: false, Revision: 1},
		},
		Grants: map[string]privateRevocationGrantState{
			"grant-target": {ServiceID: "service", ClientID: "client-target", Revoked: true, EnforcementPending: true, Epoch: 2, Revision: 2, RevokedAt: revokedAt},
			"grant-other":  {ServiceID: "service", ClientID: "client-other", Revoked: false, EnforcementPending: false, Epoch: 1, Revision: 1, RevokedAt: 0},
		},
		Tombstones: map[string]int64{privateRevocationVisitorDevice: revokedAt},
	}
}
