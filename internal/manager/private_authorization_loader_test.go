package manager

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/privateaccess"
)

const (
	authorizationAdmission = iota
	authorizationPlugin
	authorizationProvider
	authorizationVisitor
	authorizationGrant
	authorizationSecretRoles
)

var authorizationRoleNames = [authorizationSecretRoles]string{"admission", "plugin", "provider", "visitor", "grant"}

type authorizationLoaderFixture struct {
	store   *privateStore
	dbPath  string
	now     time.Time
	expires time.Time
	refs    [authorizationSecretRoles]string
}

func newAuthorizationLoaderFixture(t *testing.T) *authorizationLoaderFixture {
	t.Helper()
	dir := t.TempDir()
	now := time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)
	store, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	f := &authorizationLoaderFixture{store: store, dbPath: filepath.Join(dir, "manager.db"), now: now, expires: now.Add(time.Hour)}
	for i := range f.refs {
		ref, err := store.vault.Generate()
		if err != nil {
			t.Fatal(err)
		}
		f.refs[i] = ref
	}
	for _, endpoint := range []privateaccess.ExperimentalEndpoint{
		{Role: privateaccess.EndpointProvider, DeviceID: "provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true},
		{Role: privateaccess.EndpointVisitor, DeviceID: "visitor-device", ClientID: "client", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true},
	} {
		if err := store.ledger.RegisterExperimentalEndpoint(endpoint); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.ledger.CreateService(privateaccess.LedgerService{ID: "service", DeviceID: "provider", Name: "service", Target: "127.0.0.1:8080"}); err != nil {
		t.Fatal(err)
	}
	if err := store.ledger.CreateGrant(privateaccess.LedgerGrant{ID: "grant", ServiceID: "service", ClientID: "client", SecretRef: f.refs[authorizationGrant], ProviderCredentialRef: f.refs[authorizationProvider], VisitorCredentialRef: f.refs[authorizationVisitor], ExpiresAt: f.expires}); err != nil {
		t.Fatal(err)
	}
	if err := store.ledger.CreatePrivateRelayInstance(privateAdmin, privateaccess.PrivateRelayInstance{InstanceID: "instance", DeviceID: "provider", AdmissionCredentialRef: f.refs[authorizationAdmission], PluginCredentialRef: f.refs[authorizationPlugin], BindPort: 37051}); err != nil {
		t.Fatal(err)
	}
	// The three counters are independent durable values, not aliases of each other.
	for _, query := range []string{
		`UPDATE access_grants SET epoch=3 WHERE id='grant'`,
		`UPDATE private_relay_instances SET generation=7,revocation_epoch=8 WHERE instance_id='instance'`,
	} {
		if _, err := store.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *authorizationLoaderFixture) poison(t *testing.T) {
	t.Helper()
	for _, query := range []string{
		`PRAGMA ignore_check_constraints=ON`,
		`DROP TRIGGER IF EXISTS private_grant_epoch_no_downgrade`,
		`DROP TRIGGER IF EXISTS private_instance_generation_no_downgrade`,
		`DROP TRIGGER IF EXISTS private_instance_epoch_no_downgrade`,
		`DROP TRIGGER IF EXISTS private_instance_revoked_permanent`,
		`DROP TRIGGER IF EXISTS private_instance_credentials_insert`,
		`DROP TRIGGER IF EXISTS private_instance_credentials_update`,
	} {
		if _, err := f.store.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *authorizationLoaderFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.store.db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func requireAuthorizationUnavailable(t *testing.T, snapshot privateaccess.AuthorizationSnapshot, err error) {
	t.Helper()
	if err != privateaccess.ErrAuthorizationUnavailable {
		t.Fatalf("error=%v (%T), want exact sentinel", err, err)
	}
	if snapshot != (privateaccess.AuthorizationSnapshot{}) {
		t.Fatalf("failure returned nonzero snapshot: %#v", snapshot)
	}
}

func authorizationSecretValue(t *testing.T, store *privateStore, ref string) string {
	t.Helper()
	secret, err := store.vault.Resolve(ref)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	return hex.EncodeToString(secret)
}

func TestPrivateAuthorizationLoaderCurrentSnapshot(t *testing.T) {
	f := newAuthorizationLoaderFixture(t)
	var calls []string
	var buffers [][]byte
	resolve := func(ref string) ([]byte, error) {
		calls = append(calls, ref)
		secret, err := f.store.vault.Resolve(ref)
		buffers = append(buffers, secret)
		return secret, err
	}
	snapshot, err := f.store.authorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	wantCalls := []string{f.refs[authorizationAdmission], f.refs[authorizationPlugin], f.refs[authorizationProvider], f.refs[authorizationVisitor], f.refs[authorizationGrant]}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("Resolve calls=%q, want %q", calls, wantCalls)
	}
	for i, secret := range buffers {
		if len(secret) != 32 || !bytes.Equal(secret, make([]byte, 32)) {
			t.Errorf("temporary secret %d was not cleared: len=%d", i, len(secret))
		}
	}
	if snapshot.OwnerID != privateAdmin || snapshot.ServiceID != "service" || snapshot.InstanceGeneration != 7 || snapshot.InstanceRevocationEpoch != 8 {
		t.Fatalf("snapshot durable identity=%+v", snapshot)
	}
	if snapshot.Policy.Purpose != privateaccess.PrivatePurpose || snapshot.Policy.InstanceID != "instance" || snapshot.Policy.DeviceID != "provider" || snapshot.Policy.ClientID != "client" || snapshot.Policy.GrantID != "grant" || snapshot.Policy.Epoch != 3 || !snapshot.Policy.ExpiresAt.Equal(f.expires) || snapshot.Policy.Revoked {
		t.Fatalf("snapshot policy=%+v", snapshot.Policy)
	}
	if snapshot.Binding != (privateaccess.Binding{GrantID: "grant", ClientID: "client", DeviceID: "provider", Epoch: 3, TargetIP: "127.0.0.1", TargetPort: 8080}) {
		t.Fatalf("snapshot binding=%+v", snapshot.Binding)
	}
	secrets := map[string]struct {
		got  privateaccess.PrivateSecret
		role int
	}{
		"provider": {snapshot.Policy.ProviderCredential, authorizationProvider},
		"visitor":  {snapshot.Policy.VisitorCredential, authorizationVisitor},
		"grant":    {snapshot.Policy.GrantSecret, authorizationGrant},
		"plugin":   {snapshot.PluginCredential, authorizationPlugin},
	}
	for name, item := range secrets {
		if item.got.Ref != f.refs[item.role] || item.got.Value != authorizationSecretValue(t, f.store, f.refs[item.role]) {
			t.Errorf("%s credential does not match its durable ref/value", name)
		}
	}

	// A second operation observes a newer complete record, not the first snapshot.
	f.exec(t, `UPDATE access_grants SET epoch=4,expires_at=? WHERE id='grant'`, f.now.Add(2*time.Hour).UnixNano())
	f.exec(t, `UPDATE private_relay_instances SET generation=8,revocation_epoch=9 WHERE instance_id='instance'`)
	f.exec(t, `UPDATE private_services SET target='[2001:db8::1]:8443' WHERE id='service'`)
	latest, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if latest.Policy.Epoch != 4 || latest.Binding.Epoch != 4 || latest.InstanceGeneration != 8 || latest.InstanceRevocationEpoch != 9 || latest.Binding.TargetIP != "2001:db8::1" || latest.Binding.TargetPort != 8443 || !latest.Policy.ExpiresAt.Equal(f.now.Add(2*time.Hour)) {
		t.Fatalf("loader returned stale or mixed snapshot: %+v", latest)
	}
}

func duplicateAuthorizationRows(t *testing.T, f *authorizationLoaderFixture, table string) {
	t.Helper()
	f.poison(t)
	switch table {
	case "grant":
		f.exec(t, `DROP TABLE access_grants`)
		f.exec(t, `CREATE TABLE access_grants(id TEXT,service_id TEXT,client_id TEXT,secret_ref TEXT,expires_at INTEGER,epoch INTEGER,revision INTEGER,revoked INTEGER,enforcement_pending INTEGER,revoked_at INTEGER,provider_credential_ref TEXT,visitor_credential_ref TEXT)`)
		for i := 0; i < 2; i++ {
			f.exec(t, `INSERT INTO access_grants VALUES('grant','service','client',?,?,3,1,0,0,0,?,?)`, f.refs[authorizationGrant], f.expires.UnixNano(), f.refs[authorizationProvider], f.refs[authorizationVisitor])
		}
	case "service":
		f.exec(t, `DROP TABLE private_services`)
		f.exec(t, `CREATE TABLE private_services(id TEXT,device_id TEXT,name TEXT,target TEXT,revision INTEGER,revoked INTEGER)`)
		f.exec(t, `INSERT INTO private_services VALUES('service','provider','service','127.0.0.1:8080',1,0),('service','provider','service','127.0.0.1:8080',1,0)`)
	case "provider":
		f.exec(t, `DROP INDEX private_endpoint_provider`)
		f.exec(t, `INSERT INTO private_experimental_endpoints VALUES('provider','provider','unexpected',?,1,1,0,1)`, privateAdmin)
	case "visitor":
		f.exec(t, `DROP INDEX private_endpoint_visitor`)
		f.exec(t, `INSERT INTO private_experimental_endpoints VALUES('visitor','other-device','client',?,1,1,0,1)`, privateAdmin)
	case "instance":
		f.exec(t, `DROP TABLE private_relay_instances`)
		f.exec(t, `CREATE TABLE private_relay_instances(instance_id TEXT,device_id TEXT,purpose TEXT,admission_credential_ref TEXT,plugin_credential_ref TEXT,bind_port INTEGER,generation INTEGER,revocation_epoch INTEGER,revoked INTEGER,revoked_at INTEGER)`)
		for i := 0; i < 2; i++ {
			f.exec(t, `INSERT INTO private_relay_instances VALUES('instance','provider','private-access',?,?,37051,7,8,0,0)`, f.refs[authorizationAdmission], f.refs[authorizationPlugin])
		}
	default:
		t.Fatalf("unknown duplicate table %q", table)
	}
}

func TestPrivateAuthorizationLoaderRejectsDamagedSchema(t *testing.T) {
	for _, mode := range []string{"schema5", "schema7", "schema real", "schema text", "schema duplicate", "schema missing", "missing grant column", "missing service column", "missing endpoint column", "missing instance column", "missing tombstone table", "duplicate grant", "duplicate service", "duplicate provider", "duplicate visitor", "duplicate instance"} {
		t.Run(mode, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			switch mode {
			case "schema5":
				f.exec(t, `UPDATE private_ledger_schema SET version=5`)
			case "schema7":
				f.exec(t, `UPDATE private_ledger_schema SET version=7`)
			case "schema real":
				f.exec(t, `DROP TABLE private_ledger_schema`)
				f.exec(t, `CREATE TABLE private_ledger_schema(version REAL)`)
				f.exec(t, `INSERT INTO private_ledger_schema VALUES(6.0)`)
			case "schema text":
				f.exec(t, `DROP TABLE private_ledger_schema`)
				f.exec(t, `CREATE TABLE private_ledger_schema(version TEXT)`)
				f.exec(t, `INSERT INTO private_ledger_schema VALUES('6')`)
			case "schema duplicate":
				f.exec(t, `INSERT INTO private_ledger_schema VALUES(6)`)
			case "schema missing":
				f.exec(t, `DELETE FROM private_ledger_schema`)
			case "missing grant column":
				f.exec(t, `ALTER TABLE access_grants DROP COLUMN revoked_at`)
			case "missing service column":
				f.exec(t, `ALTER TABLE private_services DROP COLUMN target`)
			case "missing endpoint column":
				f.exec(t, `ALTER TABLE private_experimental_endpoints DROP COLUMN owner_id`)
			case "missing instance column":
				f.exec(t, `DROP INDEX private_instance_plugin_credential`)
				f.poison(t)
				f.exec(t, `ALTER TABLE private_relay_instances DROP COLUMN plugin_credential_ref`)
			case "missing tombstone table":
				f.exec(t, `DROP TABLE private_ledger_device_tombstones`)
			default:
				duplicateAuthorizationRows(t, f, strings.TrimPrefix(mode, "duplicate "))
			}
			snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			requireAuthorizationUnavailable(t, snapshot, err)
		})
	}
}

func TestPrivateAuthorizationLoaderRejectsInvalidGrantState(t *testing.T) {
	cases := map[string]string{
		"revoked":                `UPDATE access_grants SET revoked=1,enforcement_pending=1,revoked_at=1 WHERE id='grant'`,
		"revoked real":           `UPDATE access_grants SET revoked=0.5 WHERE id='grant'`,
		"revoked two":            `UPDATE access_grants SET revoked=2 WHERE id='grant'`,
		"pending":                `UPDATE access_grants SET enforcement_pending=1 WHERE id='grant'`,
		"pending real":           `UPDATE access_grants SET enforcement_pending=0.5 WHERE id='grant'`,
		"revoked_at nonzero":     `UPDATE access_grants SET revoked_at=1 WHERE id='grant'`,
		"revoked_at real":        `UPDATE access_grants SET revoked_at=0.5 WHERE id='grant'`,
		"expires real":           `UPDATE access_grants SET expires_at=1.5 WHERE id='grant'`,
		"epoch zero":             `UPDATE access_grants SET epoch=0 WHERE id='grant'`,
		"epoch negative":         `UPDATE access_grants SET epoch=-1 WHERE id='grant'`,
		"epoch real":             `UPDATE access_grants SET epoch=3.5 WHERE id='grant'`,
		"epoch exhausted":        `UPDATE access_grants SET epoch=9223372036854775807 WHERE id='grant'`,
		"revision zero":          `UPDATE access_grants SET revision=0 WHERE id='grant'`,
		"revision negative":      `UPDATE access_grants SET revision=-1 WHERE id='grant'`,
		"revision real":          `UPDATE access_grants SET revision=1.5 WHERE id='grant'`,
		"revision exhausted":     `UPDATE access_grants SET revision=9223372036854775807 WHERE id='grant'`,
		"empty grant ref":        `UPDATE access_grants SET secret_ref='' WHERE id='grant'`,
		"empty provider ref":     `UPDATE access_grants SET provider_credential_ref='' WHERE id='grant'`,
		"empty visitor ref":      `UPDATE access_grants SET visitor_credential_ref='' WHERE id='grant'`,
		"empty client identity":  `UPDATE access_grants SET client_id='' WHERE id='grant'`,
		"empty service identity": `UPDATE access_grants SET service_id='' WHERE id='grant'`,
	}
	for name, query := range cases {
		t.Run(name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.poison(t)
			f.exec(t, query)
			snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			requireAuthorizationUnavailable(t, snapshot, err)
		})
	}
}

func TestPrivateAuthorizationLoaderRejectsInvalidServiceAndEndpointState(t *testing.T) {
	for _, test := range []struct{ name, query string }{
		{"service revoked", `UPDATE private_services SET revoked=1 WHERE id='service'`},
		{"service revoked real", `UPDATE private_services SET revoked=0.5 WHERE id='service'`},
		{"service revision zero", `UPDATE private_services SET revision=0 WHERE id='service'`},
		{"service revision real", `UPDATE private_services SET revision=1.5 WHERE id='service'`},
		{"service revision exhausted", `UPDATE private_services SET revision=9223372036854775807 WHERE id='service'`},
		{"service empty device", `UPDATE private_services SET device_id='' WHERE id='service'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.exec(t, test.query)
			snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			requireAuthorizationUnavailable(t, snapshot, err)
		})
	}
	for _, role := range []string{"provider", "visitor"} {
		where := fmt.Sprintf(`WHERE role='%s'`, role)
		for _, test := range []struct{ name, query string }{
			{"preview false", `UPDATE private_experimental_endpoints SET private_preview=0 ` + where},
			{"preview real", `UPDATE private_experimental_endpoints SET private_preview=1.5 ` + where},
			{"experimental false", `UPDATE private_experimental_endpoints SET experimental=0 ` + where},
			{"experimental real", `UPDATE private_experimental_endpoints SET experimental=1.5 ` + where},
			{"revoked", `UPDATE private_experimental_endpoints SET revoked=1 ` + where},
			{"revoked real", `UPDATE private_experimental_endpoints SET revoked=0.5 ` + where},
			{"revision zero", `UPDATE private_experimental_endpoints SET revision=0 ` + where},
			{"revision real", `UPDATE private_experimental_endpoints SET revision=1.5 ` + where},
			{"revision exhausted", `UPDATE private_experimental_endpoints SET revision=9223372036854775807 ` + where},
			{"empty owner", `UPDATE private_experimental_endpoints SET owner_id='' ` + where},
		} {
			t.Run(role+"/"+test.name, func(t *testing.T) {
				f := newAuthorizationLoaderFixture(t)
				f.exec(t, test.query)
				snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
				requireAuthorizationUnavailable(t, snapshot, err)
			})
		}
	}
}

func TestPrivateAuthorizationLoaderRejectsInvalidInstanceState(t *testing.T) {
	cases := map[string]string{
		"wrong purpose":        `UPDATE private_relay_instances SET purpose='public' WHERE instance_id='instance'`,
		"empty device":         `UPDATE private_relay_instances SET device_id='' WHERE instance_id='instance'`,
		"bind zero":            `UPDATE private_relay_instances SET bind_port=0 WHERE instance_id='instance'`,
		"bind overflow":        `UPDATE private_relay_instances SET bind_port=65536 WHERE instance_id='instance'`,
		"bind real":            `UPDATE private_relay_instances SET bind_port=37051.5 WHERE instance_id='instance'`,
		"generation zero":      `UPDATE private_relay_instances SET generation=0 WHERE instance_id='instance'`,
		"generation real":      `UPDATE private_relay_instances SET generation=7.5 WHERE instance_id='instance'`,
		"generation exhausted": `UPDATE private_relay_instances SET generation=9223372036854775807 WHERE instance_id='instance'`,
		"epoch zero":           `UPDATE private_relay_instances SET revocation_epoch=0 WHERE instance_id='instance'`,
		"epoch real":           `UPDATE private_relay_instances SET revocation_epoch=8.5 WHERE instance_id='instance'`,
		"epoch exhausted":      `UPDATE private_relay_instances SET revocation_epoch=9223372036854775807 WHERE instance_id='instance'`,
		"revoked":              `UPDATE private_relay_instances SET revoked=1,revoked_at=1 WHERE instance_id='instance'`,
		"revoked real":         `UPDATE private_relay_instances SET revoked=0.5 WHERE instance_id='instance'`,
		"revoked_at nonzero":   `UPDATE private_relay_instances SET revoked_at=1 WHERE instance_id='instance'`,
		"revoked_at real":      `UPDATE private_relay_instances SET revoked_at=0.5 WHERE instance_id='instance'`,
		"empty admission ref":  `UPDATE private_relay_instances SET admission_credential_ref='' WHERE instance_id='instance'`,
		"empty plugin ref":     `UPDATE private_relay_instances SET plugin_credential_ref='' WHERE instance_id='instance'`,
	}
	for name, query := range cases {
		t.Run(name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.poison(t)
			f.exec(t, query)
			snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			requireAuthorizationUnavailable(t, snapshot, err)
		})
	}
}

func TestPrivateAuthorizationLoaderRejectsBrokenAssociations(t *testing.T) {
	for _, test := range []struct {
		name, instanceID, grantID, query string
	}{
		{"unknown instance", "missing", "grant", ""},
		{"unknown grant", "instance", "missing", ""},
		{"empty instance", "", "grant", ""},
		{"empty grant", "instance", "", ""},
		{"grant service mismatch", "instance", "grant", `UPDATE access_grants SET service_id='missing' WHERE id='grant'`},
		{"service provider mismatch", "instance", "grant", `UPDATE private_services SET device_id='missing' WHERE id='service'`},
		{"grant visitor mismatch", "instance", "grant", `UPDATE access_grants SET client_id='missing' WHERE id='grant'`},
		{"instance provider mismatch", "instance", "grant", `UPDATE private_relay_instances SET device_id='visitor-device' WHERE instance_id='instance'`},
		{"provider client immutable", "instance", "grant", `UPDATE private_experimental_endpoints SET client_id='unexpected' WHERE role='provider'`},
		{"visitor client immutable", "instance", "grant", `UPDATE private_experimental_endpoints SET client_id='other' WHERE role='visitor'`},
		{"visitor device empty", "instance", "grant", `UPDATE private_experimental_endpoints SET device_id='' WHERE role='visitor'`},
		{"owner mismatch", "instance", "grant", `UPDATE private_experimental_endpoints SET owner_id='other-owner' WHERE role='visitor'`},
		{"provider tombstone", "instance", "grant", `INSERT INTO private_ledger_device_tombstones VALUES('provider',1)`},
		{"visitor tombstone", "instance", "grant", `INSERT INTO private_ledger_device_tombstones VALUES('visitor-device',1)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			if test.query != "" {
				f.exec(t, test.query)
			}
			snapshot, err := f.store.authorizationLoader()(t.Context(), test.instanceID, test.grantID, f.now)
			requireAuthorizationUnavailable(t, snapshot, err)
		})
	}
}

func TestPrivateAuthorizationLoaderExpiryBoundary(t *testing.T) {
	for _, test := range []struct {
		name string
		at   time.Time
		ok   bool
	}{
		{"before", time.Date(2026, 12, 4, 2, 59, 59, 999999999, time.UTC), true},
		{"equal", time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC), false},
		{"after", time.Date(2026, 12, 4, 3, 0, 0, 1, time.UTC), false},
		{"far after UnixNano range", time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), false},
		{"zero", time.Time{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", test.at)
			if test.ok {
				if err != nil || snapshot.Policy.Epoch != 3 {
					t.Fatalf("valid expiry boundary rejected: %+v, %v", snapshot, err)
				}
			} else {
				requireAuthorizationUnavailable(t, snapshot, err)
			}
		})
	}
}

func TestPrivateAuthorizationLoaderTargetRules(t *testing.T) {
	for _, test := range []struct {
		name, target, ip string
		port             int
		ok               bool
	}{
		{"loopback IPv4", "127.0.0.1:8080", "127.0.0.1", 8080, true},
		{"loopback IPv6", "[::1]:8080", "::1", 8080, true},
		{"global IPv4", "192.168.1.100:65535", "192.168.1.100", 65535, true},
		{"global IPv6", "[2001:db8::1]:8443", "2001:db8::1", 8443, true},
		{"unspecified IPv4", "0.0.0.0:8080", "", 0, false},
		{"unspecified IPv6", "[::]:8080", "", 0, false},
		{"multicast IPv4", "224.0.0.1:8080", "", 0, false},
		{"multicast IPv6", "[ff02::1]:8080", "", 0, false},
		{"link local IPv4", "169.254.1.1:8080", "", 0, false},
		{"link local IPv6", "[fe80::1]:8080", "", 0, false},
		{"zone", "[fe80::1%eth0]:8080", "", 0, false},
		{"hostname", "localhost:8080", "", 0, false},
		{"port zero", "127.0.0.1:0", "", 0, false},
		{"port overflow", "127.0.0.1:65536", "", 0, false},
		{"port text", "127.0.0.1:http", "", 0, false},
		{"unbracketed IPv6", "::1:8080", "", 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.exec(t, `UPDATE private_services SET target=? WHERE id='service'`, test.target)
			snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			if !test.ok {
				requireAuthorizationUnavailable(t, snapshot, err)
				return
			}
			if err != nil || snapshot.Binding.TargetIP != test.ip || snapshot.Binding.TargetPort != test.port {
				t.Fatalf("target binding=%+v error=%v, want %s:%d", snapshot.Binding, err, test.ip, test.port)
			}
		})
	}
}

func TestPrivateAuthorizationLoaderVaultFailures(t *testing.T) {
	for role := 0; role < authorizationSecretRoles; role++ {
		t.Run("missing/"+authorizationRoleNames[role], func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			if err := f.store.vault.Delete(f.refs[role]); err != nil {
				t.Fatal(err)
			}
			snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			requireAuthorizationUnavailable(t, snapshot, err)
		})
		t.Run("resolver error/"+authorizationRoleNames[role], func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			calls := 0
			resolve := func(ref string) ([]byte, error) {
				if calls == role {
					calls++
					return nil, errors.New("sensitive resolver detail " + ref)
				}
				calls++
				return f.store.vault.Resolve(ref)
			}
			snapshot, err := f.store.authorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
			requireAuthorizationUnavailable(t, snapshot, err)
			if strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), "vault:") {
				t.Fatalf("resolver detail leaked: %v", err)
			}
			latest, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			if err != nil || latest.Policy.Epoch != 3 {
				t.Fatalf("resolver failure leaked its transaction: %+v, %v", latest, err)
			}
		})
		for _, size := range []int{0, 31, 33} {
			t.Run(fmt.Sprintf("length %d/%s", size, authorizationRoleNames[role]), func(t *testing.T) {
				f := newAuthorizationLoaderFixture(t)
				calls := 0
				var injected []byte
				resolve := func(ref string) ([]byte, error) {
					if calls == role {
						calls++
						injected = make([]byte, size)
						return injected, nil
					}
					calls++
					return f.store.vault.Resolve(ref)
				}
				snapshot, err := f.store.authorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
				requireAuthorizationUnavailable(t, snapshot, err)
				if !bytes.Equal(injected, make([]byte, size)) {
					t.Fatal("bad-length temporary buffer was not cleared")
				}
			})
		}
	}
}

func authorizationReferenceColumn(role int) (table, column string) {
	switch role {
	case authorizationAdmission:
		return "private_relay_instances", "admission_credential_ref"
	case authorizationPlugin:
		return "private_relay_instances", "plugin_credential_ref"
	case authorizationProvider:
		return "access_grants", "provider_credential_ref"
	case authorizationVisitor:
		return "access_grants", "visitor_credential_ref"
	case authorizationGrant:
		return "access_grants", "secret_ref"
	default:
		panic("invalid authorization role")
	}
}

func TestPrivateAuthorizationLoaderRejectsEveryDuplicateReferencePair(t *testing.T) {
	for left := 0; left < authorizationSecretRoles; left++ {
		for right := left + 1; right < authorizationSecretRoles; right++ {
			t.Run(authorizationRoleNames[left]+"/"+authorizationRoleNames[right], func(t *testing.T) {
				f := newAuthorizationLoaderFixture(t)
				f.poison(t)
				table, column := authorizationReferenceColumn(right)
				where := "instance_id='instance'"
				if table == "access_grants" {
					where = "id='grant'"
				}
				f.exec(t, `UPDATE `+table+` SET `+column+`=? WHERE `+where, f.refs[left])
				snapshot, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
				requireAuthorizationUnavailable(t, snapshot, err)
			})
		}
	}
}

func TestPrivateAuthorizationLoaderRejectsEveryDuplicateDecodedValuePair(t *testing.T) {
	for left := 0; left < authorizationSecretRoles; left++ {
		for right := left + 1; right < authorizationSecretRoles; right++ {
			t.Run(authorizationRoleNames[left]+"/"+authorizationRoleNames[right], func(t *testing.T) {
				f := newAuthorizationLoaderFixture(t)
				calls := 0
				resolve := func(ref string) ([]byte, error) {
					role := calls
					calls++
					if role == right {
						return f.store.vault.Resolve(f.refs[left])
					}
					return f.store.vault.Resolve(ref)
				}
				snapshot, err := f.store.authorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
				requireAuthorizationUnavailable(t, snapshot, err)
			})
		}
	}
}

func TestPrivateAuthorizationSecretSetRejectsUppercaseAlias(t *testing.T) {
	refs := [authorizationSecretRoles]string{
		"vault:0000000000000000000000000000000000000000000000000000000000000000",
		"vault:1111111111111111111111111111111111111111111111111111111111111111",
		"vault:2222222222222222222222222222222222222222222222222222222222222222",
		"vault:3333333333333333333333333333333333333333333333333333333333333333",
		"vault:4444444444444444444444444444444444444444444444444444444444444444",
	}
	values := [authorizationSecretRoles][]byte{}
	for i := range values {
		values[i] = bytes.Repeat([]byte{byte(i + 1)}, 32)
	}
	lower := hex.EncodeToString(values[0])
	upper, err := hex.DecodeString(strings.ToUpper(lower))
	if err != nil {
		t.Fatal(err)
	}
	values[authorizationSecretRoles-1] = upper
	defer clear(upper)
	if validAuthorizationSecretSet(refs, values) {
		t.Fatal("uppercase hex alias of the same decoded 32-byte value was accepted")
	}
}

func TestPrivateAuthorizationLoaderCommitFailureAndInputFailures(t *testing.T) {
	t.Run("commit canceled", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		resolve := func(ref string) ([]byte, error) {
			secret, err := f.store.vault.Resolve(ref)
			calls++
			if calls == authorizationSecretRoles {
				cancel()
			}
			return secret, err
		}
		snapshot, err := f.store.authorizationLoader(resolve)(ctx, "instance", "grant", f.now)
		requireAuthorizationUnavailable(t, snapshot, err)
		// A failed COMMIT/rollback must release the only manager DB connection.
		latest, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
		if err != nil || latest.Policy.Epoch != 3 {
			t.Fatalf("connection leaked after commit failure: %+v, %v", latest, err)
		}
	})
	t.Run("canceled before begin", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		snapshot, err := f.store.authorizationLoader()(ctx, "instance", "grant", f.now)
		requireAuthorizationUnavailable(t, snapshot, err)
	})
	t.Run("nil context", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		snapshot, err := f.store.authorizationLoader()(nil, "instance", "grant", f.now)
		requireAuthorizationUnavailable(t, snapshot, err)
	})
	t.Run("nil resolver", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		snapshot, err := f.store.authorizationLoader(nil)(t.Context(), "instance", "grant", f.now)
		requireAuthorizationUnavailable(t, snapshot, err)
	})
	t.Run("multiple resolvers", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		resolve := f.store.vault.Resolve
		snapshot, err := f.store.authorizationLoader(resolve, resolve)(t.Context(), "instance", "grant", f.now)
		requireAuthorizationUnavailable(t, snapshot, err)
	})
}

func TestPrivateAuthorizationLoaderReadTransactionVaultBarrier(t *testing.T) {
	f := newAuthorizationLoaderFixture(t)
	writer, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = writer.Close() })
	entered := make(chan struct{})
	updated := make(chan struct{})
	release := make(chan struct{})
	writerDone := make(chan error, 1)
	calls := 0
	resolve := func(ref string) ([]byte, error) {
		secret, err := f.store.vault.Resolve(ref)
		calls++
		if calls == authorizationSecretRoles {
			close(entered)
			<-release
		}
		return secret, err
	}
	type result struct {
		snapshot privateaccess.AuthorizationSnapshot
		err      error
	}
	loaded := make(chan result, 1)
	go func() {
		snapshot, err := f.store.authorizationLoader(resolve)(context.Background(), "instance", "grant", f.now)
		loaded <- result{snapshot, err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("loader did not reach Vault barrier")
	}
	go func() {
		conn, err := writer.Conn(context.Background())
		if err != nil {
			writerDone <- err
			return
		}
		defer conn.Close()
		if _, err = conn.ExecContext(context.Background(), `PRAGMA busy_timeout=5000`); err != nil {
			writerDone <- err
			return
		}
		if _, err = conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
			writerDone <- err
			return
		}
		if _, err = conn.ExecContext(context.Background(), `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=4,revision=2,revoked_at=? WHERE id='grant'`, f.now.UnixNano()); err != nil {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
			writerDone <- err
			return
		}
		close(updated)
		_, err = conn.ExecContext(context.Background(), `COMMIT`)
		writerDone <- err
	}()
	select {
	case <-updated:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent writer did not update alongside the read transaction")
	}
	close(release)
	var old result
	select {
	case old = <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("loader deadlocked with concurrent writer")
	}
	if old.err != nil || old.snapshot.Policy.Epoch != 3 || old.snapshot.Policy.Revoked || old.snapshot.InstanceGeneration != 7 || old.snapshot.InstanceRevocationEpoch != 8 {
		t.Fatalf("read transaction returned mixed snapshot: %+v, %v", old.snapshot, old.err)
	}
	select {
	case err := <-writerDone:
		if err != nil {
			t.Fatalf("concurrent writer commit: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reader transaction was not released")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	snapshot, err := f.store.authorizationLoader()(ctx, "instance", "grant", f.now)
	requireAuthorizationUnavailable(t, snapshot, err)
}
