package manager

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/privateaccess"
	"yunqiao/internal/syncmodel"
)

func requirePrivateLeaseAuthorizationUnavailable(t *testing.T, loaded privateLeaseAuthorization, err error) {
	t.Helper()
	if err != privateaccess.ErrAuthorizationUnavailable {
		t.Fatalf("error=%v (%T), want exact sentinel", err, err)
	}
	if !reflect.DeepEqual(loaded, privateLeaseAuthorization{}) {
		t.Fatalf("failure returned nonzero lease authorization: %#v", loaded)
	}
}

func expectedPrivateLeaseBinding() syncmodel.PrivateBinding {
	return syncmodel.PrivateBinding{
		OwnerID: privateAdmin, ServiceID: "service", ServiceRevision: 1,
		InstanceID: "instance", InstanceGeneration: 7, InstanceRevocationEpoch: 8,
		GrantID: "grant", DeviceID: "provider", ClientID: "client",
		VisitorDeviceID: "visitor-device", GrantEpoch: 3,
		TargetIP: "127.0.0.1", TargetPort: 8080,
	}
}

func TestPrivateLeaseAuthorizationContractAndRedaction(t *testing.T) {
	var _ func(context.Context, string, string, time.Time) (privateLeaseAuthorization, error) = (&privateStore{}).leaseAuthorizationLoader()
	typeOf := reflect.TypeOf(privateLeaseAuthorization{})
	if typeOf.NumField() != 2 || typeOf.Field(0).Name != "Snapshot" || typeOf.Field(1).Name != "Binding" ||
		typeOf.Field(0).Type != reflect.TypeOf(privateaccess.AuthorizationSnapshot{}) ||
		typeOf.Field(1).Type != reflect.TypeOf(syncmodel.PrivateBinding{}) {
		t.Fatalf("unexpected privateLeaseAuthorization shape: %v", typeOf)
	}

	f := newAuthorizationLoaderFixture(t)
	loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(encoded), `{"redacted":true}`; got != want {
		t.Fatalf("JSON=%s, want %s", got, want)
	}
	outputs := map[string]string{
		"String": loaded.String(), "GoString": loaded.GoString(),
		"value": fmt.Sprintf("%v", loaded), "plus": fmt.Sprintf("%+v", loaded),
		"go": fmt.Sprintf("%#v", loaded), "json": string(encoded),
	}
	sensitive := []string{
		privateAdmin, "service", "instance", "grant", "provider", "client", "visitor-device",
		"127.0.0.1", "8080", loaded.Snapshot.PluginCredential.Ref, loaded.Snapshot.PluginCredential.Value,
		loaded.Snapshot.Policy.ProviderCredential.Ref, loaded.Snapshot.Policy.ProviderCredential.Value,
		loaded.Snapshot.Policy.VisitorCredential.Ref, loaded.Snapshot.Policy.VisitorCredential.Value,
		loaded.Snapshot.Policy.GrantSecret.Ref, loaded.Snapshot.Policy.GrantSecret.Value,
	}
	for kind, output := range outputs {
		for _, marker := range sensitive {
			if marker != "" && strings.Contains(output, marker) {
				t.Errorf("%s leaked %q: %s", kind, marker, output)
			}
		}
	}
}

func TestPrivateLeaseAuthorizationLoaderCompleteBindingAndSecrets(t *testing.T) {
	f := newAuthorizationLoaderFixture(t)
	var calls []string
	var buffers [][]byte
	resolve := func(ref string) ([]byte, error) {
		calls = append(calls, ref)
		secret, err := f.store.vault.Resolve(ref)
		buffers = append(buffers, secret)
		return secret, err
	}
	loaded, err := f.store.leaseAuthorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	wantCalls := []string{
		f.refs[authorizationAdmission], f.refs[authorizationPlugin], f.refs[authorizationProvider],
		f.refs[authorizationVisitor], f.refs[authorizationGrant],
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("Resolve calls=%q, want %q", calls, wantCalls)
	}
	for i, secret := range buffers {
		if len(secret) != 32 || !bytes.Equal(secret, make([]byte, 32)) {
			t.Errorf("temporary secret %d was not cleared: len=%d", i, len(secret))
		}
	}
	if want := expectedPrivateLeaseBinding(); loaded.Binding != want {
		t.Fatalf("complete binding:\n got: %#v\nwant: %#v", loaded.Binding, want)
	}
	if loaded.Binding.VisitorDeviceID == loaded.Binding.ClientID {
		t.Fatal("visitor device was incorrectly derived from logical ClientID")
	}
	if err := loaded.Binding.Validate(); err != nil {
		t.Fatalf("loader produced invalid private wire binding: %v", err)
	}
	legacy, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Snapshot, legacy) {
		t.Fatalf("new loader changed the legacy seven-field snapshot:\n got: %#v\nwant: %#v", loaded.Snapshot, legacy)
	}
	secrets := map[string]struct {
		got  privateaccess.PrivateSecret
		role int
	}{
		"provider": {loaded.Snapshot.Policy.ProviderCredential, authorizationProvider},
		"visitor":  {loaded.Snapshot.Policy.VisitorCredential, authorizationVisitor},
		"grant":    {loaded.Snapshot.Policy.GrantSecret, authorizationGrant},
		"plugin":   {loaded.Snapshot.PluginCredential, authorizationPlugin},
	}
	for name, item := range secrets {
		if item.got.Ref != f.refs[item.role] || item.got.Value != authorizationSecretValue(t, f.store, f.refs[item.role]) {
			t.Errorf("%s credential does not match its durable ref/value", name)
		}
	}
}

func TestPrivateLeaseAuthorizationLoaderFreshCompleteSnapshot(t *testing.T) {
	f := newAuthorizationLoaderFixture(t)
	before, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE private_services SET revision=11,target='[2001:db8::1]:8443' WHERE id='service'`)
	f.exec(t, `UPDATE private_experimental_endpoints SET device_id='visitor-device-after',revision=2 WHERE role='visitor' AND client_id='client'`)
	f.exec(t, `UPDATE access_grants SET epoch=4,revision=2,expires_at=? WHERE id='grant'`, f.now.Add(2*time.Hour).UnixNano())
	f.exec(t, `UPDATE private_relay_instances SET generation=8,revocation_epoch=9 WHERE instance_id='instance'`)
	after, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	want := expectedPrivateLeaseBinding()
	want.ServiceRevision = 11
	want.VisitorDeviceID = "visitor-device-after"
	want.GrantEpoch = 4
	want.InstanceGeneration = 8
	want.InstanceRevocationEpoch = 9
	want.TargetIP = "2001:db8::1"
	want.TargetPort = 8443
	if after.Binding != want || after.Binding == before.Binding {
		t.Fatalf("fresh complete binding:\n before: %#v\n   got: %#v\n  want: %#v", before.Binding, after.Binding, want)
	}
	legacy, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after.Snapshot, legacy) || after.Snapshot.Policy.Epoch != 4 ||
		after.Snapshot.InstanceGeneration != 8 || after.Snapshot.InstanceRevocationEpoch != 9 ||
		!after.Snapshot.Policy.ExpiresAt.Equal(f.now.Add(2*time.Hour)) {
		t.Fatalf("fresh snapshot is stale or inconsistent: %#v", after)
	}
}

func TestPrivateLeaseAuthorizationLoaderRejectsDamagedSchemaAndRows(t *testing.T) {
	for _, mode := range []string{
		"schema5", "schema7", "schema real", "schema text", "schema duplicate", "schema missing",
		"missing grant column", "missing service column", "missing endpoint column", "missing instance column",
		"missing tombstone table", "duplicate grant", "duplicate service", "duplicate provider", "duplicate visitor", "duplicate instance",
	} {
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
			loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
			requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
		})
	}
}

func TestPrivateLeaseAuthorizationLoaderRejectsStaleRevokedAndExhaustedState(t *testing.T) {
	for _, test := range []struct {
		name  string
		query string
	}{
		{"grant revoked", `UPDATE access_grants SET revoked=1,enforcement_pending=1,revoked_at=1 WHERE id='grant'`},
		{"grant pending", `UPDATE access_grants SET enforcement_pending=1 WHERE id='grant'`},
		{"service revoked", `UPDATE private_services SET revoked=1 WHERE id='service'`},
		{"provider revoked", `UPDATE private_experimental_endpoints SET revoked=1 WHERE role='provider'`},
		{"visitor revoked", `UPDATE private_experimental_endpoints SET revoked=1 WHERE role='visitor'`},
		{"instance revoked", `UPDATE private_relay_instances SET revoked=1,revoked_at=1 WHERE instance_id='instance'`},
		{"grant epoch MaxInt64", `UPDATE access_grants SET epoch=9223372036854775807 WHERE id='grant'`},
		{"grant revision MaxInt64", `UPDATE access_grants SET revision=9223372036854775807 WHERE id='grant'`},
		{"service revision MaxInt64", `UPDATE private_services SET revision=9223372036854775807 WHERE id='service'`},
		{"provider revision MaxInt64", `UPDATE private_experimental_endpoints SET revision=9223372036854775807 WHERE role='provider'`},
		{"visitor revision MaxInt64", `UPDATE private_experimental_endpoints SET revision=9223372036854775807 WHERE role='visitor'`},
		{"generation MaxInt64", `UPDATE private_relay_instances SET generation=9223372036854775807 WHERE instance_id='instance'`},
		{"revocation epoch MaxInt64", `UPDATE private_relay_instances SET revocation_epoch=9223372036854775807 WHERE instance_id='instance'`},
		{"provider tombstone", `INSERT INTO private_ledger_device_tombstones VALUES('provider',1)`},
		{"visitor tombstone", `INSERT INTO private_ledger_device_tombstones VALUES('visitor-device',1)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.poison(t)
			f.exec(t, test.query)
			loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
			requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
		})
	}
	for _, test := range []struct {
		name  string
		after time.Duration
	}{{"expiry equal", 0}, {"expiry after", time.Nanosecond}} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.expires.Add(test.after))
			requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
		})
	}
}

func TestPrivateLeaseAuthorizationLoaderRejectsBrokenBindingAssociations(t *testing.T) {
	for _, test := range []struct{ name, query string }{
		{"grant service mismatch", `UPDATE access_grants SET service_id='missing' WHERE id='grant'`},
		{"service provider mismatch", `UPDATE private_services SET device_id='missing' WHERE id='service'`},
		{"grant visitor mismatch", `UPDATE access_grants SET client_id='missing' WHERE id='grant'`},
		{"instance provider mismatch", `UPDATE private_relay_instances SET device_id='visitor-device' WHERE instance_id='instance'`},
		{"provider client immutable", `UPDATE private_experimental_endpoints SET client_id='unexpected' WHERE role='provider'`},
		{"visitor client immutable", `UPDATE private_experimental_endpoints SET client_id='other' WHERE role='visitor'`},
		{"visitor device empty", `UPDATE private_experimental_endpoints SET device_id='' WHERE role='visitor'`},
		{"owner mismatch", `UPDATE private_experimental_endpoints SET owner_id='other-owner' WHERE role='visitor'`},
		{"wire owner syntax", `UPDATE private_experimental_endpoints SET owner_id='owner with space'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.exec(t, test.query)
			loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
			requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
		})
	}
}

func TestPrivateLeaseAuthorizationLoaderStrictWireTargets(t *testing.T) {
	for _, test := range []struct {
		name, target, legacyIP string
		legacyOK               bool
	}{
		{"mapped IPv4", "[::ffff:192.0.2.1]:8080", "::ffff:192.0.2.1", true},
		{"mapped hexadecimal", "[::ffff:c000:201]:8080", "::ffff:192.0.2.1", true},
		{"link local IPv4", "169.254.1.1:8080", "", false},
		{"link local IPv6", "[fe80::1]:8080", "", false},
		{"noncanonical IPv6", "[2001:0db8:0:0:0:0:0:1]:8080", "2001:db8::1", true},
		{"uppercase IPv6", "[2001:DB8::1]:8080", "2001:db8::1", true},
		{"zone", "[fe80::1%eth0]:8080", "", false},
		{"unspecified", "[::]:8080", "", false},
		{"multicast", "[ff02::1]:8080", "", false},
		{"hostname", "localhost:8080", "", false},
		{"port zero", "127.0.0.1:0", "", false},
		{"port overflow", "127.0.0.1:65536", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.exec(t, `UPDATE private_services SET target=? WHERE id='service'`, test.target)
			loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
			requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
			legacy, legacyErr := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			if test.legacyOK {
				if legacyErr != nil || legacy.Binding.TargetIP != test.legacyIP {
					t.Fatalf("legacy target semantics changed: %#v, %v", legacy, legacyErr)
				}
			} else {
				requireAuthorizationUnavailable(t, legacy, legacyErr)
			}
		})
	}
	for _, target := range []string{"192.0.2.1:8080", "127.0.0.1:8080", "[2001:db8::1]:8080", "[::1]:8080", "[fd00::1]:8080"} {
		t.Run("accept/"+target, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			f.exec(t, `UPDATE private_services SET target=? WHERE id='service'`, target)
			loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
			if err != nil {
				t.Fatalf("canonical wire target rejected: %v", err)
			}
			if loaded.Binding.TargetPort != 8080 {
				t.Fatalf("target port=%d, want 8080", loaded.Binding.TargetPort)
			}
		})
	}
}

func TestPrivateLeaseAuthorizationLoaderRejectsEveryDuplicateSecretPair(t *testing.T) {
	for left := 0; left < authorizationSecretRoles; left++ {
		for right := left + 1; right < authorizationSecretRoles; right++ {
			t.Run("ref/"+authorizationRoleNames[left]+"/"+authorizationRoleNames[right], func(t *testing.T) {
				f := newAuthorizationLoaderFixture(t)
				f.poison(t)
				table, column := authorizationReferenceColumn(right)
				where := "instance_id='instance'"
				if table == "access_grants" {
					where = "id='grant'"
				}
				f.exec(t, `UPDATE `+table+` SET `+column+`=? WHERE `+where, f.refs[left])
				loaded, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
				requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
			})
			t.Run("value/"+authorizationRoleNames[left]+"/"+authorizationRoleNames[right], func(t *testing.T) {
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
				loaded, err := f.store.leaseAuthorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
				requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
			})
		}
	}
}

func TestPrivateLeaseAuthorizationLoaderSecretResolutionFailures(t *testing.T) {
	for role := 0; role < authorizationSecretRoles; role++ {
		t.Run("resolver error/"+authorizationRoleNames[role], func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			calls := 0
			resolve := func(ref string) ([]byte, error) {
				if calls == role {
					calls++
					return nil, errors.New("sensitive lease resolver detail " + ref)
				}
				calls++
				return f.store.vault.Resolve(ref)
			}
			loaded, err := f.store.leaseAuthorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
			requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
			if strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), "vault:") {
				t.Fatalf("resolver detail leaked: %v", err)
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
				loaded, err := f.store.leaseAuthorizationLoader(resolve)(t.Context(), "instance", "grant", f.now)
				requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
				if !bytes.Equal(injected, make([]byte, size)) {
					t.Fatal("bad-length temporary buffer was not cleared")
				}
			})
		}
	}
}

func TestPrivateLeaseAuthorizationLoaderCommitAndInputFailures(t *testing.T) {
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
		loaded, err := f.store.leaseAuthorizationLoader(resolve)(ctx, "instance", "grant", f.now)
		requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
		latest, err := f.store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", f.now)
		if err != nil || latest.Binding.GrantEpoch != 3 {
			t.Fatalf("connection leaked after commit failure: %#v, %v", latest, err)
		}
	})
	t.Run("canceled before begin", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		loaded, err := f.store.leaseAuthorizationLoader()(ctx, "instance", "grant", f.now)
		requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
	})
	t.Run("nil context", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		loaded, err := f.store.leaseAuthorizationLoader()(nil, "instance", "grant", f.now)
		requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
	})
	t.Run("nil resolver", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		loaded, err := f.store.leaseAuthorizationLoader(nil)(t.Context(), "instance", "grant", f.now)
		requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
	})
	t.Run("multiple resolvers", func(t *testing.T) {
		f := newAuthorizationLoaderFixture(t)
		resolve := f.store.vault.Resolve
		loaded, err := f.store.leaseAuthorizationLoader(resolve, resolve)(t.Context(), "instance", "grant", f.now)
		requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
	})
	t.Run("nil store", func(t *testing.T) {
		var store *privateStore
		loaded, err := store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", time.Now())
		requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
	})
	t.Run("nil db", func(t *testing.T) {
		store := &privateStore{}
		loaded, err := store.leaseAuthorizationLoader()(t.Context(), "instance", "grant", time.Now())
		requirePrivateLeaseAuthorizationUnavailable(t, loaded, err)
	})
}

func TestPrivateLeaseAuthorizationLoaderReadTransactionVaultBarrier(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		name := "complete binding update"
		if revoke {
			name = "concurrent revoke"
		}
		t.Run(name, func(t *testing.T) {
			f := newAuthorizationLoaderFixture(t)
			legacyBefore, err := f.store.authorizationLoader()(t.Context(), "instance", "grant", f.now)
			if err != nil {
				t.Fatal(err)
			}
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
				loaded privateLeaseAuthorization
				err    error
			}
			loaded := make(chan result, 1)
			go func() {
				value, err := f.store.leaseAuthorizationLoader(resolve)(context.Background(), "instance", "grant", f.now)
				loaded <- result{value, err}
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("loader did not reach fifth-resolver barrier")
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
				statements := []string{
					`UPDATE private_services SET revision=2 WHERE id='service'`,
					`UPDATE private_experimental_endpoints SET device_id='visitor-device-after-barrier',revision=2 WHERE role='visitor'`,
					`UPDATE private_relay_instances SET generation=8,revocation_epoch=9 WHERE instance_id='instance'`,
				}
				if revoke {
					statements = append(statements, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=4,revision=2,revoked_at=1 WHERE id='grant'`)
				} else {
					statements = append(statements, `UPDATE access_grants SET epoch=4,revision=2 WHERE id='grant'`)
				}
				for _, statement := range statements {
					if _, err = conn.ExecContext(context.Background(), statement); err != nil {
						_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
						writerDone <- err
						return
					}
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
			if old.err != nil || old.loaded.Binding != expectedPrivateLeaseBinding() || !reflect.DeepEqual(old.loaded.Snapshot, legacyBefore) {
				t.Fatalf("read transaction returned mixed old snapshot/binding: %#v, %v", old.loaded, old.err)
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
			latest, err := f.store.leaseAuthorizationLoader()(ctx, "instance", "grant", f.now)
			legacyAfter, legacyErr := f.store.authorizationLoader()(ctx, "instance", "grant", f.now)
			if revoke {
				requirePrivateLeaseAuthorizationUnavailable(t, latest, err)
				requireAuthorizationUnavailable(t, legacyAfter, legacyErr)
				return
			}
			if err != nil || legacyErr != nil {
				t.Fatalf("latest load failed: lease=%v legacy=%v", err, legacyErr)
			}
			want := expectedPrivateLeaseBinding()
			want.ServiceRevision = 2
			want.VisitorDeviceID = "visitor-device-after-barrier"
			want.GrantEpoch = 4
			want.InstanceGeneration = 8
			want.InstanceRevocationEpoch = 9
			if latest.Binding != want || !reflect.DeepEqual(latest.Snapshot, legacyAfter) {
				t.Fatalf("latest snapshot/binding is stale or mixed:\n got: %#v\nwant binding: %#v", latest, want)
			}
		})
	}
}

func TestPrivateLeaseAuthorizationMaxInt64IsNotSilentlyTruncated(t *testing.T) {
	// Durable counters at MaxInt64 are exhausted and rejected above. The wire
	// type itself deliberately accepts that value; no loader conversion may
	// truncate, alias, or compare otherwise independent counters.
	binding := expectedPrivateLeaseBinding()
	binding.ServiceRevision = uint64(math.MaxInt64)
	binding.InstanceGeneration = uint64(math.MaxInt64)
	binding.InstanceRevocationEpoch = uint64(math.MaxInt64)
	binding.GrantEpoch = uint64(math.MaxInt64)
	if err := binding.Validate(); err != nil {
		t.Fatalf("wire MaxInt64 boundary changed: %v", err)
	}
}
