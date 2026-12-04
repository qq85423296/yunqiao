package manager

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/privateaccess"
)

func generatePrivateTestCredentials(t *testing.T, store *privateStore) []string {
	t.Helper()
	refs := make([]string, 3)
	for i := range refs {
		ref, err := store.vault.Generate()
		if err != nil {
			t.Fatal(err)
		}
		refs[i] = ref
	}
	return refs
}

func privateTestGrantWithCredentials(t *testing.T, store *privateStore, id, serviceID, clientID string, expiresAt time.Time) privateaccess.LedgerGrant {
	t.Helper()
	refs := generatePrivateTestCredentials(t, store)
	return privateaccess.LedgerGrant{ID: id, ServiceID: serviceID, ClientID: clientID, SecretRef: refs[0], ProviderCredentialRef: refs[1], VisitorCredentialRef: refs[2], ExpiresAt: expiresAt}
}

func TestPrivateStoreExclusiveLockAndCrashOrphanReconcile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manager.db")
	now := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	store, err := openPrivateStore(path, dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := store.vault.Generate()
	if err != nil {
		t.Fatal(err)
	}
	orphanName, ok := privateVaultName(orphan)
	if !ok {
		t.Fatal("invalid generated reference")
	}
	pendingName := ".pending-" + strings.Repeat("a", 64)
	if err := os.WriteFile(filepath.Join(store.vaultPath, pendingName), make([]byte, 12), 0600); err != nil {
		t.Fatal(err)
	}
	// A real second process must fail while this process holds the store lock.
	if code := runPrivateOrphanHelper(t, dir, "lock"); code != 41 {
		t.Fatalf("second process exit=%d, want lock refusal 41", code)
	}
	if _, err := os.Lstat(filepath.Join(store.vaultPath, orphanName)); err != nil {
		t.Fatalf("failed lock attempt changed an orphan: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("idempotent close: %v", err)
	}

	// Exit without Close to simulate a crash after vault publication but before
	// the ledger mutation. The OS releases the lock; the next open must reconcile.
	if code := runPrivateOrphanHelper(t, dir, "crash"); code != 23 {
		t.Fatalf("crash helper exit=%d, want deliberate exit 23", code)
	}
	rawRef, err := os.ReadFile(filepath.Join(dir, "orphan.ref"))
	if err != nil {
		t.Fatal(err)
	}
	orphanName, ok = privateVaultName(string(rawRef))
	if !ok {
		t.Fatal("crash helper wrote an invalid reference")
	}
	reopened, err := openPrivateStore(path, dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for _, name := range []string{orphanName, pendingName} {
		if _, err := os.Lstat(filepath.Join(reopened.vaultPath, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("crash orphan %q was not reconciled: %v", name, err)
		}
	}
}

func runPrivateOrphanHelper(t *testing.T, dir, mode string) int {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestOrphanCrashHelperProcess$")
	command.Env = append(os.Environ(), "PRIVATE_ORPHAN_HELPER=1", "PRIVATE_ORPHAN_DIR="+dir, "PRIVATE_ORPHAN_MODE="+mode)
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	err := command.Run()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("run helper: %v", err)
	}
	if exit.ExitCode() != 23 && exit.ExitCode() != 41 {
		t.Fatalf("unexpected helper failure: exit=%d output=%s", exit.ExitCode(), output.String())
	}
	return exit.ExitCode()
}

func TestOrphanCrashHelperProcess(_ *testing.T) {
	if os.Getenv("PRIVATE_ORPHAN_HELPER") != "1" {
		return
	}
	dir := os.Getenv("PRIVATE_ORPHAN_DIR")
	now := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	store, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir, func() time.Time { return now })
	if err != nil {
		if os.Getenv("PRIVATE_ORPHAN_MODE") == "lock" && strings.Contains(err.Error(), "private manager store is already active") {
			os.Exit(41)
		}
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if os.Getenv("PRIVATE_ORPHAN_MODE") == "lock" {
		_ = store.Close()
		os.Exit(0)
	}
	ref, err := store.vault.Generate()
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "orphan.ref"), []byte(ref), 0600)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(store.vaultPath, ".pending-"+strings.Repeat("b", 64)), make([]byte, 12), 0600)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Deliberately bypass cleanup, including the testing framework's defers.
	os.Exit(23)
}

func TestPrivateStorePreservesReferencedAndDamagedCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manager.db")
	now := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	store, err := openPrivateStore(path, dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ledger.CreateService(privateaccess.LedgerService{ID: "s", DeviceID: "d", Name: "n", Target: "127.0.0.1:8080"}); err != nil {
		t.Fatal(err)
	}
	grant := privateTestGrantWithCredentials(t, store, "g", "s", "c", now.Add(time.Hour))
	ref := grant.SecretRef
	if err := store.ledger.CreateGrant(grant); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = openPrivateStore(path, dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	for _, referenced := range []string{grant.SecretRef, grant.ProviderCredentialRef, grant.VisitorCredentialRef} {
		secret, err := store.vault.Resolve(referenced)
		if err != nil || len(secret) != 32 {
			t.Fatalf("referenced credential did not survive reconciliation: len=%d err=%v", len(secret), err)
		}
		clear(secret)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	name, _ := privateVaultName(ref)
	filename := filepath.Join(dir, "private-vault", name)
	if err := os.Chmod(filename, 0640); err != nil {
		t.Fatal(err)
	}
	failed, err := openPrivateStore(path, dir, clock)
	if err == nil || failed != nil {
		if failed != nil {
			_ = failed.Close()
		}
		t.Fatal("damaged referenced credential was accepted")
	}
	info, statErr := os.Lstat(filename)
	if statErr != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("damaged credential was removed or rewritten: info=%v err=%v", info, statErr)
	}
}

func TestPrivateGrantRandomReferenceRecovery(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	store, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, endpoint := range []privateaccess.ExperimentalEndpoint{
		{Role: privateaccess.EndpointProvider, DeviceID: "provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true},
		{Role: privateaccess.EndpointVisitor, DeviceID: "visitor", ClientID: "client", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true},
	} {
		if err := store.ledger.RegisterExperimentalEndpoint(endpoint); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.ledger.CreateService(privateaccess.LedgerService{ID: "s", DeviceID: "provider", Name: "n", Target: "127.0.0.1:8080"}); err != nil {
		t.Fatal(err)
	}
	op := privateaccess.LedgerOperation{Actor: privateAdmin, Interface: "POST /api/v1/access-grants", Target: "/api/v1/access-grants", Key: "race", OperationID: "race"}
	firstRefs := generatePrivateTestCredentials(t, store)
	command := privateaccess.LedgerCommand{Kind: privateaccess.LedgerCreateGrant, ID: "request-digest-one", ExpectedServiceRevision: 1, Grant: privateaccess.LedgerGrant{ID: "pg_recovery", ServiceID: "s", ClientID: "client", SecretRef: firstRefs[0], ProviderCredentialRef: firstRefs[1], VisitorCredentialRef: firstRefs[2], ExpiresAt: now.Add(time.Hour)}}
	render := renderPrivateMutation(http.MethodPost, true, now)
	first, firstResponse, err := store.applyPrivateCommand(op, command, now, firstRefs, render)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a request that generated three random refs before the first
	// request committed, then observed ErrLedgerConflict from the digest.
	secondRefs := generatePrivateTestCredentials(t, store)
	secondCommand := command
	secondCommand.Grant.SecretRef = secondRefs[0]
	secondCommand.Grant.ProviderCredentialRef = secondRefs[1]
	secondCommand.Grant.VisitorCredentialRef = secondRefs[2]
	second, secondResponse, err := store.applyPrivateCommand(op, secondCommand, now, secondRefs, render)
	if err != nil {
		t.Fatal(err)
	}
	if second.Grant.SecretRef != firstRefs[0] || second.Grant.ProviderCredentialRef != firstRefs[1] || second.Grant.VisitorCredentialRef != firstRefs[2] || string(secondResponse.Body) != string(firstResponse.Body) || secondResponse.ETag != firstResponse.ETag || secondResponse.Status != firstResponse.Status {
		t.Fatal("random-ref recovery did not return all original refs and response")
	}
	for _, ref := range secondRefs {
		name, _ := privateVaultName(ref)
		if _, err := os.Lstat(filepath.Join(store.vaultPath, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("losing random credential was not reclaimed: %v", err)
		}
	}
	var grants int
	if err := store.db.QueryRow(`SELECT count(*) FROM access_grants`).Scan(&grants); err != nil || grants != 1 {
		t.Fatalf("grant count=%d err=%v", grants, err)
	}
	for _, ref := range firstRefs {
		if err := store.discardSecretIfOrphan(ref); err != nil {
			t.Fatal(err)
		}
		secret, err := store.vault.Resolve(ref)
		if err != nil || len(secret) != 32 {
			t.Fatalf("referenced secret was deleted after an ambiguous result: len=%d err=%v", len(secret), err)
		}
		clear(secret)
	}

	// Recovering refs must not weaken same-key/different-payload detection.
	changedRefs := generatePrivateTestCredentials(t, store)
	changed := command
	changed.ID = "request-digest-two"
	changed.Grant.SecretRef = changedRefs[0]
	changed.Grant.ProviderCredentialRef = changedRefs[1]
	changed.Grant.VisitorCredentialRef = changedRefs[2]
	changed.Grant.ExpiresAt = now.Add(2 * time.Hour)
	_, _, err = store.applyPrivateCommand(op, changed, now, changedRefs, render)
	if !errors.Is(err, privateaccess.ErrLedgerConflict) {
		t.Fatalf("changed payload was accepted: %v", err)
	}
	for _, ref := range changedRefs {
		name, _ := privateVaultName(ref)
		if _, err := os.Lstat(filepath.Join(store.vaultPath, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("changed-payload credential was not reclaimed: %v", err)
		}
	}
	stored, err := store.ledger.Grant(first.Grant.ID)
	if err != nil || !stored.ExpiresAt.Equal(first.Grant.ExpiresAt) {
		t.Fatalf("changed payload mutated original grant: %+v err=%v", stored, err)
	}
}

func TestPrivateCredentialGenerationAndMutationFailuresCleanAllRefs(t *testing.T) {
	t.Run("third generation fails", func(t *testing.T) {
		dir := t.TempDir()
		store, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		generate := store.generateCredential
		calls := 0
		store.generateCredential = func() (string, error) {
			calls++
			if calls == 3 {
				return "", errors.New("injected generation failure")
			}
			return generate()
		}
		refs, err := store.generatePrivateCredentials(3)
		if err == nil || len(refs) != 2 || calls != 3 {
			t.Fatalf("generation refs=%d calls=%d error=%v", len(refs), calls, err)
		}
		entries, readErr := os.ReadDir(store.vaultPath)
		if readErr != nil || len(entries) != 0 {
			t.Fatalf("partially generated credentials remain: entries=%d error=%v", len(entries), readErr)
		}
	})

	t.Run("second instance generation fails", func(t *testing.T) {
		dir := t.TempDir()
		store, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if err := store.ledger.RegisterExperimentalEndpoint(privateaccess.ExperimentalEndpoint{Role: privateaccess.EndpointProvider, DeviceID: "provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true}); err != nil {
			t.Fatal(err)
		}
		generate := store.generateCredential
		calls := 0
		store.generateCredential = func() (string, error) {
			calls++
			if calls == 2 {
				return "", errors.New("injected plugin generation failure")
			}
			return generate()
		}
		if _, err := store.createPrivateRelayInstance(privateAdmin, "instance", "provider", 37052); err == nil || calls != 2 {
			t.Fatalf("instance generation calls=%d error=%v", calls, err)
		}
		entries, readErr := os.ReadDir(store.vaultPath)
		if readErr != nil || len(entries) != 0 {
			t.Fatalf("partially generated instance credentials remain: entries=%d error=%v", len(entries), readErr)
		}
		var instances int
		if err := store.db.QueryRow(`SELECT count(*) FROM private_relay_instances`).Scan(&instances); err != nil || instances != 0 {
			t.Fatalf("failed generation committed instances=%d error=%v", instances, err)
		}
	})

	t.Run("database mutation fails after generation", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
		store, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		for _, endpoint := range []privateaccess.ExperimentalEndpoint{
			{Role: privateaccess.EndpointProvider, DeviceID: "provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true},
			{Role: privateaccess.EndpointVisitor, DeviceID: "visitor", ClientID: "client", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true},
		} {
			if err := store.ledger.RegisterExperimentalEndpoint(endpoint); err != nil {
				t.Fatal(err)
			}
		}
		if err := store.ledger.CreateService(privateaccess.LedgerService{ID: "s", DeviceID: "provider", Name: "n", Target: "127.0.0.1:8080"}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.db.Exec(`CREATE TRIGGER fail_private_grant_insert BEFORE INSERT ON access_grants BEGIN SELECT RAISE(ABORT,'injected grant insert failure'); END`); err != nil {
			t.Fatal(err)
		}
		refs, err := store.generatePrivateCredentials(3)
		if err != nil {
			t.Fatal(err)
		}
		op := privateaccess.LedgerOperation{Actor: privateAdmin, Interface: "POST /api/v1/access-grants", Target: "/api/v1/access-grants", Key: "failure", OperationID: "failure"}
		cmd := privateaccess.LedgerCommand{Kind: privateaccess.LedgerCreateGrant, ID: "failure-digest", ExpectedServiceRevision: 1, Grant: privateaccess.LedgerGrant{ID: "pg_failure", ServiceID: "s", ClientID: "client", SecretRef: refs[0], ProviderCredentialRef: refs[1], VisitorCredentialRef: refs[2], ExpiresAt: now.Add(time.Hour)}}
		_, _, err = store.applyPrivateCommand(op, cmd, now, refs, renderPrivateMutation(http.MethodPost, true, now))
		if err == nil {
			t.Fatal("injected database failure was ignored")
		}
		entries, readErr := os.ReadDir(store.vaultPath)
		if readErr != nil || len(entries) != 0 {
			t.Fatalf("failed mutation left credentials: entries=%d error=%v", len(entries), readErr)
		}
		var operations, grants int
		if err := store.db.QueryRow(`SELECT count(*) FROM private_ledger_operations`).Scan(&operations); err != nil {
			t.Fatal(err)
		}
		if err := store.db.QueryRow(`SELECT count(*) FROM access_grants`).Scan(&grants); err != nil {
			t.Fatal(err)
		}
		if operations != 0 || grants != 0 {
			t.Fatalf("failed mutation committed operations=%d grants=%d", operations, grants)
		}
	})
}

func TestPrivateInstanceInternalAllocationAndVaultRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manager.db")
	store, err := openPrivateStore(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ledger.RegisterExperimentalEndpoint(privateaccess.ExperimentalEndpoint{Role: privateaccess.EndpointProvider, DeviceID: "provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true}); err != nil {
		t.Fatal(err)
	}
	instance, err := store.createPrivateRelayInstance(privateAdmin, "private-instance", "provider", 37051)
	if err != nil || instance.Purpose != privateaccess.PrivatePurpose || instance.BindPort != 37051 || instance.Generation != 1 || instance.RevocationEpoch != 1 {
		t.Fatalf("internal allocation=%+v error=%v", instance, err)
	}
	admissionRef := instance.AdmissionCredentialRef
	pluginRef := instance.PluginCredentialRef
	if pluginRef == "" || pluginRef == admissionRef {
		t.Fatalf("instance credentials are not independent: admission=%q plugin=%q", admissionRef, pluginRef)
	}
	admissionSecret, admissionErr := store.vault.Resolve(admissionRef)
	pluginSecret, pluginErr := store.vault.Resolve(pluginRef)
	if admissionErr != nil || pluginErr != nil || len(admissionSecret) != 32 || len(pluginSecret) != 32 || bytes.Equal(admissionSecret, pluginSecret) {
		clear(admissionSecret)
		clear(pluginSecret)
		t.Fatalf("instance secrets are not independent 256-bit credentials: admission_len=%d plugin_len=%d admission_err=%v plugin_err=%v", len(admissionSecret), len(pluginSecret), admissionErr, pluginErr)
	}
	clear(admissionSecret)
	clear(pluginSecret)
	encoded, err := json.Marshal(instance)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), pluginRef) || strings.Contains(string(encoded), "PluginCredentialRef") || strings.Contains(string(encoded), "plugin_credential_ref") {
		t.Fatalf("plugin reference escaped instance JSON: %s", encoded)
	}
	httpResponse := httptest.NewRecorder()
	if err := json.NewEncoder(httpResponse).Encode(instance); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(httpResponse.Body.String(), pluginRef) || strings.Contains(httpResponse.Body.String(), "PluginCredentialRef") || strings.Contains(httpResponse.Body.String(), "plugin_credential_ref") {
		t.Fatalf("plugin reference escaped HTTP JSON: %s", httpResponse.Body.String())
	}
	if _, err := store.createPrivateRelayInstance("other-owner", "other-instance", "provider", 37052); !errors.Is(err, privateaccess.ErrLedgerConflict) {
		t.Fatalf("cross-owner allocation error=%v", err)
	}
	entries, err := os.ReadDir(store.vaultPath)
	if err != nil || len(entries) != 2 {
		t.Fatalf("failed allocation left an instance credential orphan: entries=%d error=%v", len(entries), err)
	}
	orphans, err := store.generatePrivateCredentials(2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openPrivateStore(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for _, ref := range orphans {
		name, _ := privateVaultName(ref)
		if _, err := os.Lstat(filepath.Join(reopened.vaultPath, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("uncommitted instance credential was not reconciled: %v", err)
		}
	}
	for _, ref := range []string{admissionRef, pluginRef} {
		secret, err := reopened.vault.Resolve(ref)
		if err != nil || len(secret) != 32 {
			t.Fatalf("instance credential did not survive restart: len=%d error=%v", len(secret), err)
		}
		clear(secret)
	}
	if err := reopened.ledger.RevokeDevice("provider"); err != nil {
		t.Fatal(err)
	}
	fenced, err := reopened.ledger.PrivateRelayInstanceByDevice("provider")
	if err != nil || !fenced.Revoked || fenced.Generation != 2 || fenced.RevocationEpoch != 2 {
		t.Fatalf("instance fence=%+v error=%v", fenced, err)
	}
	for _, ref := range []string{admissionRef, pluginRef} {
		if err := reopened.discardSecretIfOrphan(ref); err != nil {
			t.Fatal(err)
		}
		secret, err := reopened.vault.Resolve(ref)
		if err != nil {
			t.Fatalf("referenced revoked-instance credential was deleted: %v", err)
		}
		clear(secret)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	verified, err := openPrivateStore(path, dir)
	if err != nil {
		t.Fatalf("consistent revoked instance failed reconciliation: %v", err)
	}
	defer verified.Close()
	fenced, err = verified.ledger.PrivateRelayInstanceByDevice("provider")
	if err != nil || !fenced.Revoked || fenced.Generation != 2 || fenced.RevocationEpoch != 2 {
		t.Fatalf("revoked instance changed after restart: %+v error=%v", fenced, err)
	}
}

func TestPrivateStoreV5InstanceMigrationReconcilesWithoutNewSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manager.db")
	store, err := openPrivateStore(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ledger.RegisterExperimentalEndpoint(privateaccess.ExperimentalEndpoint{Role: privateaccess.EndpointProvider, DeviceID: "legacy-provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true}); err != nil {
		t.Fatal(err)
	}
	instance, err := store.createPrivateRelayInstance(privateAdmin, "legacy-instance", "legacy-provider", 37053)
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`DROP TRIGGER private_instance_credentials_insert`,
		`DROP TRIGGER private_instance_credentials_update`,
		`DROP INDEX private_instance_plugin_credential`,
		`ALTER TABLE private_relay_instances DROP COLUMN plugin_credential_ref`,
		`UPDATE private_ledger_schema SET version=5`,
	} {
		if _, err := store.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	// A real v5 database never had a plugin secret. Remove the downgraded
	// fixture's second secret while retaining its original admission secret.
	if err := store.vault.Delete(instance.PluginCredentialRef); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		reopened, err := openPrivateStore(path, dir)
		if err != nil {
			t.Fatal(err)
		}
		fenced, err := reopened.ledger.PrivateRelayInstanceByDevice("legacy-provider")
		if err != nil || !fenced.Revoked || fenced.Generation != 2 || fenced.RevocationEpoch != 2 || fenced.AdmissionCredentialRef != instance.AdmissionCredentialRef || fenced.PluginCredentialRef != "" {
			t.Fatalf("legacy migrated instance=%+v error=%v", fenced, err)
		}
		secret, err := reopened.vault.Resolve(instance.AdmissionCredentialRef)
		if err != nil || len(secret) != 32 {
			t.Fatalf("legacy admission was deleted during reconcile: len=%d error=%v", len(secret), err)
		}
		clear(secret)
		entries, err := os.ReadDir(reopened.vaultPath)
		if err != nil || len(entries) != 1 {
			t.Fatalf("migration invented or orphaned credentials: entries=%d error=%v", len(entries), err)
		}
		if _, err := reopened.db.Exec(`UPDATE private_relay_instances SET revoked=0 WHERE instance_id='legacy-instance'`); err == nil {
			t.Fatal("terminal legacy instance was revived")
		}
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrivateStoreReconcileRejectsInvalidInstanceCredentialRefs(t *testing.T) {
	for _, mode := range []string{"active empty plugin", "active duplicate plugin", "terminal grant collision"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			store, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.ledger.RegisterExperimentalEndpoint(privateaccess.ExperimentalEndpoint{Role: privateaccess.EndpointProvider, DeviceID: "provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true}); err != nil {
				t.Fatal(err)
			}
			var allRefs []string
			if mode == "terminal grant collision" {
				if err := store.ledger.CreateService(privateaccess.LedgerService{ID: "service", DeviceID: "provider", Name: "service", Target: "127.0.0.1:80"}); err != nil {
					t.Fatal(err)
				}
				grant := privateTestGrantWithCredentials(t, store, "grant", "service", "client", time.Now().Add(time.Hour))
				if err := store.ledger.CreateGrant(grant); err != nil {
					t.Fatal(err)
				}
				allRefs = append(allRefs, grant.SecretRef, grant.ProviderCredentialRef, grant.VisitorCredentialRef)
			}
			instance, err := store.createPrivateRelayInstance(privateAdmin, "instance", "provider", 37054)
			if err != nil {
				t.Fatal(err)
			}
			allRefs = append(allRefs, instance.AdmissionCredentialRef, instance.PluginCredentialRef)
			switch mode {
			case "active empty plugin", "active duplicate plugin":
				if _, err := store.db.Exec(`DROP TRIGGER private_instance_credentials_update`); err != nil {
					t.Fatal(err)
				}
				replacement := ""
				if mode == "active duplicate plugin" {
					replacement = instance.AdmissionCredentialRef
				}
				if _, err := store.db.Exec(`UPDATE private_relay_instances SET plugin_credential_ref=? WHERE instance_id='instance'`, replacement); err != nil {
					t.Fatal(err)
				}
			case "terminal grant collision":
				if err := store.ledger.RevokeDevice("provider"); err != nil {
					t.Fatal(err)
				}
				if _, err := store.db.Exec(`UPDATE private_relay_instances SET plugin_credential_ref=? WHERE instance_id='instance'`, allRefs[0]); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			failed, err := openPrivateStore(filepath.Join(dir, "manager.db"), dir)
			if err == nil || failed != nil {
				if failed != nil {
					_ = failed.Close()
				}
				t.Fatal("invalid instance credential references passed reconcile")
			}
			for _, ref := range allRefs {
				name, _ := privateVaultName(ref)
				if _, err := os.Lstat(filepath.Join(dir, "private-vault", name)); err != nil {
					t.Fatalf("failed reconcile deleted a referenced credential: %v", err)
				}
			}
		})
	}
}

func TestPrivateStoreRejectsCorruptInstanceGenerationAndRevocationState(t *testing.T) {
	for _, mode := range []string{"non-integer generation", "tombstone without instance fence"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "manager.db")
			store, err := openPrivateStore(path, dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.ledger.RegisterExperimentalEndpoint(privateaccess.ExperimentalEndpoint{Role: privateaccess.EndpointProvider, DeviceID: "provider", OwnerID: privateAdmin, PrivatePreview: true, Experimental: true}); err != nil {
				t.Fatal(err)
			}
			instance, err := store.createPrivateRelayInstance(privateAdmin, "instance", "provider", 37052)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "tombstone without instance fence" {
				if _, err := store.db.Exec(`INSERT INTO private_ledger_device_tombstones VALUES('provider',1)`); err != nil {
					t.Fatal(err)
				}
			} else {
				conn, err := store.db.Conn(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				for _, query := range []string{`DROP TRIGGER private_instance_generation_no_downgrade`, `PRAGMA ignore_check_constraints=ON`, `UPDATE private_relay_instances SET generation=1.5 WHERE instance_id='instance'`} {
					if _, err := conn.ExecContext(t.Context(), query); err != nil {
						_ = conn.Close()
						t.Fatal(err)
					}
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			failed, err := openPrivateStore(path, dir)
			if err == nil || failed != nil {
				if failed != nil {
					_ = failed.Close()
				}
				t.Fatal("corrupt instance state passed startup reconciliation")
			}
			for _, ref := range []string{instance.AdmissionCredentialRef, instance.PluginCredentialRef} {
				name, _ := privateVaultName(ref)
				if _, err := os.Lstat(filepath.Join(dir, "private-vault", name)); err != nil {
					t.Fatalf("failed reconciliation deleted referenced instance credential: %v", err)
				}
			}
		})
	}
}

func TestPrivateHTTPOriginalResponseSurvivesExpiryEvidenceAndRestart(t *testing.T) {
	// Deliberately far from wall time: using time.Now in prior() would drop this
	// operation immediately and make this regression test fail.
	now := time.Date(2020, 1, 2, 4, 0, 0, 0, time.UTC)
	s, req := newPrivateHTTPTest(t, func() time.Time { return now })
	provider := privateTestDevice(t, s, true)
	visitor := privateTestDevice(t, s, true)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":true,"device_id":"`+provider+`"}`, ""), 201)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"visitor","experimental":true,"device_id":"`+visitor+`","client_id":"`+visitor+`"}`, ""), 201)
	serviceBody := `{"operation_id":"snapshot-service","name":"snapshot","device_id":"` + provider + `","target":{"ip":"127.0.0.1","port":8080}}`
	serviceResponse := req("POST", "/api/v1/private-services", serviceBody, "")
	expectPrivate(t, serviceResponse, 201)
	var service struct {
		Service privateServiceView `json:"service"`
	}
	if err := json.Unmarshal(serviceResponse.Body.Bytes(), &service); err != nil {
		t.Fatal(err)
	}
	grantBody := `{"operation_id":"snapshot-grant","service_id":"` + service.Service.ID + `","service_revision":1,"client_id":"` + visitor + `","expires_at":"` + now.Add(time.Hour).Format(time.RFC3339Nano) + `"}`
	created := req("POST", "/api/v1/access-grants", grantBody, "")
	expectPrivate(t, created, 201)
	var grant struct {
		Grant privateGrantView `json:"grant"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &grant); err != nil {
		t.Fatal(err)
	}
	if grant.Grant.State != "authorized" {
		t.Fatalf("initial grant state=%q", grant.Grant.State)
	}

	now = now.Add(2 * time.Hour)
	replayed := req("POST", "/api/v1/access-grants", grantBody, "")
	expectPrivate(t, replayed, 201)
	if replayed.Body.String() != created.Body.String() || replayed.Header().Get("ETag") != created.Header().Get("ETag") {
		t.Fatal("expiry changed the original creation response")
	}
	current := req("GET", "/api/v1/access-grants/"+grant.Grant.ID, "", "")
	expectPrivate(t, current, 200)
	if err := json.Unmarshal(current.Body.Bytes(), &grant); err != nil {
		t.Fatal(err)
	}
	if grant.Grant.State != "expired" {
		t.Fatalf("current grant state=%q, want expired", grant.Grant.State)
	}

	deleted := req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=snapshot-delete", "", `"1"`)
	expectPrivate(t, deleted, 202)
	if !strings.Contains(deleted.Body.String(), "enforcement_pending") {
		t.Fatal("delete did not return its pending execution snapshot")
	}
	if err := s.private.ledger.AcknowledgeEvidence(privateaccess.LedgerRevocationEvidence{GrantID: grant.Grant.ID, DeviceID: provider, Epoch: 2, Kind: privateaccess.LedgerEvidenceACK, ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	deleteReplay := req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=snapshot-delete", "", `"1"`)
	expectPrivate(t, deleteReplay, 202)
	if deleteReplay.Body.String() != deleted.Body.String() || deleteReplay.Header().Get("ETag") != deleted.Header().Get("ETag") {
		t.Fatal("execution evidence changed the original delete response")
	}
	repeated := req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=snapshot-delete-new", "", `"2"`)
	expectPrivate(t, repeated, 202)
	if !strings.Contains(repeated.Body.String(), `"state":"revoked"`) || grant.Grant.Epoch != 1 {
		t.Fatal("repeat delete did not preserve the terminal grant identity")
	}
	stored, err := s.private.ledger.Grant(grant.Grant.ID)
	if err != nil || stored.Epoch != 2 || stored.Revision != 2 || stored.EnforcementPending {
		t.Fatalf("repeat delete changed convergence: %+v err=%v", stored, err)
	}

	var filename string
	if err := s.private.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&filename); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(s.private.vaultPath)
	if err := s.private.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openPrivateStore(filename, root, s.now)
	if err != nil {
		t.Fatal(err)
	}
	s.private = reopened
	afterRestart := req("POST", "/api/v1/access-grants", grantBody, "")
	expectPrivate(t, afterRestart, 201)
	if afterRestart.Body.String() != created.Body.String() || afterRestart.Header().Get("ETag") != created.Header().Get("ETag") {
		t.Fatal("restart changed the original creation response")
	}
}

func TestPrivateHTTPServiceRevisionCASAndOriginalReplay(t *testing.T) {
	now := time.Date(2020, 1, 2, 4, 0, 0, 0, time.UTC)
	s, req := newPrivateHTTPTest(t, func() time.Time { return now })
	provider := privateTestDevice(t, s, true)
	visitor := privateTestDevice(t, s, true)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":true,"device_id":"`+provider+`"}`, ""), 201)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"visitor","experimental":true,"device_id":"`+visitor+`","client_id":"`+visitor+`"}`, ""), 201)
	serviceBody := `{"operation_id":"cas-service","name":"cas","device_id":"` + provider + `","target":{"ip":"127.0.0.1","port":8080}}`
	serviceResponse := req("POST", "/api/v1/private-services", serviceBody, "")
	expectPrivate(t, serviceResponse, 201)
	var service struct {
		Service privateServiceView `json:"service"`
	}
	if err := json.Unmarshal(serviceResponse.Body.Bytes(), &service); err != nil {
		t.Fatal(err)
	}
	grantBody := `{"operation_id":"cas-grant-original","service_id":"` + service.Service.ID + `","service_revision":1,"client_id":"` + visitor + `","expires_at":"` + now.Add(48*time.Hour).Format(time.RFC3339Nano) + `"}`
	created := req("POST", "/api/v1/access-grants", grantBody, "")
	expectPrivate(t, created, 201)
	expectPrivate(t, req("DELETE", "/api/v1/private-services/"+service.Service.ID+"?operation_id=cas-revoke", "", `"1"`), 202)

	// The original request replays before the current parent revision check,
	// even after that parent has been revoked and has cascaded to the grant.
	replayed := req("POST", "/api/v1/access-grants", grantBody, "")
	expectPrivate(t, replayed, 201)
	if replayed.Body.String() != created.Body.String() || replayed.Header().Get("ETag") != `"1"` {
		t.Fatal("parent CAS/revocation changed the original grant response")
	}
	staleBody := strings.Replace(grantBody, "cas-grant-original", "cas-grant-stale", 1)
	for i := 0; i < 2; i++ {
		stale := req("POST", "/api/v1/access-grants", staleBody, "")
		expectPrivate(t, stale, 409)
		if !strings.Contains(stale.Body.String(), "service_revision_conflict") || stale.Header().Get("ETag") != `"2"` {
			t.Fatalf("stale parent CAS response=%s ETag=%q", stale.Body.String(), stale.Header().Get("ETag"))
		}
	}
	var grants int
	if err := s.private.db.QueryRow(`SELECT count(*) FROM access_grants`).Scan(&grants); err != nil || grants != 1 {
		t.Fatalf("stale CAS created a grant: count=%d err=%v", grants, err)
	}
	var operations int
	if err := s.private.db.QueryRow(`SELECT count(*) FROM private_ledger_operations WHERE key='cas-grant-stale'`).Scan(&operations); err != nil || operations != 0 {
		t.Fatalf("failed CAS reserved operation: count=%d err=%v", operations, err)
	}
	entries, err := os.ReadDir(s.private.vaultPath)
	if err != nil || len(entries) != 3 {
		t.Fatalf("stale CAS generated a credential: entries=%d err=%v", len(entries), err)
	}
}

func TestPrivateHTTPOperationRetentionBoundary(t *testing.T) {
	now := time.Date(2020, 1, 2, 4, 0, 0, 0, time.UTC)
	createdAt := now
	s, req := newPrivateHTTPTest(t, func() time.Time { return now })
	provider := privateTestDevice(t, s, true)
	visitor := privateTestDevice(t, s, true)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":true,"device_id":"`+provider+`"}`, ""), 201)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"visitor","experimental":true,"device_id":"`+visitor+`","client_id":"`+visitor+`"}`, ""), 201)
	serviceBody := `{"operation_id":"retention-service","name":"retention","device_id":"` + provider + `","target":{"ip":"127.0.0.1","port":8080}}`
	serviceResponse := req("POST", "/api/v1/private-services", serviceBody, "")
	expectPrivate(t, serviceResponse, 201)
	var service struct {
		Service privateServiceView `json:"service"`
	}
	if err := json.Unmarshal(serviceResponse.Body.Bytes(), &service); err != nil {
		t.Fatal(err)
	}
	grantBody := `{"operation_id":"retention-grant","service_id":"` + service.Service.ID + `","service_revision":1,"client_id":"` + visitor + `","expires_at":"` + createdAt.Add(72*time.Hour).Format(time.RFC3339Nano) + `"}`
	created := req("POST", "/api/v1/access-grants", grantBody, "")
	expectPrivate(t, created, 201)
	var grant struct {
		Grant privateGrantView `json:"grant"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &grant); err != nil {
		t.Fatal(err)
	}

	now = createdAt.Add(24*time.Hour - time.Nanosecond)
	beforeExpiry := req("POST", "/api/v1/access-grants", grantBody, "")
	expectPrivate(t, beforeExpiry, 201)
	if beforeExpiry.Body.String() != created.Body.String() {
		t.Fatal("operation replay expired before 24 hours")
	}
	for _, elapsed := range []time.Duration{24 * time.Hour, 25 * time.Hour} {
		now = createdAt.Add(elapsed)
		expired := req("POST", "/api/v1/access-grants", grantBody, "")
		expectPrivate(t, expired, 409)
		if !strings.Contains(expired.Body.String(), "operation_conflict") {
			t.Fatalf("expired operation response=%s", expired.Body.String())
		}
	}
	stored, err := s.private.ledger.Grant(grant.Grant.ID)
	if err != nil || stored.Revision != 1 || stored.Epoch != 1 || stored.SecretRef != grant.Grant.CredentialRef {
		t.Fatalf("expired retry mutated original grant: %+v err=%v", stored, err)
	}
	var operations, grants int
	if err := s.private.db.QueryRow(`SELECT count(*) FROM private_ledger_operations WHERE key='retention-grant'`).Scan(&operations); err != nil {
		t.Fatal(err)
	}
	if err := s.private.db.QueryRow(`SELECT count(*) FROM access_grants`).Scan(&grants); err != nil {
		t.Fatal(err)
	}
	if operations != 1 || grants != 1 {
		t.Fatalf("expired retry counts: operations=%d grants=%d", operations, grants)
	}
	secret, err := s.private.vault.Resolve(grant.Grant.CredentialRef)
	if err != nil || len(secret) != 32 {
		t.Fatalf("original credential lost after expired retry: len=%d err=%v", len(secret), err)
	}
	clear(secret)
	entries, err := os.ReadDir(s.private.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("expired retries left vault orphans: %d entries", len(entries))
	}
}

func TestPrivateHTTPStrictRequestShape(t *testing.T) {
	s, req := newPrivateHTTPTest(t)
	provider := privateTestDevice(t, s, true)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":true,"device_id":"`+provider+`"}`, ""), 201)
	body := `{"operation_id":"strict-shape","name":"strict","device_id":"` + provider + `","target":{"ip":"127.0.0.1","port":8080}}`
	expectPrivate(t, req("POST", "/api/v1/private-services?unexpected=1", body, ""), 422)
	expectPrivate(t, req("POST", "/api/v1/private-services", body, `"1"`), 422)
	created := req("POST", "/api/v1/private-services", body, "")
	expectPrivate(t, created, 201)
	var response struct {
		Service privateServiceView `json:"service"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	id := response.Service.ID
	expectPrivate(t, req("GET", "/api/v1/private-services/"+id+"?unexpected=1", "", ""), 422)
	expectPrivate(t, req("DELETE", "/api/v1/private-services/"+id+"?operation_id=strict-delete&operation_id=other", "", `"1"`), 422)
	expectPrivate(t, req("DELETE", "/api/v1/private-services/"+id+"?operation_id=strict-delete", "unexpected-body", `"1"`), 422)
	expectPrivate(t, req("DELETE", "/api/v1/private-services/"+id+"?operation_id=strict-delete", "", `"1"`), 202)

	r := httptest.NewRequest("POST", "/api/v1/private-services", strings.NewReader(strings.Replace(body, "strict-shape", "strict-header", 1)))
	r.Header.Set("Authorization", "Bearer test-admin")
	r.Header.Add("Idempotency-Key", "strict-header")
	r.Header.Add("Idempotency-Key", "strict-header")
	w := httptest.NewRecorder()
	s.Handler("test-admin").ServeHTTP(w, r)
	expectPrivate(t, w, 422)
}
