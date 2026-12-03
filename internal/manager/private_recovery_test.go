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
	ref, err := store.vault.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ledger.CreateGrant(privateaccess.LedgerGrant{ID: "g", ServiceID: "s", ClientID: "c", SecretRef: ref, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = openPrivateStore(path, dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := store.vault.Resolve(ref)
	if err != nil || len(secret) != 32 {
		t.Fatalf("referenced credential did not survive reconciliation: len=%d err=%v", len(secret), err)
	}
	clear(secret)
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
	firstRef, err := store.vault.Generate()
	if err != nil {
		t.Fatal(err)
	}
	command := privateaccess.LedgerCommand{Kind: privateaccess.LedgerCreateGrant, ID: "request-digest-one", ExpectedServiceRevision: 1, Grant: privateaccess.LedgerGrant{ID: "pg_recovery", ServiceID: "s", ClientID: "client", SecretRef: firstRef, ExpiresAt: now.Add(time.Hour)}}
	render := renderPrivateMutation(http.MethodPost, true, now)
	first, firstResponse, err := store.applyPrivateCommand(op, command, now, firstRef, render)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a request that generated its random ref before the first request
	// committed, then observed ErrLedgerConflict from the operation digest.
	secondRef, err := store.vault.Generate()
	if err != nil {
		t.Fatal(err)
	}
	secondCommand := command
	secondCommand.Grant.SecretRef = secondRef
	second, secondResponse, err := store.applyPrivateCommand(op, secondCommand, now, secondRef, render)
	if err != nil {
		t.Fatal(err)
	}
	if second.Grant.SecretRef != firstRef || string(secondResponse.Body) != string(firstResponse.Body) || secondResponse.ETag != firstResponse.ETag || secondResponse.Status != firstResponse.Status {
		t.Fatal("random-ref recovery did not return the original result and response")
	}
	secondName, _ := privateVaultName(secondRef)
	if _, err := os.Lstat(filepath.Join(store.vaultPath, secondName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("losing random credential was not reclaimed: %v", err)
	}
	var grants int
	if err := store.db.QueryRow(`SELECT count(*) FROM access_grants`).Scan(&grants); err != nil || grants != 1 {
		t.Fatalf("grant count=%d err=%v", grants, err)
	}
	if err := store.discardSecretIfOrphan(firstRef); err != nil {
		t.Fatal(err)
	}
	secret, err := store.vault.Resolve(firstRef)
	if err != nil || len(secret) != 32 {
		t.Fatalf("referenced secret was deleted after an ambiguous result: len=%d err=%v", len(secret), err)
	}
	clear(secret)

	// Recovering the ref must not weaken same-key/different-payload detection.
	changedRef, err := store.vault.Generate()
	if err != nil {
		t.Fatal(err)
	}
	changed := command
	changed.ID = "request-digest-two"
	changed.Grant.SecretRef = changedRef
	changed.Grant.ExpiresAt = now.Add(2 * time.Hour)
	_, _, err = store.applyPrivateCommand(op, changed, now, changedRef, render)
	if !errors.Is(err, privateaccess.ErrLedgerConflict) {
		t.Fatalf("changed payload was accepted: %v", err)
	}
	changedName, _ := privateVaultName(changedRef)
	if _, err := os.Lstat(filepath.Join(store.vaultPath, changedName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("changed-payload credential was not reclaimed: %v", err)
	}
	stored, err := store.ledger.Grant(first.Grant.ID)
	if err != nil || !stored.ExpiresAt.Equal(first.Grant.ExpiresAt) {
		t.Fatalf("changed payload mutated original grant: %+v err=%v", stored, err)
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
	if err != nil || len(entries) != 1 {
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
	if len(entries) != 1 {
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
