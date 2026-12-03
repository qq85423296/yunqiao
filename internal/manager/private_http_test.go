package manager

import (
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/controlplane"
	"yunqiao/internal/privateaccess"
	"yunqiao/internal/protocol"
)

func newPrivateHTTPTest(t *testing.T, optionalNow ...func() time.Time) (*Service, func(string, string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	if len(optionalNow) > 1 || len(optionalNow) == 1 && optionalNow[0] == nil {
		t.Fatal("invalid private test clock")
	}
	now := time.Now
	if len(optionalNow) == 1 {
		now = optionalNow[0]
	}
	dir := t.TempDir()
	p, e := openPrivateStore(filepath.Join(dir, "manager.db"), dir, now)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = p.Close() })
	c, e := controlplane.NewService(controlplane.ServiceConfig{PublicURL: "http://127.0.0.1:37000", Allocator: controlplane.AllocatorConfig{BindPortStart: 37100, VhostHTTPPortStart: 37200, RemotePortStart: 37300, RemoteRangeSize: 10, MaxInstances: 20}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	s := &Service{private: p, control: c, now: now}
	request := func(method, path, body, match string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer test-admin")
		if match != "" {
			r.Header.Set("If-Match", match)
		}
		w := httptest.NewRecorder()
		s.Handler("test-admin").ServeHTTP(w, r)
		return w
	}
	return s, request
}
func privateTestDevice(t *testing.T, s *Service, capability bool) string {
	t.Helper()
	en, e := s.control.CreateEnrollment()
	if e != nil {
		t.Fatal(e)
	}
	ex, e := s.control.Exchange(protocol.ExchangeRequest{EnrollmentID: en.EnrollmentID, Secret: en.Secret, AttemptID: en.EnrollmentID, Device: protocol.DeviceMetadata{Name: "private", Platform: "linux", Arch: "amd64"}})
	if e != nil {
		t.Fatal(e)
	}
	if capability {
		if e := s.control.RecordAgentMetadata(ex.DeviceID, "0.3", []string{"private_preview"}, "running", nil, ""); e != nil {
			t.Fatal(e)
		}
	}
	return ex.DeviceID
}
func expectPrivate(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status=%d want=%d body=%s", w.Code, status, w.Body.String())
	}
}
func TestPrivateHTTPFailClosedRegistration(t *testing.T) {
	s, req := newPrivateHTTPTest(t)
	for _, id := range []string{"missing", privateTestDevice(t, s, false)} {
		expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":true,"device_id":"`+id+`"}`, ""), 422)
	}
	id := privateTestDevice(t, s, true)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"visitor","experimental":true,"device_id":"`+id+`","client_id":"another"}`, ""), 422)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":false,"device_id":"`+id+`"}`, ""), 422)
	expectPrivate(t, req("PATCH", "/api/v1/private-services/x", `{}`, ""), 501)
	r := httptest.NewRequest("GET", "/api/v1/private-services", nil)
	w := httptest.NewRecorder()
	s.handlePrivate(w, r, sha256.Sum256([]byte("test-admin")))
	expectPrivate(t, w, 401)
}
func TestPrivateHTTPLifecycleReplayAndRedaction(t *testing.T) {
	s, req := newPrivateHTTPTest(t)
	provider := privateTestDevice(t, s, true)
	visitor := privateTestDevice(t, s, true)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":true,"device_id":"`+provider+`"}`, ""), 201)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"visitor","experimental":true,"device_id":"`+visitor+`","client_id":"`+visitor+`"}`, ""), 201)
	body := `{"operation_id":"service1","name":"test","device_id":"` + provider + `","target":{"ip":"127.0.0.1","port":8080}}`
	w := req("POST", "/api/v1/private-services", body, "")
	expectPrivate(t, w, 201)
	var service struct {
		Service privateServiceView `json:"service"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &service); e != nil {
		t.Fatal(e)
	}
	expectPrivate(t, req("POST", "/api/v1/private-services", strings.Replace(body, `"test"`, `"changed"`, 1), ""), 409)
	replay := req("POST", "/api/v1/private-services", body, "")
	expectPrivate(t, replay, 201)
	if replay.Body.String() != w.Body.String() {
		t.Fatal("service replay changed")
	}
	gbody := `{"operation_id":"grant1","service_id":"` + service.Service.ID + `","service_revision":1,"client_id":"` + visitor + `","expires_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano) + `"}`
	gw := req("POST", "/api/v1/access-grants", gbody, "")
	expectPrivate(t, gw, 201)
	var grant struct {
		Grant privateGrantView `json:"grant"`
	}
	if e := json.Unmarshal(gw.Body.Bytes(), &grant); e != nil {
		t.Fatal(e)
	}
	if grant.Grant.State != "authorized" || grant.Grant.Execution.State != "waiting_provider" || !strings.HasPrefix(grant.Grant.CredentialRef, "vault:") {
		t.Fatal("unsafe grant view")
	}
	storedGrant, err := s.private.ledger.Grant(grant.Grant.ID)
	if err != nil || storedGrant.SecretRef != grant.Grant.CredentialRef || !strings.HasPrefix(storedGrant.ProviderCredentialRef, "vault:") || !strings.HasPrefix(storedGrant.VisitorCredentialRef, "vault:") || storedGrant.SecretRef == storedGrant.ProviderCredentialRef || storedGrant.SecretRef == storedGrant.VisitorCredentialRef || storedGrant.ProviderCredentialRef == storedGrant.VisitorCredentialRef {
		t.Fatalf("stored grant credentials are incomplete or not independent: %v", err)
	}
	for _, field := range []string{"provider_credential_ref", "visitor_credential_ref", "ProviderCredentialRef", "VisitorCredentialRef"} {
		if strings.Contains(gw.Body.String(), field) {
			t.Fatalf("public grant response contains internal field %q", field)
		}
	}
	for _, ref := range []string{storedGrant.ProviderCredentialRef, storedGrant.VisitorCredentialRef} {
		if strings.Contains(gw.Body.String(), ref) {
			t.Fatal("public grant response contains an internal role reference")
		}
	}
	secrets := make([][]byte, 3)
	for i, ref := range []string{storedGrant.SecretRef, storedGrant.ProviderCredentialRef, storedGrant.VisitorCredentialRef} {
		secret, err := s.private.vault.Resolve(ref)
		if err != nil || len(secret) != 32 {
			t.Fatalf("generated credential %d: len=%d error=%v", i, len(secret), err)
		}
		secrets[i] = secret
	}
	duplicateSecret := false
	for i := range secrets {
		for j := i + 1; j < len(secrets); j++ {
			duplicateSecret = duplicateSecret || string(secrets[i]) == string(secrets[j])
		}
	}
	for _, secret := range secrets {
		clear(secret)
	}
	if duplicateSecret {
		t.Fatal("generated credentials are not independent")
	}
	gr := req("POST", "/api/v1/access-grants", gbody, "")
	expectPrivate(t, gr, 201)
	if gr.Body.String() != gw.Body.String() {
		t.Fatal("grant replay changed")
	}
	for _, match := range []string{"", `W/"1"`, `1`, `"01"`} {
		expectPrivate(t, req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=delete1", "", match), 422)
	}
	expectPrivate(t, req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=stale", "", `"9"`), 412)
	dw := req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=delete1", "", `"1"`)
	expectPrivate(t, dw, 202)
	dr := req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=delete1", "", `"1"`)
	expectPrivate(t, dr, 202)
	if dr.Body.String() != dw.Body.String() {
		t.Fatal("delete replay changed")
	}
	expectPrivate(t, req("DELETE", "/api/v1/access-grants/"+grant.Grant.ID+"?operation_id=delete2", "", `"2"`), 202)
	if !strings.Contains(dw.Body.String(), "enforcement_pending") {
		t.Fatal("revocation completed without evidence")
	}
	if e := s.private.ledger.AcknowledgeEvidence(privateaccess.LedgerRevocationEvidence{GrantID: grant.Grant.ID, DeviceID: provider, Epoch: 2, Kind: privateaccess.LedgerEvidenceACK, ObservedAt: time.Now()}); e != nil {
		t.Fatal(e)
	}
	get := req("GET", "/api/v1/access-grants/"+grant.Grant.ID, "", "")
	expectPrivate(t, get, 200)
	if strings.Contains(get.Body.String(), "enforcement_pending") {
		t.Fatal("ACK not reflected")
	}
	for _, bad := range []string{"ControlToken", "DataToken", "SecretRef", "sk =", "connected"} {
		if strings.Contains(gw.Body.String(), bad) {
			t.Fatal("internal data leaked:", bad)
		}
	}
	expectPrivate(t, req("GET", "/api/v1/private-services?cursor=arbitrary", "", ""), 501)
}
func TestPrivateHTTPValidationAndRestartReplay(t *testing.T) {
	s, req := newPrivateHTTPTest(t)
	provider := privateTestDevice(t, s, true)
	expectPrivate(t, req("POST", "/api/v1/private-experimental-endpoints", `{"role":"provider","experimental":true,"device_id":"`+provider+`"}`, ""), 201)
	body := `{"operation_id":"restart1","name":"restart","device_id":"` + provider + `","target":{"ip":"127.0.0.1","port":8080}}`
	for _, bad := range []string{
		strings.Replace(body, `127.0.0.1`, `0.0.0.0`, 1),
		strings.Replace(body, `127.0.0.1`, `example.org`, 1),
		strings.Replace(body, `8080`, `65536`, 1),
		strings.Replace(body, `"name":"restart"`, `"name":"restart","owner_id":"evil"`, 1),
	} {
		expectPrivate(t, req("POST", "/api/v1/private-services", bad, ""), 422)
	}
	first := req("POST", "/api/v1/private-services", body, "")
	expectPrivate(t, first, 201)
	var filename string
	if e := s.private.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&filename); e != nil {
		t.Fatal(e)
	}
	root := filepath.Dir(s.private.vaultPath)
	if e := s.private.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := openPrivateStore(filename, root, s.now)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	s.private = reopened
	replay := req("POST", "/api/v1/private-services", body, "")
	expectPrivate(t, replay, 201)
	if replay.Body.String() != first.Body.String() {
		t.Fatal("durable operation replay changed")
	}
}

func TestPrivateHTTPOwnerIsolationAndExpiry(t *testing.T) {
	s, req := newPrivateHTTPTest(t)
	for _, endpoint := range []privateaccess.ExperimentalEndpoint{
		{Role: "provider", DeviceID: "foreign", OwnerID: "another-admin", PrivatePreview: true, Experimental: true},
		{Role: "visitor", DeviceID: "foreign-client", ClientID: "foreign-client", OwnerID: "another-admin", PrivatePreview: true, Experimental: true},
	} {
		if e := s.private.ledger.RegisterExperimentalEndpoint(endpoint); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.private.ledger.CreateService(privateaccess.LedgerService{ID: "foreign-service", DeviceID: "foreign", Name: "hidden", Target: "127.0.0.1:8080"}); e != nil {
		t.Fatal(e)
	}
	foreignGrant := privateTestGrantWithCredentials(t, s.private, "foreign-grant", "foreign-service", "foreign-client", time.Now().Add(time.Hour))
	if e := s.private.ledger.CreateGrant(foreignGrant); e != nil {
		t.Fatal(e)
	}
	expectPrivate(t, req("GET", "/api/v1/private-services/foreign-service", "", ""), 404)
	expectPrivate(t, req("GET", "/api/v1/access-grants/foreign-grant", "", ""), 404)
	expectPrivate(t, req("DELETE", "/api/v1/private-services/foreign-service?operation_id=foreign-delete", "", `"1"`), 404)
	expectPrivate(t, req("DELETE", "/api/v1/access-grants/foreign-grant?operation_id=foreign-delete", "", `"1"`), 404)
	expectPrivate(t, req("POST", "/api/v1/access-grants", `{"operation_id":"foreign-create","service_id":"foreign-service","service_revision":1,"client_id":"foreign-client","expires_at":"`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)+`"}`, ""), 404)
	foreignGrant, e := s.private.ledger.Grant("foreign-grant")
	if e != nil || foreignGrant.Revoked || foreignGrant.Epoch != 1 {
		t.Fatalf("cross-owner mutation changed grant: %+v err=%v", foreignGrant, e)
	}
	for _, path := range []string{"/api/v1/private-services", "/api/v1/access-grants"} {
		list := req("GET", path, "", "")
		expectPrivate(t, list, 200)
		if strings.Contains(list.Body.String(), "foreign") {
			t.Fatal("cross-owner disclosure")
		}
	}
	v := grantPrivateView(privateaccess.LedgerGrant{ExpiresAt: time.Now().Add(-time.Second), Revision: 1}, time.Now())
	if v.State != "expired" {
		t.Fatal("expired grant authorized")
	}
}
