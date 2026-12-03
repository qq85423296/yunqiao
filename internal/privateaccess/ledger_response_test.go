package privateaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func registerResponseTestEndpoints(t *testing.T, s *Ledger) {
	t.Helper()
	for _, endpoint := range []ExperimentalEndpoint{
		{Role: EndpointProvider, DeviceID: "provider", OwnerID: "owner", PrivatePreview: true, Experimental: true},
		{Role: EndpointVisitor, DeviceID: "visitor", ClientID: "client", OwnerID: "owner", PrivatePreview: true, Experimental: true},
	} {
		if err := s.RegisterExperimentalEndpoint(endpoint); err != nil {
			t.Fatal(err)
		}
	}
}

func responseTestOperation(target, key string) LedgerOperation {
	return LedgerOperation{Actor: "owner", Interface: "test", Target: target, Key: key, OperationID: key + "-operation"}
}

func TestStrictApplyWithResponsePreservesOriginalAndChecksOwnerDigest(t *testing.T) {
	now := time.Date(2026, 12, 3, 1, 2, 3, 4, time.UTC)
	path := filepath.Join(t.TempDir(), "ledger.db")
	s, err := OpenLedgerWithClock(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	registerResponseTestEndpoints(t, s)

	serviceCommand := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "service", DeviceID: "provider", Name: "name", Target: "127.0.0.1:8080"}}
	serviceOperation := responseTestOperation("service", "service-key")
	serviceBody := []byte("{\"service\":\"original\",\"revision\":1}\n")
	renderService := func(result LedgerResult) (LedgerStoredResponse, error) {
		return LedgerStoredResponse{Status: 201, ETag: `"1"`, Body: serviceBody}, nil
	}
	created, originalServiceResponse, err := s.StrictApplyWithResponse("owner", serviceOperation, serviceCommand, renderService)
	if err != nil {
		t.Fatal(err)
	}
	if created.OperationID != serviceOperation.OperationID || originalServiceResponse.Status != 201 || originalServiceResponse.ETag != `"1"` || !bytes.Equal(originalServiceResponse.Body, serviceBody) {
		t.Fatalf("created result=%+v response=%+v", created, originalServiceResponse)
	}

	// Authentication/ownership is checked before replay: the same actor/key and
	// payload must not disclose the original response to another owner.
	if _, _, err = s.StrictApplyWithResponse("other-owner", serviceOperation, serviceCommand, renderService); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("cross-owner replay error=%v", err)
	}

	serviceOperation.OperationID = "retry-with-a-different-request-id"
	replayed, replayedServiceResponse, err := s.StrictApplyWithResponse("owner", serviceOperation, serviceCommand, func(LedgerResult) (LedgerStoredResponse, error) {
		t.Fatal("service replay invoked renderer")
		return LedgerStoredResponse{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if replayed.OperationID != "service-key-operation" || !bytes.Equal(replayedServiceResponse.Body, serviceBody) || replayedServiceResponse.Status != 201 || replayedServiceResponse.ETag != `"1"` {
		t.Fatalf("service replay result=%+v response=%+v", replayed, replayedServiceResponse)
	}
	// The compatibility API can still replay records that happen to contain an
	// HTTP snapshot; it simply ignores that additional persisted field.
	compatible, err := s.StrictApply("owner", serviceOperation, serviceCommand)
	if err != nil || compatible.OperationID != "service-key-operation" || compatible.Service.ID != "service" {
		t.Fatalf("compatibility replay result=%+v error=%v", compatible, err)
	}

	grantCommand := LedgerCommand{Kind: LedgerCreateGrant, ExpectedServiceRevision: 1, Grant: LedgerGrant{ID: "grant", ServiceID: "service", ClientID: "client", SecretRef: "vault:grant", ExpiresAt: now.Add(time.Hour)}}
	grantOperation := responseTestOperation("grant", "grant-key")
	grantBody := []byte("{\"grant\":\"authorized-original\",\"epoch\":1}\n")
	grantRenderer := func(result LedgerResult) (LedgerStoredResponse, error) {
		return LedgerStoredResponse{Status: 201, ETag: `"1"`, Body: grantBody}, nil
	}
	createdGrant, originalGrantResponse, err := s.StrictApplyWithResponse("owner", grantOperation, grantCommand, grantRenderer)
	if err != nil {
		t.Fatal(err)
	}
	if createdGrant.Grant.Epoch != 1 || originalGrantResponse.Status != 201 {
		t.Fatalf("grant result=%+v response=%+v", createdGrant, originalGrantResponse)
	}

	// service_revision is part of the idempotency payload, not merely a mutable
	// precondition. Same key + different CAS must conflict rather than replay.
	differentCAS := grantCommand
	differentCAS.ExpectedServiceRevision = 2
	if _, _, err = s.StrictApplyWithResponse("owner", grantOperation, differentCAS, grantRenderer); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("different service revision digest error=%v", err)
	}

	revoked, err := s.RevokeGrant("grant", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeEvidence(LedgerRevocationEvidence{GrantID: "grant", DeviceID: "provider", Epoch: revoked.Epoch, Kind: LedgerEvidenceACK, ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Reopen before replay to prove the original snapshot comes from durable
	// storage, not renderer state or an in-memory response cache.
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLedgerWithClock(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	replayedGrant, replayedGrantResponse, err := s.StrictApplyWithResponse("owner", grantOperation, grantCommand, func(LedgerResult) (LedgerStoredResponse, error) {
		t.Fatal("grant replay invoked renderer after revocation")
		return LedgerStoredResponse{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if replayedGrant.Grant.Revoked || replayedGrant.Grant.Epoch != 1 || !bytes.Equal(replayedGrantResponse.Body, grantBody) || replayedGrantResponse.Status != 201 || replayedGrantResponse.ETag != `"1"` {
		t.Fatalf("original grant replay result=%+v response=%+v", replayedGrant, replayedGrantResponse)
	}
	current, err := s.Grant("grant")
	if err != nil || !current.Revoked || current.EnforcementPending || current.Epoch != 2 {
		t.Fatalf("current grant=%+v error=%v", current, err)
	}

	// Records written by the compatibility API have no HTTP snapshot. The new
	// API must not invent a status/body from the current resource state.
	oldOperation := responseTestOperation("old", "old-key")
	oldCommand := serviceCommand
	oldCommand.Service.ID = "old"
	oldCommand.Service.DeviceID = "provider"
	if _, err = s.StrictApply("owner", oldOperation, oldCommand); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.StrictApplyWithResponse("owner", oldOperation, oldCommand, grantRenderer); !errors.Is(err, ErrLedgerConflict) {
		t.Fatalf("legacy response replay error=%v", err)
	}
}

func TestStrictApplyWithResponseRendererFailureRollsBack(t *testing.T) {
	now := time.Date(2026, 12, 3, 1, 2, 3, 0, time.UTC)
	s, err := OpenLedgerWithClock(filepath.Join(t.TempDir(), "ledger.db"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	registerResponseTestEndpoints(t, s)
	op := responseTestOperation("rollback", "rollback-key")
	cmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "rollback", DeviceID: "provider", Name: "name", Target: "127.0.0.1:80"}}
	renderErr := errors.New("render failed")
	if _, _, err = s.StrictApplyWithResponse("owner", op, cmd, func(LedgerResult) (LedgerStoredResponse, error) {
		return LedgerStoredResponse{}, renderErr
	}); !errors.Is(err, renderErr) {
		t.Fatalf("renderer error=%v", err)
	}
	if _, err = s.Service("rollback"); !errors.Is(err, ErrLedgerNotFound) {
		t.Fatalf("business mutation survived renderer failure: %v", err)
	}
	var operations int
	if err = s.db.QueryRow(`SELECT count(*) FROM private_ledger_operations WHERE actor=? AND interface=? AND target=? AND key=?`, op.Actor, op.Interface, op.Target, op.Key).Scan(&operations); err != nil || operations != 0 {
		t.Fatalf("operation count=%d error=%v", operations, err)
	}
	// Failed mutations do not reserve their key; the exact original request can
	// be retried and then replays its newly persisted original response.
	body := json.RawMessage("{\"ok\":true}\n")
	if _, _, err = s.StrictApplyWithResponse("owner", op, cmd, func(LedgerResult) (LedgerStoredResponse, error) {
		return LedgerStoredResponse{Status: 201, ETag: `"1"`, Body: body}, nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, invalid := range []LedgerStoredResponse{{Status: 0, Body: body}, {Status: 201, Body: json.RawMessage("not-json")}} {
		op.Target = fmt.Sprintf("invalid-%d", i)
		op.Key = op.Target
		op.OperationID = op.Target
		cmd.Service.ID = op.Target
		if _, _, err = s.StrictApplyWithResponse("owner", op, cmd, func(LedgerResult) (LedgerStoredResponse, error) { return invalid, nil }); !errors.Is(err, ErrLedgerInvalid) {
			t.Fatalf("invalid response=%+v error=%v", invalid, err)
		}
		if _, err = s.Service(cmd.Service.ID); !errors.Is(err, ErrLedgerNotFound) {
			t.Fatalf("invalid response mutation survived: %v", err)
		}
	}
	if _, _, err = s.StrictApplyWithResponse("owner", op, cmd, nil); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("nil renderer error=%v", err)
	}
}

func TestStrictApplyExpectedServiceRevisionCASAcrossLedgers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.db")
	a, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	registerResponseTestEndpoints(t, a)
	serviceOp := responseTestOperation("service", "service")
	serviceCmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "service", DeviceID: "provider", Name: "name", Target: "127.0.0.1:80"}}
	if _, err = a.StrictApply("owner", serviceOp, serviceCmd); err != nil {
		t.Fatal(err)
	}
	// Model a committed parent revision change, then race a stale and a current
	// child creation through separate SQLite connections and Ledger instances.
	if _, err = a.db.Exec(`UPDATE private_services SET revision=2 WHERE id='service'`); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		expected int64
		grantID  string
		err      error
	}
	start := make(chan struct{})
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	for _, test := range []struct {
		ledger   *Ledger
		expected int64
		grantID  string
	}{{a, 1, "stale"}, {b, 2, "current"}} {
		test := test
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			op := responseTestOperation(test.grantID, test.grantID)
			cmd := LedgerCommand{Kind: LedgerCreateGrant, ExpectedServiceRevision: test.expected, Grant: LedgerGrant{ID: test.grantID, ServiceID: "service", ClientID: "client", SecretRef: "vault:" + test.grantID, ExpiresAt: time.Now().Add(time.Hour)}}
			_, err := test.ledger.StrictApply("owner", op, cmd)
			results <- outcome{test.expected, test.grantID, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var staleConflict, currentSuccess int
	for result := range results {
		switch result.expected {
		case 1:
			if !errors.Is(result.err, ErrLedgerConflict) {
				t.Fatalf("stale CAS error=%v", result.err)
			}
			staleConflict++
		case 2:
			if result.err != nil {
				t.Fatalf("current CAS error=%v", result.err)
			}
			currentSuccess++
		}
	}
	if staleConflict != 1 || currentSuccess != 1 {
		t.Fatalf("stale=%d current=%d", staleConflict, currentSuccess)
	}
	if _, err = a.Grant("stale"); !errors.Is(err, ErrLedgerNotFound) {
		t.Fatalf("stale grant persisted: %v", err)
	}
	if _, err = b.Grant("current"); err != nil {
		t.Fatalf("current grant missing: %v", err)
	}
}

func TestStrictApplyGrantCreationSerializesWithServiceRevoke(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.db")
	a, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	registerResponseTestEndpoints(t, a)
	serviceOp := responseTestOperation("service", "service-race")
	serviceCmd := LedgerCommand{Kind: LedgerCreateService, Service: LedgerService{ID: "service", DeviceID: "provider", Name: "name", Target: "127.0.0.1:80"}}
	if _, err = a.StrictApply("owner", serviceOp, serviceCmd); err != nil {
		t.Fatal(err)
	}
	grantOp := responseTestOperation("grant", "grant-race")
	grantCmd := LedgerCommand{Kind: LedgerCreateGrant, ExpectedServiceRevision: 1, Grant: LedgerGrant{ID: "grant", ServiceID: "service", ClientID: "client", SecretRef: "vault:grant", ExpiresAt: time.Now().Add(time.Hour)}}
	revokeOp := responseTestOperation("service", "revoke-race")
	revokeCmd := LedgerCommand{Kind: LedgerRevokeService, ID: "service", ExpectedRevision: 1}
	type outcome struct {
		kind string
		err  error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, err := a.StrictApply("owner", grantOp, grantCmd)
		outcomes <- outcome{kind: "grant", err: err}
	}()
	go func() {
		defer wg.Done()
		<-start
		_, err := b.StrictApply("owner", revokeOp, revokeCmd)
		outcomes <- outcome{kind: "revoke", err: err}
	}()
	close(start)
	wg.Wait()
	close(outcomes)
	var grantErr, revokeErr error
	for outcome := range outcomes {
		switch outcome.kind {
		case "grant":
			grantErr = outcome.err
		case "revoke":
			revokeErr = outcome.err
		}
	}
	if revokeErr != nil {
		t.Fatalf("service revoke error=%v", revokeErr)
	}
	if grantErr != nil && !errors.Is(grantErr, ErrLedgerConflict) {
		t.Fatalf("grant creation error=%v", grantErr)
	}
	service, err := a.Service("service")
	if err != nil || !service.Revoked || service.Revision != 2 {
		t.Fatalf("service=%+v error=%v", service, err)
	}
	grant, err := a.Grant("grant")
	if grantErr == nil {
		// Grant creation serialized first, so the parent revocation must cascade
		// in the same later transaction rather than leave an active old grant.
		if err != nil || !grant.Revoked || !grant.EnforcementPending || grant.Epoch != 2 {
			t.Fatalf("grant survived parent revocation=%+v error=%v", grant, err)
		}
	} else if !errors.Is(err, ErrLedgerNotFound) {
		t.Fatalf("stale grant persisted after parent revocation=%+v error=%v", grant, err)
	}
}

func TestOpenLedgerWithClockRejectsNil(t *testing.T) {
	if _, err := OpenLedgerWithClock(filepath.Join(t.TempDir(), "ledger.db"), nil); !errors.Is(err, ErrLedgerInvalid) {
		t.Fatalf("nil clock error=%v", err)
	}
}
