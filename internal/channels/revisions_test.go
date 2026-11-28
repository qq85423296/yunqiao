package channels

import (
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func TestPublishValidatesHashAndStrictDeviceRevision(t *testing.T) {
	store, _ := newTestStore(t)
	first := testEnvelope("dev-one", 1, nil)
	first.FrpcTOML = "complete = \"first snapshot\"\n"
	hash, err := first.Hash()
	if err != nil {
		t.Fatal(err)
	}
	first.ConfigHash = hash
	if err := store.Publish(first); err != nil {
		t.Fatal(err)
	}

	badHash := testEnvelope("dev-one", 2, nil)
	badHash.ConfigHash = "sha256:tampered"
	if err := store.Publish(badHash); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("tampered hash error = %v", err)
	}
	gap := testEnvelope("dev-one", 3, nil)
	if err := store.Publish(gap); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("revision gap error = %v", err)
	}
	if err := store.Publish(first); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("revision reuse error = %v", err)
	}
	latest, err := store.Latest("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Revision != 1 || !reflect.DeepEqual(latest, first) {
		t.Fatalf("failed publishes changed latest: %+v", latest)
	}

	otherDevice := testEnvelope("dev-two", 1, nil)
	if err := store.Publish(otherDevice); err != nil {
		t.Fatalf("independent device revision: %v", err)
	}
	second := testEnvelope("dev-one", 2, nil)
	if err := store.Publish(second); err != nil {
		t.Fatal(err)
	}
	latest, err = store.Latest("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Revision != 2 || latest.ConfigHash != second.ConfigHash {
		t.Fatalf("latest revision = %+v", latest)
	}
}

func TestRollbackUsesGoodSnapshotAtHigherRevision(t *testing.T) {
	store, now := newTestStore(t)
	good := testEnvelope("dev-one", 1, nil)
	good.FrpcTOML = "known_good = true\n"
	goodHash, _ := good.Hash()
	good.ConfigHash = goodHash
	if err := store.Publish(good); err != nil {
		t.Fatal(err)
	}
	failed := testEnvelope("dev-one", 2, nil)
	failed.FrpcTOML = "known_good = false\n"
	failedHash, _ := failed.Hash()
	failed.ConfigHash = failedHash
	if err := store.Publish(failed); err != nil {
		t.Fatal(err)
	}

	*now = now.Add(1000)
	rollback, err := store.Rollback("dev-one", 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if rollback.Revision != 3 || rollback.RollbackOf == nil || *rollback.RollbackOf != 2 {
		t.Fatalf("invalid rollback metadata: %+v", rollback)
	}
	if rollback.FrpcTOML != good.FrpcTOML || rollback.ConfigHash == good.ConfigHash {
		t.Fatalf("rollback did not create a distinct good snapshot: %+v", rollback)
	}
	if err := rollback.ValidateHash(); err != nil {
		t.Fatalf("rollback hash invalid: %v", err)
	}
	latest, err := store.Latest("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(latest, rollback) {
		t.Fatalf("latest rollback = %+v, want %+v", latest, rollback)
	}
	original, err := store.Get("dev-one", 1)
	if err != nil {
		t.Fatal(err)
	}
	if original.Revision != 1 || original.RollbackOf != nil || original.ConfigHash != good.ConfigHash {
		t.Fatalf("old revision was mutated: %+v", original)
	}
}

func TestConcurrentPublishChecksContinuityInsideWriteTransaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.db")
	firstStore, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer firstStore.Close()
	secondStore, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer secondStore.Close()

	first := testEnvelope("dev-one", 1, nil)
	first.FrpcTOML = "writer = \"first\"\n"
	firstHash, _ := first.Hash()
	first.ConfigHash = firstHash
	second := testEnvelope("dev-one", 1, nil)
	second.FrpcTOML = "writer = \"second\"\n"
	secondHash, _ := second.Hash()
	second.ConfigHash = secondHash

	start := make(chan struct{})
	errorsByWriter := make(chan error, 2)
	var writers sync.WaitGroup
	for _, publish := range []func() error{
		func() error { return firstStore.Publish(first) },
		func() error { return secondStore.Publish(second) },
	} {
		writers.Add(1)
		go func(publish func() error) {
			defer writers.Done()
			<-start
			errorsByWriter <- publish()
		}(publish)
	}
	close(start)
	writers.Wait()
	close(errorsByWriter)
	var succeeded, rejected int
	for err := range errorsByWriter {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrRevisionConflict):
			rejected++
		default:
			t.Fatalf("unexpected concurrent publish error: %v", err)
		}
	}
	if succeeded != 1 || rejected != 1 {
		t.Fatalf("concurrent publish succeeded=%d rejected=%d", succeeded, rejected)
	}
	latest, err := firstStore.Latest("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Revision != 1 || (latest.ConfigHash != first.ConfigHash && latest.ConfigHash != second.ConfigHash) {
		t.Fatalf("concurrent latest = %+v", latest)
	}
}

func TestPublishRollbackRequiresExistingFailedRevision(t *testing.T) {
	store, _ := newTestStore(t)
	if err := store.Publish(testEnvelope("dev-one", 1, nil)); err != nil {
		t.Fatal(err)
	}
	invalid := testEnvelope("dev-one", 2, nil)
	missing := uint64(99)
	invalid.RollbackOf = &missing
	hash, _ := invalid.Hash()
	invalid.ConfigHash = hash
	if err := store.Publish(invalid); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("missing rollback target error = %v", err)
	}
}
