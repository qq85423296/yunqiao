package persist

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenPragmasAndExchangeRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer store.Close()
	var foreignKeys, busyTimeout int
	if err := store.db.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatal(err)
	}
	var journalMode string
	if err := store.db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if foreignKeys != 1 || busyTimeout != 5000 || journalMode != "wal" {
		t.Fatalf("PRAGMAs foreign_keys/busy_timeout/journal_mode = %d/%d/%s", foreignKeys, busyTimeout, journalMode)
	}

	now := time.Date(2026, 11, 25, 8, 0, 0, 0, time.UTC)
	secretHash := [32]byte{1, 2, 3}
	if err := store.CreateEnrollment(Enrollment{
		EnrollmentID: "enr_rollback",
		SecretHash:   secretHash,
		ExpiresAt:    now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	buildError := errors.New("injected build failure")
	err = store.CommitExchange(ExchangeParams{
		EnrollmentID: "enr_rollback",
		AttemptID:    "attempt-rollback",
		SecretHash:   secretHash,
		Now:          now,
		MaxInstances: 2,
		Build: func(index int) (ExchangeWrite, error) {
			if index != 0 {
				t.Fatalf("first allocation index = %d, want 0", index)
			}
			return ExchangeWrite{}, buildError
		},
	})
	if !errors.Is(err, buildError) {
		t.Fatalf("CommitExchange() error = %v, want injected error", err)
	}
	next, err := store.AllocatorNext()
	if err != nil {
		t.Fatal(err)
	}
	if next != 0 {
		t.Fatalf("allocator cursor advanced after rollback to %d", next)
	}
	devices, err := store.LoadDevices()
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := store.LoadAttempts()
	if err != nil {
		t.Fatal(err)
	}
	enrollments, err := store.LoadEnrollments()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 0 || len(attempts) != 0 || len(enrollments) != 1 || enrollments[0].Consumed {
		t.Fatalf("rollback left partial state: devices=%d attempts=%d enrollments=%+v", len(devices), len(attempts), enrollments)
	}
}
