package privateaccess

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrLedgerInvalid  = errors.New("private ledger: invalid input")
	ErrLedgerNotFound = errors.New("private ledger: not found")
	// ErrLedgerConflict maps to an HTTP 409 at a future API boundary.
	ErrLedgerConflict = errors.New("private ledger: conflict")
)

type Ledger struct {
	db        *sql.DB
	owns      bool
	now       func() time.Time
	mu        sync.Mutex
	deadlines map[string]time.Time
	leases    map[string]ledgerLease
}

func OpenLedger(path string) (*Ledger, error) {
	return openLedger(path, time.Now)
}

// OpenLedgerWithClock injects the ledger clock during construction. The clock
// cannot be replaced after opening, so persistence and leases share one time
// source from their first operation.
func OpenLedgerWithClock(path string, now func() time.Time) (*Ledger, error) {
	return openLedger(path, now)
}

func openLedger(path string, now func() time.Time) (*Ledger, error) {
	if path == "" || now == nil {
		return nil, ErrLedgerInvalid
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	// Pre-create with restricted permissions, before SQLite writes any content.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	s, err := openLedgerDBWithClock(db, true, now)
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// OpenLedgerDB uses the caller's existing database without taking ownership.
func OpenLedgerDB(db *sql.DB) (*Ledger, error) {
	if db == nil {
		return nil, ErrLedgerInvalid
	}
	return openLedgerDB(db, false)
}
func openLedgerDB(db *sql.DB, owns bool) (*Ledger, error) {
	return openLedgerDBWithClock(db, owns, time.Now)
}

func openLedgerDBWithClock(db *sql.DB, owns bool, now func() time.Time) (*Ledger, error) {
	if db == nil || now == nil {
		return nil, ErrLedgerInvalid
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Ledger{db: db, owns: owns, now: now, deadlines: make(map[string]time.Time), leases: make(map[string]ledgerLease)}
	conn, err := db.Conn(context.Background())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(context.Background(), "PRAGMA busy_timeout=5000"); err != nil {
		return nil, err
	}
	if err = migrateLedger(conn); err != nil {
		return nil, fmt.Errorf("private ledger migration: %w", err)
	}
	return s, nil
}
func (s *Ledger) Close() error {
	if s.owns {
		return s.db.Close()
	}
	return nil
}

func migrateLedger(conn *sql.Conn) error {
	ctx := context.Background()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS private_ledger_schema (version INTEGER NOT NULL)`); err != nil {
		return err
	}
	var count, version int
	if err := conn.QueryRowContext(ctx, `SELECT count(*), coalesce(max(version),0) FROM private_ledger_schema`).Scan(&count, &version); err != nil {
		return err
	}
	if count > 1 || version < 0 || version > 4 {
		return fmt.Errorf("unsupported ledger schema version %d", version)
	}
	if version == 0 {
		for _, q := range []string{
			`CREATE TABLE private_services (id TEXT PRIMARY KEY, device_id TEXT NOT NULL, name TEXT NOT NULL, target TEXT NOT NULL, revision INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)`,
			`CREATE TABLE access_grants (id TEXT PRIMARY KEY, service_id TEXT NOT NULL REFERENCES private_services(id), client_id TEXT NOT NULL, secret_ref TEXT NOT NULL, expires_at INTEGER NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, enforcement_pending INTEGER NOT NULL DEFAULT 0)`,
			`CREATE INDEX private_grants_service ON access_grants(service_id,id)`,
			`CREATE TABLE private_ledger_operations (actor TEXT NOT NULL, interface TEXT NOT NULL, target TEXT NOT NULL, key TEXT NOT NULL, digest TEXT NOT NULL, operation_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(actor,interface,target,key))`,
		} {
			if _, err := conn.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		if count == 0 {
			if _, err := conn.ExecContext(ctx, `INSERT INTO private_ledger_schema VALUES (1)`); err != nil {
				return err
			}
		} else if _, err := conn.ExecContext(ctx, `UPDATE private_ledger_schema SET version=1`); err != nil {
			return err
		}
	}
	if version < 2 {
		for _, q := range []string{
			`ALTER TABLE private_ledger_operations ADD COLUMN result TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE access_grants ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0`,
			`CREATE TABLE private_ledger_evidence (grant_id TEXT NOT NULL, device_id TEXT NOT NULL, epoch INTEGER NOT NULL, kind TEXT NOT NULL, observed_at INTEGER NOT NULL, lease_deadline INTEGER NOT NULL DEFAULT 0)`,
			`CREATE TABLE private_ledger_leases (grant_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, epoch INTEGER NOT NULL, deadline INTEGER NOT NULL)`,
			`UPDATE private_ledger_schema SET version=2`,
		} {
			if _, err := conn.ExecContext(ctx, q); err != nil {
				return err
			}
		}
	}
	if version < 3 {
		if _, err := conn.ExecContext(ctx, `CREATE TABLE private_ledger_device_tombstones (device_id TEXT PRIMARY KEY, revoked_at INTEGER NOT NULL)`); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `UPDATE private_ledger_schema SET version=3`); err != nil {
			return err
		}
	}
	if version < 4 {
		for _, q := range []string{
			`CREATE TABLE private_experimental_endpoints (role TEXT NOT NULL CHECK(role IN ('provider','visitor')), device_id TEXT NOT NULL, client_id TEXT NOT NULL, owner_id TEXT NOT NULL, private_preview INTEGER NOT NULL, experimental INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(role,device_id,client_id))`,
			`CREATE UNIQUE INDEX private_endpoint_provider ON private_experimental_endpoints(device_id) WHERE role='provider'`,
			`CREATE UNIQUE INDEX private_endpoint_visitor ON private_experimental_endpoints(client_id) WHERE role='visitor'`,
			`UPDATE private_ledger_schema SET version=4`,
		} {
			if _, err := conn.ExecContext(ctx, q); err != nil {
				return err
			}
		}
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	done = true
	return nil
}
