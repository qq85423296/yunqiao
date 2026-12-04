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
	if err = migrateLedger(conn, now()); err != nil {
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

func migrateLedger(conn *sql.Conn, now time.Time) error {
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
	if count > 1 || version < 0 || version > 6 {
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
	if version < 5 {
		// v4 and older rows have no role credentials. Actively fence every
		// non-terminal legacy grant instead of inventing secrets or treating the
		// historical secretKey alone as sufficient for the new execution contract.
		var invalid int
		if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM access_grants WHERE revoked=0 AND (typeof(epoch)<>'integer' OR epoch<1 OR epoch>=9223372036854775807 OR typeof(revision)<>'integer' OR revision<1 OR revision>=9223372036854775807)`).Scan(&invalid); err != nil {
			return err
		}
		if invalid != 0 {
			return fmt.Errorf("legacy active grant epoch/revision is invalid or exhausted")
		}
		for _, q := range []string{
			`ALTER TABLE access_grants ADD COLUMN provider_credential_ref TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE access_grants ADD COLUMN visitor_credential_ref TEXT NOT NULL DEFAULT ''`,
		} {
			if _, err := conn.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=epoch+1,revision=revision+1,revoked_at=? WHERE revoked=0`, now.UTC().UnixNano()); err != nil {
			return err
		}
		for _, q := range []string{
			`CREATE TABLE private_relay_instances (
				instance_id TEXT PRIMARY KEY,
				device_id TEXT NOT NULL UNIQUE,
				purpose TEXT NOT NULL CHECK(purpose='private-access'),
				admission_credential_ref TEXT NOT NULL UNIQUE CHECK(substr(admission_credential_ref,1,6)='vault:' AND length(admission_credential_ref)>6),
				bind_port INTEGER NOT NULL UNIQUE CHECK(typeof(bind_port)='integer' AND bind_port BETWEEN 1 AND 65535),
				generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation>=1),
				revocation_epoch INTEGER NOT NULL CHECK(typeof(revocation_epoch)='integer' AND revocation_epoch>=1),
				revoked INTEGER NOT NULL DEFAULT 0 CHECK(typeof(revoked)='integer' AND revoked IN(0,1)),
				revoked_at INTEGER NOT NULL DEFAULT 0 CHECK(typeof(revoked_at)='integer' AND revoked_at>=0)
			)`,
			`CREATE TRIGGER private_grant_epoch_no_downgrade BEFORE UPDATE OF epoch ON access_grants
			 WHEN typeof(OLD.epoch)<>'integer' OR typeof(NEW.epoch)<>'integer' OR NEW.epoch<OLD.epoch
			 BEGIN SELECT RAISE(ABORT,'private grant epoch cannot decrease or change integer type'); END`,
			`CREATE TRIGGER private_instance_generation_no_downgrade BEFORE UPDATE OF generation ON private_relay_instances
			 WHEN typeof(OLD.generation)<>'integer' OR typeof(NEW.generation)<>'integer' OR NEW.generation<OLD.generation
			 BEGIN SELECT RAISE(ABORT,'private instance generation cannot decrease or change integer type'); END`,
			`CREATE TRIGGER private_instance_epoch_no_downgrade BEFORE UPDATE OF revocation_epoch ON private_relay_instances
			 WHEN typeof(OLD.revocation_epoch)<>'integer' OR typeof(NEW.revocation_epoch)<>'integer' OR NEW.revocation_epoch<OLD.revocation_epoch
			 BEGIN SELECT RAISE(ABORT,'private instance epoch cannot decrease or change integer type'); END`,
			`CREATE TRIGGER private_instance_revoked_permanent BEFORE UPDATE OF revoked ON private_relay_instances
			 WHEN OLD.revoked=1 AND (typeof(NEW.revoked)<>'integer' OR NEW.revoked<>1)
			 BEGIN SELECT RAISE(ABORT,'private instance revocation is permanent'); END`,
			`UPDATE private_ledger_schema SET version=5`,
		} {
			if _, err := conn.ExecContext(ctx, q); err != nil {
				return err
			}
		}
	}
	if version < 6 {
		if err := fenceLegacyInstancesForPluginCredentials(ctx, conn, now); err != nil {
			return err
		}
		for _, q := range []string{
			`ALTER TABLE private_relay_instances ADD COLUMN plugin_credential_ref TEXT NOT NULL DEFAULT '' CHECK(plugin_credential_ref='' OR (substr(plugin_credential_ref,1,6)='vault:' AND length(plugin_credential_ref)>6))`,
			`CREATE UNIQUE INDEX private_instance_plugin_credential ON private_relay_instances(plugin_credential_ref) WHERE plugin_credential_ref<>''`,
			`CREATE TRIGGER private_instance_credentials_insert BEFORE INSERT ON private_relay_instances
			 WHEN (NEW.revoked=0 AND (substr(NEW.admission_credential_ref,1,6)<>'vault:' OR length(NEW.admission_credential_ref)<=6 OR substr(NEW.plugin_credential_ref,1,6)<>'vault:' OR length(NEW.plugin_credential_ref)<=6 OR NEW.admission_credential_ref=NEW.plugin_credential_ref))
			 OR (NEW.plugin_credential_ref<>'' AND NEW.admission_credential_ref=NEW.plugin_credential_ref)
			 BEGIN SELECT RAISE(ABORT,'active private instance requires distinct credential references'); END`,
			`CREATE TRIGGER private_instance_credentials_update BEFORE UPDATE OF admission_credential_ref,plugin_credential_ref,revoked ON private_relay_instances
			 WHEN (NEW.revoked=0 AND (substr(NEW.admission_credential_ref,1,6)<>'vault:' OR length(NEW.admission_credential_ref)<=6 OR substr(NEW.plugin_credential_ref,1,6)<>'vault:' OR length(NEW.plugin_credential_ref)<=6 OR NEW.admission_credential_ref=NEW.plugin_credential_ref))
			 OR (NEW.plugin_credential_ref<>'' AND NEW.admission_credential_ref=NEW.plugin_credential_ref)
			 BEGIN SELECT RAISE(ABORT,'active private instance requires distinct credential references'); END`,
			`UPDATE private_ledger_schema SET version=6`,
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

// fenceLegacyInstancesForPluginCredentials fences every v5 active instance via
// the existing private-only device revocation transaction path. Inconsistent
// endpoint/tombstone state and exhausted/non-integer counters are rejected
// before any migration write. The caller's outer migration transaction rolls
// back every device, DDL statement, and schema version on any later failure.
func fenceLegacyInstancesForPluginCredentials(ctx context.Context, conn *sql.Conn, now time.Time) error {
	var invalid int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM private_relay_instances i WHERE i.revoked=0 AND (
		typeof(i.generation)<>'integer' OR i.generation<1 OR i.generation>=9223372036854775807
		OR typeof(i.revocation_epoch)<>'integer' OR i.revocation_epoch<1 OR i.revocation_epoch>=9223372036854775807
		OR (SELECT count(*) FROM private_experimental_endpoints e WHERE e.role='provider' AND e.device_id=i.device_id AND e.revoked=0)<>1
		OR EXISTS(SELECT 1 FROM private_ledger_device_tombstones t WHERE t.device_id=i.device_id)
	)`).Scan(&invalid); err != nil {
		return err
	}
	if invalid != 0 {
		return fmt.Errorf("legacy active instance counters or endpoint/tombstone state are invalid")
	}
	rows, err := conn.QueryContext(ctx, `SELECT device_id FROM private_relay_instances WHERE revoked=0 ORDER BY device_id`)
	if err != nil {
		return err
	}
	var devices []string
	for rows.Next() {
		var deviceID string
		if err := rows.Scan(&deviceID); err != nil {
			_ = rows.Close()
			return err
		}
		devices = append(devices, deviceID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, deviceID := range devices {
		if err := revokeDeviceInTransaction(ctx, conn, deviceID, now); err != nil {
			return err
		}
	}
	var active int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM private_relay_instances WHERE revoked=0`).Scan(&active); err != nil {
		return err
	}
	if active != 0 {
		return fmt.Errorf("legacy active instances remain after private fence")
	}
	return nil
}
