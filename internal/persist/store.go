package persist

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Store owns a single SQLite connection so connection-scoped PRAGMAs cannot be
// lost. WAL still permits readers in other processes; busy_timeout handles
// short writer contention.
type Store struct {
	db *sql.DB
}

// Open initializes a durable store without opening network listeners.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("SQLite path is required")
	}
	parent := filepath.Dir(path)
	if parent != "." {
		if err := os.MkdirAll(parent, 0700); err != nil {
			return nil, fmt.Errorf("create SQLite directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open SQLite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	store := &Store{db: db}
	if err := store.initialize(path); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) initialize(path string) error {
	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA synchronous = NORMAL",
	}
	for _, statement := range pragmas {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("configure SQLite: %w", err)
		}
	}
	var journalMode string
	if err := s.db.QueryRow("PRAGMA journal_mode = WAL").Scan(&journalMode); err != nil {
		return fmt.Errorf("enable SQLite WAL: %w", err)
	}
	if journalMode != "wal" {
		return fmt.Errorf("SQLite journal mode = %q, want wal", journalMode)
	}
	var foreignKeys int
	if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("verify SQLite foreign keys: %w", err)
	}
	if foreignKeys != 1 {
		return errors.New("SQLite foreign key enforcement is disabled")
	}
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("initialize SQLite schema: %w", err)
	}
	if err := s.ensureDeviceMetadataColumns(); err != nil {
		return fmt.Errorf("migrate device metadata: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("restrict SQLite permissions: %w", err)
	}
	return nil
}

// Close releases the SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// CreateEnrollment durably stores only a secret hash.
func (s *Store) CreateEnrollment(record Enrollment) error {
	_, err := s.db.Exec(`
		INSERT INTO enrollments (
			enrollment_id, secret_hash, expires_at, consumed, consumed_at,
			failed_attempts, locked_until
		) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		record.EnrollmentID, record.SecretHash[:], record.ExpiresAt.UnixNano(),
		boolInt(record.Consumed), timeNanos(record.ConsumedAt),
		record.FailedAttempts, timeNanos(record.LockedUntil),
	)
	return err
}

// LoadEnrollments restores all pairing records, including consumed tombstones
// and enrollment failure locks.
func (s *Store) LoadEnrollments() ([]Enrollment, error) {
	rows, err := s.db.Query(`
		SELECT enrollment_id, secret_hash, expires_at, consumed, consumed_at,
		       failed_attempts, locked_until
		FROM enrollments`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []Enrollment
	for rows.Next() {
		var record Enrollment
		var hash []byte
		var expiresAt, consumedAt, lockedUntil int64
		var consumed int
		if err := rows.Scan(&record.EnrollmentID, &hash, &expiresAt, &consumed,
			&consumedAt, &record.FailedAttempts, &lockedUntil); err != nil {
			return nil, err
		}
		if err := copyHash(record.SecretHash[:], hash); err != nil {
			return nil, err
		}
		record.ExpiresAt = fromNanos(expiresAt)
		record.ConsumedAt = fromNanos(consumedAt)
		record.LockedUntil = fromNanos(lockedUntil)
		record.Consumed = consumed != 0
		records = append(records, record)
	}
	return records, rows.Err()
}

// AllocatorNext restores the monotonic allocation cursor.
func (s *Store) AllocatorNext() (int, error) {
	var next int
	err := s.db.QueryRow("SELECT next_index FROM allocator_state WHERE id = 1").Scan(&next)
	return next, err
}

// AppendAudit writes a metadata-only event.
func (s *Store) AppendAudit(entry AuditEntry) error {
	_, err := s.db.Exec(`
		INSERT INTO audit (
			action, object_type, object_id, device_id, relay_instance_id,
			revision, attempt_id, task_id, source_ip, result, error_code, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Action, entry.ObjectType, entry.ObjectID, entry.DeviceID,
		entry.RelayInstanceID, entry.Revision, entry.AttemptID, entry.TaskID,
		entry.SourceIP, entry.Result, entry.ErrorCode, entry.CreatedAt.UnixNano(),
	)
	return err
}

// ListAudit returns newest events first. A non-positive limit means no limit.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	query := `
		SELECT id, action, object_type, object_id, device_id, relay_instance_id,
		       revision, attempt_id, task_id, source_ip, result, error_code, created_at
		FROM audit ORDER BY id DESC`
	args := []interface{}{}
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []AuditEntry
	for rows.Next() {
		var entry AuditEntry
		var createdAt int64
		if err := rows.Scan(&entry.ID, &entry.Action, &entry.ObjectType, &entry.ObjectID,
			&entry.DeviceID, &entry.RelayInstanceID, &entry.Revision, &entry.AttemptID,
			&entry.TaskID, &entry.SourceIP, &entry.Result, &entry.ErrorCode, &createdAt); err != nil {
			return nil, err
		}
		entry.CreatedAt = fromNanos(createdAt)
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func appendAuditTx(tx *sql.Tx, entry AuditEntry) error {
	_, err := tx.Exec(`
		INSERT INTO audit (
			action, object_type, object_id, device_id, relay_instance_id,
			revision, attempt_id, task_id, source_ip, result, error_code, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Action, entry.ObjectType, entry.ObjectID, entry.DeviceID,
		entry.RelayInstanceID, entry.Revision, entry.AttemptID, entry.TaskID,
		entry.SourceIP, entry.Result, entry.ErrorCode, entry.CreatedAt.UnixNano(),
	)
	return err
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func timeNanos(value time.Time) int64 {
	if value.IsZero() {
		return 0
	}
	return value.UTC().UnixNano()
}

func fromNanos(value int64) time.Time {
	if value == 0 {
		return time.Time{}
	}
	return time.Unix(0, value).UTC()
}

func copyHash(destination, source []byte) error {
	if len(source) != 32 {
		return fmt.Errorf("invalid stored SHA-256 hash length %d", len(source))
	}
	copy(destination, source)
	return nil
}

const schema = `
CREATE TABLE IF NOT EXISTS enrollments (
	enrollment_id TEXT PRIMARY KEY,
	secret_hash BLOB NOT NULL,
	expires_at INTEGER NOT NULL,
	consumed INTEGER NOT NULL DEFAULT 0,
	consumed_at INTEGER NOT NULL DEFAULT 0,
	failed_attempts INTEGER NOT NULL DEFAULT 0,
	locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
	device_id TEXT PRIMARY KEY,
	enrollment_id TEXT NOT NULL REFERENCES enrollments(enrollment_id),
	name TEXT NOT NULL,
	platform TEXT NOT NULL,
	arch TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	control_token_hash BLOB NOT NULL,
	data_token_hash BLOB NOT NULL,
	data_token_nonce BLOB,
	data_token_ciphertext BLOB,
	status TEXT NOT NULL,
	start_disabled INTEGER NOT NULL DEFAULT 0,
	revocation_epoch INTEGER NOT NULL DEFAULT 0,
	desired_revision INTEGER NOT NULL,
	observed_revision INTEGER NOT NULL,
	last_error TEXT NOT NULL DEFAULT '',
	local_cleanup TEXT NOT NULL,
	data_plane_state TEXT NOT NULL,
	control_revoked INTEGER NOT NULL DEFAULT 0,
	external_access TEXT NOT NULL,
	agent_version TEXT NOT NULL DEFAULT '',
	capabilities TEXT NOT NULL DEFAULT '[]',
	service_state TEXT NOT NULL DEFAULT '',
	network_phase TEXT NOT NULL DEFAULT '',
	platform_capabilities TEXT NOT NULL DEFAULT '[]',
	revoked_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS relay_allocations (
	relay_instance_id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL UNIQUE REFERENCES devices(device_id),
	allocation_index INTEGER NOT NULL UNIQUE,
	bind_port INTEGER NOT NULL UNIQUE,
	vhost_http_port INTEGER NOT NULL UNIQUE,
	remote_port_start INTEGER NOT NULL,
	remote_port_end INTEGER NOT NULL,
	desired_state TEXT NOT NULL,
	engine_state TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attempts (
	attempt_id TEXT PRIMARY KEY,
	enrollment_id TEXT NOT NULL REFERENCES enrollments(enrollment_id),
	device_id TEXT NOT NULL REFERENCES devices(device_id),
	request_hash BLOB NOT NULL,
	secret_hash BLOB NOT NULL,
	response_nonce BLOB NOT NULL,
	response_ciphertext BLOB NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS allocator_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	next_index INTEGER NOT NULL
);
INSERT INTO allocator_state(id, next_index)
SELECT 1, 0 WHERE NOT EXISTS (SELECT 1 FROM allocator_state WHERE id = 1);

CREATE TABLE IF NOT EXISTS rate_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	source_ip TEXT NOT NULL,
	enrollment_id TEXT NOT NULL,
	occurred_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_events_ip_time
	ON rate_events(source_ip, occurred_at);
CREATE INDEX IF NOT EXISTS rate_events_time
	ON rate_events(occurred_at);

CREATE TABLE IF NOT EXISTS audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	action TEXT NOT NULL,
	object_type TEXT NOT NULL,
	object_id TEXT NOT NULL,
	device_id TEXT NOT NULL DEFAULT '',
	relay_instance_id TEXT NOT NULL DEFAULT '',
	revision INTEGER NOT NULL DEFAULT 0,
	attempt_id TEXT NOT NULL DEFAULT '',
	task_id TEXT NOT NULL DEFAULT '',
	source_ip TEXT NOT NULL DEFAULT '',
	result TEXT NOT NULL,
	error_code TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_device_time ON audit(device_id, id);
CREATE INDEX IF NOT EXISTS audit_attempt ON audit(attempt_id);
`
