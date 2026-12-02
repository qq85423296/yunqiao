// Package channels stores manager-owned HTTP/TCP channels, their application
// projections, immutable desired configuration revisions, observed apply
// reports and diagnostic evidence.
// It deliberately has no dependency on the control-plane device database.
package channels

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const busyTimeoutMilliseconds = 5000

var (
	// ErrNotFound identifies a missing channel, app, revision, projection or task.
	ErrNotFound = errors.New("channels: record not found")
	// ErrInvalidInput identifies malformed manager input or connector evidence.
	ErrInvalidInput = errors.New("channels: invalid input")
	// ErrChannelExists identifies a duplicate channel ID.
	ErrChannelExists = errors.New("channels: channel ID already exists")
	// ErrDomainConflict identifies an enabled custom domain already in use.
	ErrDomainConflict = errors.New("channels: enabled custom domain already exists")
	// ErrUnsupportedChannelType identifies a protocol outside this schema.
	ErrUnsupportedChannelType = fmt.Errorf("%w: unsupported channel type", ErrInvalidInput)
	// ErrPortConflict identifies an instance port already leased by another channel.
	ErrPortConflict = errors.New("channels: remote port is already leased")
	// ErrPortOutOfRange identifies a requested port outside the device allocation.
	ErrPortOutOfRange = fmt.Errorf("%w: remote port is outside the device pool", ErrInvalidInput)
	// ErrPortPoolExhausted identifies an allocation with no free port.
	ErrPortPoolExhausted = errors.New("channels: remote port pool is exhausted")
	// ErrPortRangeRequired identifies a TCP mutation without relay pool metadata.
	ErrPortRangeRequired = fmt.Errorf("%w: TCP relay port range is required", ErrInvalidInput)
	// ErrPortLeaseState identifies an unsafe lease state transition or release.
	ErrPortLeaseState = errors.New("channels: invalid port lease state")
	// ErrOperationConflict identifies reuse of an operation ID with another payload.
	ErrOperationConflict = errors.New("channels: operation ID already exists with different content")
	// ErrRevisionConflict identifies a gap, reuse or other invalid revision.
	ErrRevisionConflict = errors.New("channels: revision is not the next device revision")
	// ErrTaskLeased identifies a live lease owned by another agent boot.
	ErrTaskLeased = errors.New("channels: diagnostic task is leased")
	// ErrTaskComplete identifies an attempt to lease a terminal task.
	ErrTaskComplete = errors.New("channels: diagnostic task is complete")
)

// Store owns the SQLite connection pool. The pool is intentionally limited to
// one connection because foreign_keys and other PRAGMAs are connection scoped.
type Store struct {
	db     *sql.DB
	ownsDB bool
	now    func() time.Time
}

// Open creates or opens an independent SQLite file. The database is chmod 0600
// and newly created parent directories are chmod 0700.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: SQLite path is required", ErrInvalidInput)
	}
	parent := filepath.Dir(path)
	if parent != "." {
		if err := os.MkdirAll(parent, 0700); err != nil {
			return nil, fmt.Errorf("create channels SQLite directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open channels SQLite: %w", err)
	}
	store, err := openDB(db, true)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("restrict channels SQLite permissions: %w", err)
	}
	return store, nil
}

// OpenDB initializes the schema on a caller-provided SQLite connection. Close
// does not close that DB; the caller retains ownership. The DB is restricted to
// one open connection so the verified PRAGMAs apply to every operation.
func OpenDB(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil SQLite DB", ErrInvalidInput)
	}
	return openDB(db, false)
}

func openDB(db *sql.DB, ownsDB bool) (*Store, error) {
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	store := &Store{db: db, ownsDB: ownsDB, now: time.Now}
	if err := store.initialize(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) initialize() error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire channels SQLite connection: %w", err)
	}
	defer conn.Close()
	for _, statement := range []string{
		"PRAGMA foreign_keys = ON",
		fmt.Sprintf("PRAGMA busy_timeout = %d", busyTimeoutMilliseconds),
		"PRAGMA synchronous = NORMAL",
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("configure channels SQLite: %w", err)
		}
	}
	var journalMode string
	journalDeadline := time.Now().Add(time.Duration(busyTimeoutMilliseconds) * time.Millisecond)
	for {
		err = conn.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&journalMode)
		if err == nil {
			break
		}
		message := strings.ToLower(err.Error())
		if (!strings.Contains(message, "locked") && !strings.Contains(message, "busy")) || time.Now().After(journalDeadline) {
			return fmt.Errorf("enable channels SQLite WAL: %w", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if journalMode != "wal" {
		return fmt.Errorf("channels SQLite journal mode = %q, want wal", journalMode)
	}
	var foreignKeys, busyTimeout int
	if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("verify channels SQLite foreign keys: %w", err)
	}
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		return fmt.Errorf("verify channels SQLite busy timeout: %w", err)
	}
	if foreignKeys != 1 || busyTimeout != busyTimeoutMilliseconds {
		return fmt.Errorf("channels SQLite PRAGMA verification failed: foreign_keys=%d busy_timeout=%d", foreignKeys, busyTimeout)
	}
	if err := migrateChannelSchema(conn); err != nil {
		return fmt.Errorf("migrate channels SQLite schema: %w", err)
	}
	if _, err := conn.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("initialize channels SQLite schema: %w", err)
	}
	if err := backfillApps(conn); err != nil {
		return fmt.Errorf("backfill channel applications: %w", err)
	}
	return nil
}

// Close releases resources opened by Open. For OpenDB it leaves the caller's DB
// open, and is safe to call more than once.
func (s *Store) Close() error {
	if s == nil || s.db == nil || !s.ownsDB {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// transaction executes fn in BEGIN IMMEDIATE, ensuring the version check and
// subsequent insert share one SQLite write transaction even across processes.
func (s *Store) transaction(fn func(*sql.Conn) error) (err error) {
	if s == nil || s.db == nil {
		return sql.ErrConnDone
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin channels SQLite transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("commit channels SQLite transaction: %w", err)
	}
	committed = true
	return nil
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

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

const schema = `
CREATE TABLE IF NOT EXISTS channels (
	channel_id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL,
	name TEXT NOT NULL,
	type TEXT NOT NULL CHECK (type IN ('http', 'tcp')),
	local_ip TEXT NOT NULL,
	local_port INTEGER NOT NULL CHECK (local_port BETWEEN 1 AND 65535),
	custom_domain TEXT NOT NULL DEFAULT '',
	remote_port INTEGER CHECK (remote_port BETWEEN 1 AND 65535),
	template_id TEXT NOT NULL DEFAULT '',
	template_version TEXT NOT NULL DEFAULT '',
	username_hint TEXT NOT NULL DEFAULT '',
	display_mode TEXT NOT NULL DEFAULT '',
	app_id TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	CHECK (
		(type = 'http' AND custom_domain <> '' AND remote_port IS NULL) OR
		(type = 'tcp' AND custom_domain = '' AND remote_port IS NOT NULL)
	)
);
CREATE UNIQUE INDEX IF NOT EXISTS channels_enabled_custom_domain
	ON channels(custom_domain) WHERE enabled = 1 AND type = 'http';
CREATE INDEX IF NOT EXISTS channels_device_order
	ON channels(device_id, created_at, channel_id);
CREATE UNIQUE INDEX IF NOT EXISTS channels_unique_app_id
	ON channels(app_id) WHERE app_id <> '';

CREATE TABLE IF NOT EXISTS apps (
	id TEXT PRIMARY KEY NOT NULL,
	device_id TEXT NOT NULL,
	channel_id TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	template_id TEXT NOT NULL DEFAULT '',
	template_version TEXT NOT NULL DEFAULT '',
	launch_kind TEXT NOT NULL CHECK (launch_kind IN ('browser', 'endpoint', 'command', 'file')),
	config_json TEXT NOT NULL,
	sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order BETWEEN -1000000 AND 1000000),
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS apps_device_order
	ON apps(device_id, created_at, id);
CREATE TABLE IF NOT EXISTS app_preferences (
	app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE ON UPDATE CASCADE,
	subject_id TEXT NOT NULL DEFAULT 'admin',
	favorite INTEGER NOT NULL DEFAULT 0 CHECK (favorite IN (0, 1)),
	sort_order INTEGER CHECK (sort_order BETWEEN -1000000 AND 1000000),
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (app_id, subject_id)
);

CREATE TABLE IF NOT EXISTS port_leases (
	instance_id TEXT NOT NULL,
	port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
	channel_id TEXT NOT NULL,
	state TEXT NOT NULL CHECK (state IN ('reserved', 'applying', 'active', 'failed', 'releasing')),
	operation_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (instance_id, port)
);
CREATE INDEX IF NOT EXISTS port_leases_channel
	ON port_leases(channel_id, port);
CREATE INDEX IF NOT EXISTS port_leases_state
	ON port_leases(instance_id, state, port);

CREATE TABLE IF NOT EXISTS channel_operations (
	operation_id TEXT PRIMARY KEY,
	request_hash TEXT NOT NULL,
	change_json BLOB NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS channel_operations_expiry
	ON channel_operations(created_at);

CREATE TABLE IF NOT EXISTS config_revisions (
	device_id TEXT NOT NULL,
	revision INTEGER NOT NULL CHECK (revision > 0),
	envelope_json BLOB NOT NULL,
	config_hash TEXT NOT NULL,
	rollback_of INTEGER,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (device_id, revision),
	FOREIGN KEY (device_id, rollback_of)
		REFERENCES config_revisions(device_id, revision)
);
CREATE INDEX IF NOT EXISTS config_revisions_device_latest
	ON config_revisions(device_id, revision DESC);

CREATE TABLE IF NOT EXISTS apply_reports (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id TEXT NOT NULL,
	agent_boot_id TEXT NOT NULL,
	report_seq INTEGER NOT NULL,
	attempt_id TEXT NOT NULL,
	desired_revision INTEGER NOT NULL,
	observed_revision INTEGER NOT NULL,
	report_json BLOB NOT NULL,
	received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS apply_reports_device_history
	ON apply_reports(device_id, id);
CREATE INDEX IF NOT EXISTS apply_reports_device_boot_seq
	ON apply_reports(device_id, agent_boot_id, report_seq);

CREATE TABLE IF NOT EXISTS device_projection (
	device_id TEXT PRIMARY KEY,
	agent_boot_id TEXT NOT NULL,
	report_seq INTEGER NOT NULL,
	observed_revision INTEGER NOT NULL,
	effective_hash TEXT NOT NULL,
	apply_state TEXT NOT NULL,
	last_error TEXT NOT NULL,
	reported_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS diagnostic_tasks (
	task_id TEXT PRIMARY KEY,
	type TEXT NOT NULL,
	device_id TEXT NOT NULL,
	channel_id TEXT NOT NULL,
	attempt INTEGER NOT NULL CHECK (attempt > 0),
	lease_expires_at INTEGER NOT NULL,
	timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds > 0),
	status TEXT NOT NULL,
	agent_boot_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS diagnostic_tasks_pending
	ON diagnostic_tasks(device_id, status, lease_expires_at, created_at);

CREATE TABLE IF NOT EXISTS diagnostic_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id TEXT NOT NULL REFERENCES diagnostic_tasks(task_id) ON DELETE CASCADE,
	channel_id TEXT NOT NULL,
	attempt INTEGER NOT NULL,
	observer TEXT NOT NULL,
	stage INTEGER NOT NULL CHECK (stage BETWEEN 1 AND 5),
	source TEXT NOT NULL,
	observed_at INTEGER NOT NULL,
	status TEXT NOT NULL,
	check_json BLOB NOT NULL,
	late INTEGER NOT NULL CHECK (late IN (0, 1)),
	received_at INTEGER NOT NULL,
	UNIQUE (task_id, observer, stage)
);
CREATE INDEX IF NOT EXISTS diagnostic_results_task_stage
	ON diagnostic_results(task_id, stage, observer, id);

CREATE TABLE IF NOT EXISTS import_drafts (
	import_id TEXT NOT NULL,
	device_id TEXT NOT NULL,
	status TEXT NOT NULL,
	draft_json BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	published_at INTEGER,
	PRIMARY KEY (import_id, device_id)
);
CREATE INDEX IF NOT EXISTS import_drafts_device
	ON import_drafts(device_id, status, created_at);
`
