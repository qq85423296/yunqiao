package channels

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// migrateChannelSchema rebuilds the historical HTTP-only table because SQLite
// cannot remove its CHECK(type='http') constraint with ALTER TABLE. All legacy
// identifiers, domains, lifecycle flags and timestamps are copied unchanged.
func migrateChannelSchema(conn *sql.Conn) (returnErr error) {
	ctx := context.Background()
	// Acquire the write lock before inspecting the schema. A second opener must
	// re-read the migrated table instead of acting on a stale legacy snapshot.
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	var tableSQL string
	err := conn.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'channels'").Scan(&tableSQL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	columns, err := channelTableColumns(conn)
	if err != nil {
		return err
	}
	required := []string{"remote_port", "template_id", "app_id", "note", "template_version", "username_hint", "display_mode"}
	missing := false
	for _, name := range required {
		if !columns[name] {
			missing = true
			break
		}
	}
	if !missing && !strings.Contains(tableSQL, "CHECK (type = 'http')") {
		return nil
	}
	if _, err := conn.ExecContext(ctx, `CREATE TABLE channels_new (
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
	)`); err != nil {
		return err
	}
	selectColumn := func(name, fallback string) string {
		if columns[name] {
			return name
		}
		return fallback
	}
	selected := []string{
		"channel_id", "device_id", "name", "type", "local_ip", "local_port", "custom_domain",
		selectColumn("remote_port", "NULL"),
		selectColumn("template_id", "''"),
		selectColumn("template_version", "''"),
		selectColumn("username_hint", "''"),
		selectColumn("display_mode", "''"),
		selectColumn("app_id", "''"),
		selectColumn("note", "''"),
		"enabled", "created_at", "updated_at",
	}
	copySQL := fmt.Sprintf(`INSERT INTO channels_new (
		channel_id, device_id, name, type, local_ip, local_port,
		custom_domain, remote_port, template_id, template_version, username_hint, display_mode, app_id, note, enabled, created_at, updated_at
	)
	SELECT %s FROM channels`, strings.Join(selected, ", "))
	if _, err := conn.ExecContext(ctx, copySQL); err != nil {
		return fmt.Errorf("copy legacy channels: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "DROP TABLE channels"); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "ALTER TABLE channels_new RENAME TO channels"); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

func channelTableColumns(conn *sql.Conn) (map[string]bool, error) {
	rows, err := conn.QueryContext(context.Background(), "PRAGMA table_info(channels)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns[name] = true
	}
	return columns, rows.Err()
}
