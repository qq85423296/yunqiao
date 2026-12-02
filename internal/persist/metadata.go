package persist

import (
	"database/sql"
	"encoding/json"
	"fmt"
)

// ensureDeviceMetadataColumns upgrades existing manager databases in a write
// transaction, rechecking under the lock so concurrent openers cannot repeat ALTER.
func (s *Store) ensureDeviceMetadataColumns() error {
	if _, err := s.db.Exec("BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec("ROLLBACK")
		}
	}()
	columns, err := deviceMetadataColumns(s.db)
	if err != nil {
		return err
	}
	for _, addition := range []struct {
		name string
		ddl  string
	}{
		{name: "agent_version", ddl: "ALTER TABLE devices ADD COLUMN agent_version TEXT NOT NULL DEFAULT ''"},
		{name: "capabilities", ddl: "ALTER TABLE devices ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]'"},
		{name: "service_state", ddl: "ALTER TABLE devices ADD COLUMN service_state TEXT NOT NULL DEFAULT ''"},
	} {
		if columns[addition.name] {
			continue
		}
		if _, err := s.db.Exec(addition.ddl); err != nil {
			return fmt.Errorf("add device metadata column %s: %w", addition.name, err)
		}
	}
	if _, err := s.db.Exec("COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

func deviceMetadataColumns(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(devices)")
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

// UpdateAgentMetadata stores only secret-free connector contract metadata.
func (s *Store) UpdateAgentMetadata(deviceID, agentVersion string, capabilities []string, serviceState string) error {
	encoded, err := json.Marshal(capabilities)
	if err != nil {
		return err
	}
	result, err := s.db.Exec(`
		UPDATE devices SET agent_version = ?, capabilities = ?, service_state = ? WHERE device_id = ?`,
		agentVersion, string(encoded), serviceState, deviceID)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return err
	} else if affected != 1 {
		return ErrDeviceNotFound
	}
	return nil
}
