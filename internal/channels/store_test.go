package channels

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenDBVerifiesPragmasAndRequiredTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "open-db.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := OpenDB(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for query, expected := range map[string]int{
		"PRAGMA foreign_keys": 1,
		"PRAGMA busy_timeout": busyTimeoutMilliseconds,
	} {
		var actual int
		if err := db.QueryRow(query).Scan(&actual); err != nil {
			t.Fatal(err)
		}
		if actual != expected {
			t.Fatalf("%s = %d, want %d", query, actual, expected)
		}
	}
	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal mode = %q", journalMode)
	}
	for _, table := range []string{
		"channels", "apps", "app_preferences", "config_revisions", "apply_reports", "device_projection",
		"diagnostic_tasks", "diagnostic_results",
	} {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("required table %s missing", table)
		}
	}
}

func TestOpenRestrictsDatabaseFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("database permissions = %04o, want 0600", info.Mode().Perm())
	}
}
