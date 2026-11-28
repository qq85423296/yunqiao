package channels

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrImportConflict       = errors.New("channels: import ID already exists with different content")
	ErrImportReviewRequired = errors.New("channels: import contains unsupported or unreviewed fields")
)

// ImportDraft is the secret-free review model. Raw TOML is never persisted.
type ImportDraft struct {
	ImportID      string    `json:"import_id"`
	DeviceID      string    `json:"device_id"`
	Status        string    `json:"status"`
	Channels      []Channel `json:"channels"`
	UnknownFields []string  `json:"unknown_fields,omitempty"`
	Includes      []string  `json:"includes,omitempty"`
	SecretFields  []string  `json:"secret_fields,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	PublishedAt   time.Time `json:"published_at,omitempty"`
}

// CreateImport stores a redacted draft or returns the identical idempotent draft.
func (s *Store) CreateImport(draft ImportDraft) (ImportDraft, error) {
	if strings.TrimSpace(draft.ImportID) == "" || strings.TrimSpace(draft.DeviceID) == "" {
		return ImportDraft{}, fmt.Errorf("%w: import ID and device ID are required", ErrInvalidInput)
	}
	draft.Status = "draft"
	draft.CreatedAt = s.now().UTC()
	encoded, err := json.Marshal(draft)
	if err != nil {
		return ImportDraft{}, err
	}
	err = s.transaction(func(conn *sql.Conn) error {
		_, err := conn.ExecContext(context.Background(), `
			INSERT INTO import_drafts (import_id, device_id, status, draft_json, created_at, published_at)
			VALUES (?, ?, 'draft', ?, ?, NULL)`,
			draft.ImportID, draft.DeviceID, encoded, timeNanos(draft.CreatedAt))
		return err
	})
	if err == nil {
		return draft, nil
	}
	existing, getErr := s.GetImport(draft.DeviceID, draft.ImportID)
	if getErr != nil {
		return ImportDraft{}, err
	}
	compare := existing
	compare.CreatedAt = draft.CreatedAt
	compare.Status = draft.Status
	compare.PublishedAt = time.Time{}
	draft.PublishedAt = time.Time{}
	existingJSON, _ := json.Marshal(compare)
	newJSON, _ := json.Marshal(draft)
	if string(existingJSON) != string(newJSON) {
		return ImportDraft{}, ErrImportConflict
	}
	return existing, nil
}

// GetImport returns a redacted draft by stable device/import identity.
func (s *Store) GetImport(deviceID, importID string) (ImportDraft, error) {
	var draft ImportDraft
	var encoded []byte
	var publishedAt sql.NullInt64
	var status string
	err := s.db.QueryRow(`SELECT draft_json, status, published_at FROM import_drafts WHERE device_id = ? AND import_id = ?`, deviceID, importID).Scan(&encoded, &status, &publishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ImportDraft{}, ErrNotFound
	}
	if err != nil {
		return ImportDraft{}, err
	}
	if err := json.Unmarshal(encoded, &draft); err != nil {
		return ImportDraft{}, fmt.Errorf("decode import draft: %w", err)
	}
	draft.Status = status
	if publishedAt.Valid {
		draft.PublishedAt = fromNanos(publishedAt.Int64)
	}
	return draft, nil
}

// MarkImportPublished prevents unreviewed unknown fields and includes from
// silently entering managed configuration.
func (s *Store) MarkImportPublished(deviceID, importID string) (ImportDraft, error) {
	draft, err := s.GetImport(deviceID, importID)
	if err != nil {
		return ImportDraft{}, err
	}
	if len(draft.UnknownFields) > 0 || len(draft.Includes) > 0 {
		return ImportDraft{}, ErrImportReviewRequired
	}
	if draft.Status == "published" {
		return draft, nil
	}
	now := s.now().UTC()
	_, err = s.db.Exec(`UPDATE import_drafts SET status = 'published', published_at = ? WHERE device_id = ? AND import_id = ?`, timeNanos(now), deviceID, importID)
	if err != nil {
		return ImportDraft{}, err
	}
	draft.Status = "published"
	draft.PublishedAt = now
	return draft, nil
}
