package channels

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const defaultAppSubjectID = "admin"

// AppRecord is the manager-facing projection of a channel and the admin's
// preferences. ConfigJSON contains only a fixed allowlist of launch metadata;
// credentials and connector/data-plane tokens are never part of this record.
type AppRecord struct {
	ID              string    `json:"id"`
	DeviceID        string    `json:"device_id"`
	ChannelID       string    `json:"channel_id"`
	Name            string    `json:"name"`
	TemplateID      string    `json:"template_id"`
	TemplateVersion string    `json:"template_version"`
	LaunchKind      string    `json:"launch_kind"`
	ConfigJSON      string    `json:"config_json"`
	SortOrder       int64     `json:"sort_order"`
	Favorite        bool      `json:"favorite"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// AppIDForChannel derives a stable, random-looking identity without using the
// channel's name or target. Existing non-empty app IDs are never regenerated.
func AppIDForChannel(channelID string) string {
	digest := sha256.Sum256([]byte("yunqiao-app\x00" + strings.TrimSpace(channelID)))
	return "app_" + hex.EncodeToString(digest[:16])
}

// ListApps returns all applications with the admin preference overlaid. The
// effective sort order, creation time and ID make pagination order stable.
func (s *Store) ListApps() ([]AppRecord, error) {
	if s == nil || s.db == nil {
		return nil, sql.ErrConnDone
	}
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	rows, err := conn.QueryContext(context.Background(), appSelect+`
		ORDER BY sort_order, apps.created_at, apps.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := make([]AppRecord, 0)
	for rows.Next() {
		app, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

// GetApp returns one application with the admin preference overlaid.
func (s *Store) GetApp(id string) (AppRecord, error) {
	if s == nil || s.db == nil {
		return AppRecord{}, sql.ErrConnDone
	}
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return AppRecord{}, err
	}
	defer conn.Close()
	return getApp(conn, strings.TrimSpace(id))
}

// SetAppPreference updates only the supplied admin preference fields. A nil
// preference sort order leaves the app's base sort order effective.
func (s *Store) SetAppPreference(id string, favorite *bool, sortOrder *int64) (AppRecord, error) {
	id = strings.TrimSpace(id)
	if sortOrder != nil && (*sortOrder < -1000000 || *sortOrder > 1000000) {
		return AppRecord{}, fmt.Errorf("%w: app sort order must be between -1000000 and 1000000", ErrInvalidInput)
	}
	if favorite == nil && sortOrder == nil {
		return s.GetApp(id)
	}
	var app AppRecord
	err := s.transaction(func(conn *sql.Conn) error {
		if _, err := getApp(conn, id); err != nil {
			return err
		}
		var favoriteValue interface{}
		if favorite != nil {
			favoriteValue = boolInt(*favorite)
		}
		var sortOrderValue interface{}
		if sortOrder != nil {
			sortOrderValue = *sortOrder
		}
		now := timeNanos(s.now().UTC())
		_, err := conn.ExecContext(context.Background(), `
			INSERT INTO app_preferences (app_id, subject_id, favorite, sort_order, updated_at)
			VALUES (?, ?, COALESCE(?, 0), ?, ?)
			ON CONFLICT(app_id, subject_id) DO UPDATE SET
				favorite = COALESCE(?, app_preferences.favorite),
				sort_order = COALESCE(?, app_preferences.sort_order),
				updated_at = excluded.updated_at`,
			id, defaultAppSubjectID, favoriteValue, sortOrderValue, now, favoriteValue, sortOrderValue,
		)
		if err != nil {
			return err
		}
		app, err = getApp(conn, id)
		return err
	})
	return app, err
}

const appSelect = `SELECT apps.id, apps.device_id, apps.channel_id, apps.name,
	apps.template_id, apps.template_version, apps.launch_kind, apps.config_json,
	COALESCE(app_preferences.sort_order, apps.sort_order) AS sort_order,
	COALESCE(app_preferences.favorite, 0) AS favorite,
	apps.created_at, apps.updated_at
	FROM apps LEFT JOIN app_preferences
		ON app_preferences.app_id = apps.id AND app_preferences.subject_id = 'admin'`

func getApp(conn *sql.Conn, id string) (AppRecord, error) {
	app, err := scanApp(conn.QueryRowContext(context.Background(), appSelect+` WHERE apps.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AppRecord{}, ErrNotFound
	}
	return app, err
}

func scanApp(row scanner) (AppRecord, error) {
	var app AppRecord
	var favorite, createdAt, updatedAt int64
	if err := row.Scan(&app.ID, &app.DeviceID, &app.ChannelID, &app.Name,
		&app.TemplateID, &app.TemplateVersion, &app.LaunchKind, &app.ConfigJSON,
		&app.SortOrder, &favorite, &createdAt, &updatedAt); err != nil {
		return AppRecord{}, err
	}
	app.Favorite = favorite != 0
	app.CreatedAt = fromNanos(createdAt)
	app.UpdatedAt = fromNanos(updatedAt)
	return app, nil
}

func appLaunchKind(channel Channel) string {
	if channel.Type == "http" {
		return "browser"
	}
	switch channel.TemplateID {
	case "ssh":
		return "command"
	case "rdp":
		return "file"
	default:
		return "endpoint"
	}
}

func appConfig(channel Channel) (string, error) {
	// Keep this allowlist deliberately small. In particular, channel notes and
	// any future credential-bearing fields must not be serialized wholesale.
	config := struct {
		UsernameHint string `json:"username_hint,omitempty"`
		DisplayMode  string `json:"display_mode,omitempty"`
	}{
		UsernameHint: channel.UsernameHint,
		DisplayMode:  channel.DisplayMode,
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("encode app config: %w", err)
	}
	return string(encoded), nil
}

func ensureGeneratedAppID(channel Channel) Channel {
	if channel.AppID == "" {
		channel.AppID = AppIDForChannel(channel.ChannelID)
	}
	return channel
}

func upsertApp(conn *sql.Conn, channel Channel) error {
	config, err := appConfig(channel)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(context.Background(), `
		INSERT INTO apps (
			id, device_id, channel_id, name, template_id, template_version,
			launch_kind, config_json, sort_order, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
		ON CONFLICT(channel_id) DO UPDATE SET
			id = excluded.id,
			device_id = excluded.device_id,
			name = excluded.name,
			template_id = excluded.template_id,
			template_version = excluded.template_version,
			launch_kind = excluded.launch_kind,
			config_json = excluded.config_json,
			updated_at = excluded.updated_at`,
		channel.AppID, channel.DeviceID, channel.ChannelID, channel.Name,
		channel.TemplateID, channel.TemplateVersion, appLaunchKind(channel), config,
		timeNanos(channel.CreatedAt), timeNanos(channel.UpdatedAt),
	)
	return err
}

func deleteApp(conn *sql.Conn, channelID string) error {
	if _, err := conn.ExecContext(context.Background(), `
		DELETE FROM app_preferences WHERE app_id IN (SELECT id FROM apps WHERE channel_id = ?)`, channelID); err != nil {
		return err
	}
	_, err := conn.ExecContext(context.Background(), "DELETE FROM apps WHERE channel_id = ?", channelID)
	return err
}

func backfillApps(conn *sql.Conn) (returnErr error) {
	ctx := context.Background()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	rows, err := conn.QueryContext(ctx, "SELECT "+channelColumns+" FROM channels ORDER BY channel_id")
	if err != nil {
		return err
	}
	channels := make([]Channel, 0)
	for rows.Next() {
		channel, err := scanChannel(rows)
		if err != nil {
			rows.Close()
			return err
		}
		channels = append(channels, channel)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, channel := range channels {
		originalAppID := channel.AppID
		if originalAppID == "" {
			// A partially upgraded database may already have the app row even when
			// the denormalized channel app_id still needs repair.
			err := conn.QueryRowContext(ctx, "SELECT id FROM apps WHERE channel_id = ?", channel.ChannelID).Scan(&channel.AppID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		channel = ensureGeneratedAppID(channel)
		if originalAppID == "" {
			if _, err := conn.ExecContext(ctx, "UPDATE channels SET app_id = ? WHERE channel_id = ?", channel.AppID, channel.ChannelID); err != nil {
				return classifyChannelError(err)
			}
		}
		if err := upsertApp(conn, channel); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}
