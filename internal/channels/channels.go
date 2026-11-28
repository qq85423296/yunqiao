package channels

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"yunqiao/internal/endpoint"
)

// Channel is manager-owned desired state. It intentionally contains no
// observed revision, effective hash or health field.
type Channel struct {
	ChannelID    string    `json:"channel_id"`
	DeviceID     string    `json:"device_id"`
	Name         string    `json:"name"`
	Type         string    `json:"type"`
	LocalIP      string    `json:"local_ip"`
	LocalPort    int       `json:"local_port"`
	CustomDomain string    `json:"custom_domain"`
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Change is the desired snapshot a manager should render and publish. Revision
// is one greater than the latest persisted ConfigEnvelope for the device.
// Consecutive mutations made before publication intentionally share that next
// revision; publish the latest snapshot before another mutation when every
// change needs its own revision. Mutations never claim agent observation.
type Change struct {
	Channels []Channel `json:"channels"`
	Revision uint64    `json:"revision"`
}

// Create stores a new desired channel and returns the device's current list.
func (s *Store) Create(channel Channel) (Change, error) {
	normalized, err := normalizeChannel(channel)
	if err != nil {
		return Change{}, err
	}
	var change Change
	err = s.transaction(func(conn *sql.Conn) error {
		now := s.now().UTC()
		normalized.CreatedAt = now
		normalized.UpdatedAt = now
		if err := s.checkDomain(conn, normalized, ""); err != nil {
			return err
		}
		_, err := conn.ExecContext(context.Background(), `
			INSERT INTO channels (
				channel_id, device_id, name, type, local_ip, local_port,
				custom_domain, enabled, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			normalized.ChannelID, normalized.DeviceID, normalized.Name,
			normalized.Type, normalized.LocalIP, normalized.LocalPort,
			normalized.CustomDomain, boolInt(normalized.Enabled),
			timeNanos(normalized.CreatedAt), timeNanos(normalized.UpdatedAt),
		)
		if err != nil {
			return classifyChannelError(err)
		}
		return buildChange(conn, normalized.DeviceID, &change)
	})
	return change, err
}

// Update replaces the mutable desired fields. DeviceID and CreatedAt are
// immutable so one update cannot silently move configuration across devices.
func (s *Store) Update(channel Channel) (Change, error) {
	normalized, err := normalizeChannel(channel)
	if err != nil {
		return Change{}, err
	}
	var change Change
	err = s.transaction(func(conn *sql.Conn) error {
		existing, err := getChannel(conn, normalized.ChannelID)
		if err != nil {
			return err
		}
		if existing.DeviceID != normalized.DeviceID {
			return fmt.Errorf("%w: channel device is immutable", ErrInvalidInput)
		}
		if err := s.checkDomain(conn, normalized, normalized.ChannelID); err != nil {
			return err
		}
		normalized.CreatedAt = existing.CreatedAt
		normalized.UpdatedAt = s.now().UTC()
		result, err := conn.ExecContext(context.Background(), `
			UPDATE channels SET name = ?, type = ?, local_ip = ?, local_port = ?,
				custom_domain = ?, enabled = ?, updated_at = ?
			WHERE channel_id = ? AND device_id = ?`,
			normalized.Name, normalized.Type, normalized.LocalIP,
			normalized.LocalPort, normalized.CustomDomain,
			boolInt(normalized.Enabled), timeNanos(normalized.UpdatedAt),
			normalized.ChannelID, normalized.DeviceID,
		)
		if err != nil {
			return classifyChannelError(err)
		}
		if affected, err := result.RowsAffected(); err != nil {
			return err
		} else if affected != 1 {
			return ErrNotFound
		}
		return buildChange(conn, normalized.DeviceID, &change)
	})
	return change, err
}

// Enable activates a channel and enforces the enabled-domain uniqueness rule.
func (s *Store) Enable(channelID string) (Change, error) {
	return s.setEnabled(channelID, true)
}

// Disable deactivates a channel without asserting that an agent applied it.
func (s *Store) Disable(channelID string) (Change, error) {
	return s.setEnabled(channelID, false)
}

func (s *Store) setEnabled(channelID string, enabled bool) (Change, error) {
	channelID = strings.TrimSpace(channelID)
	if channelID == "" {
		return Change{}, fmt.Errorf("%w: channel ID is required", ErrInvalidInput)
	}
	var change Change
	err := s.transaction(func(conn *sql.Conn) error {
		existing, err := getChannel(conn, channelID)
		if err != nil {
			return err
		}
		candidate := existing
		candidate.Enabled = enabled
		if err := s.checkDomain(conn, candidate, channelID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(context.Background(), `
			UPDATE channels SET enabled = ?, updated_at = ? WHERE channel_id = ?`,
			boolInt(enabled), timeNanos(s.now().UTC()), channelID,
		); err != nil {
			return classifyChannelError(err)
		}
		return buildChange(conn, existing.DeviceID, &change)
	})
	return change, err
}

// Delete removes desired state. Historical configurations, apply reports and
// diagnostic evidence are intentionally retained.
func (s *Store) Delete(channelID string) (Change, error) {
	channelID = strings.TrimSpace(channelID)
	if channelID == "" {
		return Change{}, fmt.Errorf("%w: channel ID is required", ErrInvalidInput)
	}
	var change Change
	err := s.transaction(func(conn *sql.Conn) error {
		existing, err := getChannel(conn, channelID)
		if err != nil {
			return err
		}
		result, err := conn.ExecContext(context.Background(),
			"DELETE FROM channels WHERE channel_id = ?", channelID)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil {
			return err
		} else if affected != 1 {
			return ErrNotFound
		}
		return buildChange(conn, existing.DeviceID, &change)
	})
	return change, err
}

// List returns channels ordered by creation time and ID. An empty deviceID
// lists every device; otherwise only that device's desired channels are returned.
func (s *Store) List(deviceID string) ([]Channel, error) {
	if s == nil || s.db == nil {
		return nil, sql.ErrConnDone
	}
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return listChannels(conn, strings.TrimSpace(deviceID))
}

func normalizeChannel(channel Channel) (Channel, error) {
	channel.ChannelID = strings.TrimSpace(channel.ChannelID)
	channel.DeviceID = strings.TrimSpace(channel.DeviceID)
	channel.Name = strings.TrimSpace(channel.Name)
	channel.Type = strings.ToLower(strings.TrimSpace(channel.Type))
	channel.LocalIP = strings.TrimSpace(channel.LocalIP)
	if channel.ChannelID == "" || channel.DeviceID == "" || channel.Name == "" {
		return Channel{}, fmt.Errorf("%w: channel ID, device ID and name are required", ErrInvalidInput)
	}
	if !validText(channel.ChannelID) || !validText(channel.DeviceID) || !validText(channel.Name) {
		return Channel{}, fmt.Errorf("%w: channel text contains invalid characters", ErrInvalidInput)
	}
	if channel.Type != "http" {
		return Channel{}, fmt.Errorf("%w: only HTTP channels are supported", ErrInvalidInput)
	}
	parsedIP := net.ParseIP(channel.LocalIP)
	if parsedIP == nil {
		return Channel{}, fmt.Errorf("%w: invalid local IP", ErrInvalidInput)
	}
	channel.LocalIP = parsedIP.String()
	if channel.LocalPort < 1 || channel.LocalPort > 65535 {
		return Channel{}, fmt.Errorf("%w: local port must be between 1 and 65535", ErrInvalidInput)
	}
	domain, err := normalizeDomain(channel.CustomDomain)
	if err != nil {
		return Channel{}, err
	}
	channel.CustomDomain = domain
	channel.CreatedAt = channel.CreatedAt.UTC()
	channel.UpdatedAt = channel.UpdatedAt.UTC()
	return channel, nil
}

func validText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func normalizeDomain(value string) (string, error) {
	parsed, err := endpoint.ParseCustomDomain(value)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return parsed.Canonical, nil
}

func (s *Store) checkDomain(conn *sql.Conn, channel Channel, excludeChannelID string) error {
	if !channel.Enabled {
		return nil
	}
	query := "SELECT channel_id FROM channels WHERE enabled = 1 AND custom_domain = ?"
	args := []interface{}{channel.CustomDomain}
	if excludeChannelID != "" {
		query += " AND channel_id <> ?"
		args = append(args, excludeChannelID)
	}
	query += " LIMIT 1"
	var conflict string
	err := conn.QueryRowContext(context.Background(), query, args...).Scan(&conflict)
	if err == nil {
		return fmt.Errorf("%w: %s", ErrDomainConflict, channel.CustomDomain)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func classifyChannelError(err error) error {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "unique constraint") && strings.Contains(message, "custom_domain"):
		return fmt.Errorf("%w: %v", ErrDomainConflict, err)
	case strings.Contains(message, "unique constraint") && strings.Contains(message, "channel_id"):
		return fmt.Errorf("%w: %v", ErrChannelExists, err)
	default:
		return err
	}
}

const channelColumns = `channel_id, device_id, name, type, local_ip, local_port,
	custom_domain, enabled, created_at, updated_at`

func getChannel(conn *sql.Conn, channelID string) (Channel, error) {
	row := conn.QueryRowContext(context.Background(),
		"SELECT "+channelColumns+" FROM channels WHERE channel_id = ?", channelID)
	channel, err := scanChannel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Channel{}, ErrNotFound
	}
	return channel, err
}

func listChannels(conn *sql.Conn, deviceID string) ([]Channel, error) {
	query := "SELECT " + channelColumns + " FROM channels"
	args := []interface{}{}
	if deviceID != "" {
		query += " WHERE device_id = ?"
		args = append(args, deviceID)
	}
	query += " ORDER BY created_at, channel_id"
	rows, err := conn.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels := make([]Channel, 0)
	for rows.Next() {
		channel, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		channels = append(channels, channel)
	}
	return channels, rows.Err()
}

type scanner interface {
	Scan(destination ...interface{}) error
}

func scanChannel(row scanner) (Channel, error) {
	var channel Channel
	var enabled, createdAt, updatedAt int64
	err := row.Scan(&channel.ChannelID, &channel.DeviceID, &channel.Name,
		&channel.Type, &channel.LocalIP, &channel.LocalPort,
		&channel.CustomDomain, &enabled, &createdAt, &updatedAt)
	if err != nil {
		return Channel{}, err
	}
	channel.Enabled = enabled != 0
	channel.CreatedAt = fromNanos(createdAt)
	channel.UpdatedAt = fromNanos(updatedAt)
	return channel, nil
}

func buildChange(conn *sql.Conn, deviceID string, change *Change) error {
	channels, err := listChannels(conn, deviceID)
	if err != nil {
		return err
	}
	revision, err := nextRevision(conn, deviceID)
	if err != nil {
		return err
	}
	change.Channels = channels
	change.Revision = revision
	return nil
}
