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

	"yunqiao/internal/apps"
	"yunqiao/internal/endpoint"
	"yunqiao/internal/syncmodel"
)

// Channel is manager-owned desired state. It intentionally contains no
// observed revision, effective hash or health field.
type Channel struct {
	ChannelID       string    `json:"channel_id"`
	DeviceID        string    `json:"device_id"`
	Name            string    `json:"name"`
	Type            string    `json:"type"`
	LocalIP         string    `json:"local_ip"`
	LocalPort       int       `json:"local_port"`
	CustomDomain    string    `json:"custom_domain"`
	RemotePort      *int      `json:"remote_port,omitempty"`
	TemplateID      string    `json:"template_id,omitempty"`
	TemplateVersion string    `json:"template_version,omitempty"`
	UsernameHint    string    `json:"username_hint,omitempty"`
	DisplayMode     string    `json:"display_mode,omitempty"`
	AppID           string    `json:"app_id,omitempty"`
	Note            string    `json:"note,omitempty"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Change is the desired snapshot a manager should render and publish. Revision
// is one greater than the latest persisted ConfigEnvelope for the device.
// Consecutive mutations made before publication intentionally share that next
// revision; publish the latest snapshot before another mutation when every
// change needs its own revision. Mutations never claim agent observation.
type Change struct {
	Channels    []Channel                 `json:"channels"`
	Revision    uint64                    `json:"revision"`
	Envelope    *syncmodel.ConfigEnvelope `json:"-"`
	OperationID string                    `json:"operation_id,omitempty"`
}

// Create stores a new desired HTTP channel. TCP callers use Apply with a relay
// allocation so the port lease and channel share one transaction.
func (s *Store) Create(channel Channel) (Change, error) {
	return s.Apply(Command{Action: MutationCreate, Channel: channel})
}

// Update replaces the mutable desired fields. DeviceID and CreatedAt are
// immutable so one update cannot silently move configuration across devices.
func (s *Store) Update(channel Channel) (Change, error) {
	return s.Apply(Command{Action: MutationUpdate, Channel: channel})
}

// Enable activates a channel and enforces the enabled-domain uniqueness rule.
func (s *Store) Enable(channelID string) (Change, error) {
	return s.Apply(Command{Action: MutationEnable, Channel: Channel{ChannelID: channelID}})
}

// Disable deactivates a channel without asserting that an agent applied it.
func (s *Store) Disable(channelID string) (Change, error) {
	return s.Apply(Command{Action: MutationDisable, Channel: Channel{ChannelID: channelID}})
}

// Delete removes desired state. Historical configurations, apply reports and
// diagnostic evidence are intentionally retained. TCP leases enter releasing
// and remain until the manager verifies that their old listener is gone.
func (s *Store) Delete(channelID string) (Change, error) {
	return s.Apply(Command{Action: MutationDelete, Channel: Channel{ChannelID: channelID}})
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
	if channel.Type == "" {
		channel.Type = "http"
	}
	channel.LocalIP = strings.TrimSpace(channel.LocalIP)
	channel.TemplateID = strings.TrimSpace(channel.TemplateID)
	channel.TemplateVersion = strings.TrimSpace(channel.TemplateVersion)
	channel.UsernameHint = strings.TrimSpace(channel.UsernameHint)
	channel.DisplayMode = strings.TrimSpace(channel.DisplayMode)
	channel.AppID = strings.TrimSpace(channel.AppID)
	channel.Note = strings.TrimSpace(channel.Note)
	if channel.ChannelID == "" || channel.DeviceID == "" || channel.Name == "" {
		return Channel{}, fmt.Errorf("%w: channel ID, device ID and name are required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(channel.Name) > 64 {
		return Channel{}, fmt.Errorf("%w: channel name must contain 1 to 64 characters", ErrInvalidInput)
	}
	if !validText(channel.ChannelID) || !validText(channel.DeviceID) || !validText(channel.Name) ||
		!validText(channel.TemplateID) || !validText(channel.TemplateVersion) || !validText(channel.UsernameHint) || !validText(channel.DisplayMode) || !validText(channel.AppID) || !validText(channel.Note) {
		return Channel{}, fmt.Errorf("%w: channel text contains invalid characters", ErrInvalidInput)
	}
	if utf8.RuneCountInString(channel.TemplateVersion) > 32 || utf8.RuneCountInString(channel.UsernameHint) > 64 || utf8.RuneCountInString(channel.DisplayMode) > 16 {
		return Channel{}, fmt.Errorf("%w: template metadata is too long", ErrInvalidInput)
	}
	if channel.TemplateID == "" && (channel.TemplateVersion != "" || channel.UsernameHint != "" || channel.DisplayMode != "") {
		return Channel{}, fmt.Errorf("%w: template metadata requires template_id", ErrInvalidInput)
	}
	if channel.UsernameHint != "" && channel.TemplateID != "ssh" && channel.TemplateID != "rdp" {
		return Channel{}, fmt.Errorf("%w: username_hint requires an SSH or RDP template", ErrInvalidInput)
	}
	switch channel.TemplateID {
	case "ssh":
		if err := apps.ValidateSSHUsername(channel.UsernameHint); err != nil {
			return Channel{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	case "rdp":
		if err := apps.ValidateRDPUsername(channel.UsernameHint); err != nil {
			return Channel{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if channel.DisplayMode != "" && channel.DisplayMode != "windowed" && channel.DisplayMode != "fullscreen" {
			return Channel{}, fmt.Errorf("%w: invalid RDP display mode", ErrInvalidInput)
		}
	default:
		if channel.DisplayMode != "" {
			return Channel{}, fmt.Errorf("%w: display_mode is only valid for the RDP template", ErrInvalidInput)
		}
	}
	if channel.Type != "http" && channel.Type != "tcp" {
		return Channel{}, fmt.Errorf("%w: %s", ErrUnsupportedChannelType, channel.Type)
	}
	parsedIP := net.ParseIP(channel.LocalIP)
	if parsedIP == nil {
		return Channel{}, fmt.Errorf("%w: invalid local IP", ErrInvalidInput)
	}
	channel.LocalIP = parsedIP.String()
	if channel.LocalPort < 1 || channel.LocalPort > 65535 {
		return Channel{}, fmt.Errorf("%w: local port must be between 1 and 65535", ErrInvalidInput)
	}
	switch channel.Type {
	case "http":
		if channel.RemotePort != nil {
			return Channel{}, fmt.Errorf("%w: HTTP channels must not carry a remote port", ErrInvalidInput)
		}
		domain, err := normalizeDomain(channel.CustomDomain)
		if err != nil {
			return Channel{}, err
		}
		channel.CustomDomain = domain
	case "tcp":
		if strings.TrimSpace(channel.CustomDomain) != "" {
			return Channel{}, fmt.Errorf("%w: TCP channels must not carry a custom domain", ErrInvalidInput)
		}
		channel.CustomDomain = ""
		if channel.RemotePort != nil && (*channel.RemotePort < 1 || *channel.RemotePort > 65535) {
			return Channel{}, fmt.Errorf("%w: remote port must be between 1 and 65535", ErrInvalidInput)
		}
	}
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
	if !channel.Enabled || channel.Type != "http" {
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
	custom_domain, remote_port, template_id, template_version, username_hint, display_mode, app_id, note, enabled, created_at, updated_at`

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
	var remotePort sql.NullInt64
	err := row.Scan(&channel.ChannelID, &channel.DeviceID, &channel.Name,
		&channel.Type, &channel.LocalIP, &channel.LocalPort,
		&channel.CustomDomain, &remotePort, &channel.TemplateID, &channel.TemplateVersion,
		&channel.UsernameHint, &channel.DisplayMode, &channel.AppID, &channel.Note, &enabled, &createdAt, &updatedAt)
	if err != nil {
		return Channel{}, err
	}
	if remotePort.Valid {
		port := int(remotePort.Int64)
		channel.RemotePort = &port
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
