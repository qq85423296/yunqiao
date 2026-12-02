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
	"unicode/utf8"

	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

// Mutation identifies one desired-state command.
type Mutation string

const (
	MutationCreate  Mutation = "create"
	MutationUpdate  Mutation = "update"
	MutationEnable  Mutation = "enable"
	MutationDisable Mutation = "disable"
	MutationDelete  Mutation = "delete"
)

// Command binds a channel mutation to its relay allocation and caller operation.
type Command struct {
	Action           Mutation
	Channel          Channel
	Relay            protocol.RelayInstance
	OperationID      string
	ExpectedRevision *uint64
}

// ConfigPublisher renders one immutable envelope from the same transaction's
// channel snapshot and next revision. It must not access the channel store.
type ConfigPublisher func(Change) (syncmodel.ConfigEnvelope, error)

// Apply atomically commits desired channels, TCP port leases and, when supplied,
// the corresponding immutable configuration revision. Any error rolls back all.
func (s *Store) Apply(command Command, publishers ...ConfigPublisher) (Change, error) {
	if len(publishers) > 1 {
		return Change{}, fmt.Errorf("%w: at most one config publisher is allowed", ErrInvalidInput)
	}
	command.OperationID = strings.TrimSpace(command.OperationID)
	if !validOperationID(command.OperationID) {
		return Change{}, fmt.Errorf("%w: invalid operation ID", ErrInvalidInput)
	}
	command.Channel.ChannelID = strings.TrimSpace(command.Channel.ChannelID)
	if command.Action != MutationCreate && command.Channel.ChannelID == "" {
		return Change{}, fmt.Errorf("%w: channel ID is required", ErrInvalidInput)
	}
	var change Change
	change.OperationID = command.OperationID
	requestHash, err := commandRequestHash(command)
	if err != nil {
		return Change{}, err
	}
	err = s.transaction(func(conn *sql.Conn) error {
		if command.OperationID != "" {
			if _, err := conn.ExecContext(context.Background(), "DELETE FROM channel_operations WHERE created_at < ?",
				timeNanos(s.now().UTC().Add(-24*time.Hour))); err != nil {
				return err
			}
			replayed, found, err := loadOperation(conn, command.OperationID, requestHash)
			if err != nil {
				return err
			}
			if found {
				change = replayed
				return nil
			}
		}
		deviceID := strings.TrimSpace(command.Channel.DeviceID)
		if command.Action != MutationCreate {
			err := conn.QueryRowContext(context.Background(), "SELECT device_id FROM channels WHERE channel_id = ?",
				command.Channel.ChannelID).Scan(&deviceID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
		}
		if command.ExpectedRevision != nil {
			next, err := nextRevision(conn, deviceID)
			if err != nil {
				return err
			}
			if current := next - 1; current != *command.ExpectedRevision {
				return fmt.Errorf("%w: current revision is %d", ErrRevisionConflict, current)
			}
		}
		switch command.Action {
		case MutationCreate:
			normalized, err := normalizeChannel(command.Channel)
			if err != nil {
				return err
			}
			normalized = ensureGeneratedAppID(normalized)
			if normalized.Type == "tcp" {
				port, err := reservePort(conn, normalized.ChannelID, normalized.RemotePort, command.Relay, command.OperationID, s.now().UTC())
				if err != nil {
					return err
				}
				normalized.RemotePort = &port
			}
			normalized.CreatedAt = s.now().UTC()
			normalized.UpdatedAt = normalized.CreatedAt
			if err := s.checkDomain(conn, normalized, ""); err != nil {
				return err
			}
			if err := insertChannel(conn, normalized); err != nil {
				return err
			}
			if err := upsertApp(conn, normalized); err != nil {
				return err
			}
			if normalized.Type == "tcp" && !normalized.Enabled {
				if err := markCurrentLease(conn, normalized, LeaseReleasing, command.OperationID, s.now().UTC()); err != nil {
					return err
				}
			}
			deviceID = normalized.DeviceID
		case MutationUpdate:
			normalized, err := normalizeChannel(command.Channel)
			if err != nil {
				return err
			}
			existing, err := getChannel(conn, normalized.ChannelID)
			if err != nil {
				return err
			}
			if existing.DeviceID != normalized.DeviceID || existing.Type != normalized.Type {
				return fmt.Errorf("%w: channel device and protocol are immutable", ErrInvalidInput)
			}
			if normalized.Enabled != existing.Enabled {
				return fmt.Errorf("%w: use the enable or disable mutation for lifecycle changes", ErrInvalidInput)
			}
			if existing.AppID != "" {
				normalized.AppID = existing.AppID
			}
			normalized = ensureGeneratedAppID(normalized)
			normalized.CreatedAt = existing.CreatedAt
			normalized.UpdatedAt = s.now().UTC()
			if normalized.Type == "tcp" {
				if err := ensureChannelRelay(conn, existing.ChannelID, command.Relay.RelayInstanceID); err != nil {
					return err
				}
				if normalized.RemotePort == nil {
					normalized.RemotePort = existing.RemotePort
				}
				port, err := reservePort(conn, normalized.ChannelID, normalized.RemotePort, command.Relay, command.OperationID, normalized.UpdatedAt)
				if err != nil {
					return err
				}
				normalized.RemotePort = &port
			}
			if err := s.checkDomain(conn, normalized, normalized.ChannelID); err != nil {
				return err
			}
			if err := updateChannel(conn, normalized); err != nil {
				return err
			}
			if err := upsertApp(conn, normalized); err != nil {
				return err
			}
			if normalized.Type == "tcp" {
				if err := markOtherLeases(conn, normalized, command.OperationID, normalized.UpdatedAt); err != nil {
					return err
				}
				if !normalized.Enabled {
					if err := markCurrentLease(conn, normalized, LeaseReleasing, command.OperationID, normalized.UpdatedAt); err != nil {
						return err
					}
				}
			}
			deviceID = normalized.DeviceID
		case MutationEnable, MutationDisable:
			existing, err := getChannel(conn, command.Channel.ChannelID)
			if err != nil {
				return err
			}
			existing.Enabled = command.Action == MutationEnable
			existing.UpdatedAt = s.now().UTC()
			if err := s.checkDomain(conn, existing, existing.ChannelID); err != nil {
				return err
			}
			if existing.Type == "tcp" && existing.Enabled {
				if err := ensureChannelRelay(conn, existing.ChannelID, command.Relay.RelayInstanceID); err != nil {
					return err
				}
				port, err := reservePort(conn, existing.ChannelID, existing.RemotePort, command.Relay, command.OperationID, existing.UpdatedAt)
				if err != nil {
					return err
				}
				existing.RemotePort = &port
			}
			if _, err := conn.ExecContext(context.Background(), `
				UPDATE channels SET enabled = ?, remote_port = ?, updated_at = ? WHERE channel_id = ?`,
				boolInt(existing.Enabled), nullablePort(existing.RemotePort), timeNanos(existing.UpdatedAt), existing.ChannelID,
			); err != nil {
				return classifyChannelError(err)
			}
			if existing.Type == "tcp" && !existing.Enabled {
				if err := markCurrentLease(conn, existing, LeaseReleasing, command.OperationID, existing.UpdatedAt); err != nil {
					return err
				}
			}
			deviceID = existing.DeviceID
		case MutationDelete:
			existing, err := getChannel(conn, command.Channel.ChannelID)
			if err != nil {
				return err
			}
			if _, err := conn.ExecContext(context.Background(), `
				UPDATE port_leases SET state = ?, operation_id = ?, updated_at = ? WHERE channel_id = ?`,
				LeaseReleasing, command.OperationID, timeNanos(s.now().UTC()), existing.ChannelID,
			); err != nil {
				return err
			}
			if err := deleteApp(conn, existing.ChannelID); err != nil {
				return err
			}
			result, err := conn.ExecContext(context.Background(), "DELETE FROM channels WHERE channel_id = ?", existing.ChannelID)
			if err != nil {
				return err
			}
			if affected, err := result.RowsAffected(); err != nil {
				return err
			} else if affected != 1 {
				return ErrNotFound
			}
			deviceID = existing.DeviceID
		default:
			return fmt.Errorf("%w: unknown channel mutation", ErrInvalidInput)
		}
		if err := buildChange(conn, deviceID, &change); err != nil {
			return err
		}
		if len(publishers) == 1 {
			if err := publishMutation(conn, deviceID, &change, publishers[0]); err != nil {
				return err
			}
		}
		if command.OperationID != "" {
			return storeOperation(conn, command.OperationID, requestHash, change, s.now().UTC())
		}
		return nil
	})
	return change, err
}

// Replay returns a previously committed result without consulting live device
// or relay state. It is used before current-state validation in the API layer.
func (s *Store) Replay(command Command) (Change, bool, error) {
	if command.OperationID == "" {
		return Change{}, false, nil
	}
	requestHash, err := commandRequestHash(command)
	if err != nil {
		return Change{}, false, err
	}
	var result Change
	var found bool
	err = s.transaction(func(conn *sql.Conn) error {
		var err error
		result, found, err = loadOperation(conn, command.OperationID, requestHash)
		return err
	})
	return result, found, err
}

func commandRequestHash(command Command) (string, error) {
	// Relay identity and pool metadata are resolved from the authenticated device,
	// not supplied by the caller. Runtime state and derived relay fields are excluded.
	stable := struct {
		Action           Mutation `json:"action"`
		Channel          Channel  `json:"channel"`
		ExpectedRevision *uint64  `json:"expected_revision,omitempty"`
	}{
		Action: command.Action, Channel: command.Channel, ExpectedRevision: command.ExpectedRevision,
	}
	encoded, err := json.Marshal(stable)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func loadOperation(conn *sql.Conn, operationID, requestHash string) (Change, bool, error) {
	var storedHash string
	var encoded []byte
	err := conn.QueryRowContext(context.Background(), `
		SELECT request_hash, change_json FROM channel_operations WHERE operation_id = ?`, operationID).Scan(&storedHash, &encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, false, nil
	}
	if err != nil {
		return Change{}, false, err
	}
	if storedHash != requestHash {
		return Change{}, false, ErrOperationConflict
	}
	var change Change
	if err := json.Unmarshal(encoded, &change); err != nil {
		return Change{}, false, fmt.Errorf("decode channel operation: %w", err)
	}
	return change, true, nil
}

func storeOperation(conn *sql.Conn, operationID, requestHash string, change Change, now time.Time) error {
	encoded, err := json.Marshal(change)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(context.Background(), `
		INSERT INTO channel_operations (operation_id, request_hash, change_json, created_at)
		VALUES (?, ?, ?, ?)`, operationID, requestHash, encoded, timeNanos(now))
	return err
}

func insertChannel(conn *sql.Conn, channel Channel) error {
	var existingID string
	err := conn.QueryRowContext(context.Background(), "SELECT channel_id FROM channels WHERE channel_id = ?", channel.ChannelID).Scan(&existingID)
	if err == nil {
		return ErrChannelExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = conn.ExecContext(context.Background(), `
		INSERT INTO channels (
			channel_id, device_id, name, type, local_ip, local_port,
			custom_domain, remote_port, template_id, template_version, username_hint, display_mode, app_id, note, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		channel.ChannelID, channel.DeviceID, channel.Name, channel.Type,
		channel.LocalIP, channel.LocalPort, channel.CustomDomain, nullablePort(channel.RemotePort),
		channel.TemplateID, channel.TemplateVersion, channel.UsernameHint, channel.DisplayMode, channel.AppID, channel.Note, boolInt(channel.Enabled),
		timeNanos(channel.CreatedAt), timeNanos(channel.UpdatedAt),
	)
	if err != nil {
		return classifyChannelError(err)
	}
	return nil
}

func updateChannel(conn *sql.Conn, channel Channel) error {
	result, err := conn.ExecContext(context.Background(), `
		UPDATE channels SET name = ?, local_ip = ?, local_port = ?, custom_domain = ?,
			remote_port = ?, template_id = ?, template_version = ?, username_hint = ?, display_mode = ?, app_id = ?, note = ?, enabled = ?, updated_at = ?
		WHERE channel_id = ? AND device_id = ? AND type = ?`,
		channel.Name, channel.LocalIP, channel.LocalPort, channel.CustomDomain,
		nullablePort(channel.RemotePort), channel.TemplateID, channel.TemplateVersion, channel.UsernameHint, channel.DisplayMode,
		channel.AppID, channel.Note, boolInt(channel.Enabled), timeNanos(channel.UpdatedAt),
		channel.ChannelID, channel.DeviceID, channel.Type,
	)
	if err != nil {
		return classifyChannelError(err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return err
	} else if affected != 1 {
		return ErrNotFound
	}
	return nil
}

func publishMutation(conn *sql.Conn, deviceID string, change *Change, publisher ConfigPublisher) error {
	envelope, err := publisher(*change)
	if err != nil {
		return err
	}
	if envelope.DeviceID != deviceID || envelope.Revision != change.Revision {
		return fmt.Errorf("%w: publisher device or revision does not match mutation", ErrRevisionConflict)
	}
	if err := envelope.ValidateHash(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	if err := publish(conn, envelope, encoded); err != nil {
		return err
	}
	change.Envelope = &envelope
	return nil
}

func nullablePort(port *int) interface{} {
	if port == nil {
		return nil
	}
	return *port
}

// LeaseState is the durable allocation state, not proof of a public listener.
type LeaseState string

const (
	LeaseReserved  LeaseState = "reserved"
	LeaseApplying  LeaseState = "applying"
	LeaseActive    LeaseState = "active"
	LeaseFailed    LeaseState = "failed"
	LeaseReleasing LeaseState = "releasing"
)

// PortLease binds one relay instance port to a channel until safe release.
type PortLease struct {
	InstanceID  string     `json:"instance_id"`
	Port        int        `json:"port"`
	ChannelID   string     `json:"channel_id"`
	State       LeaseState `json:"state"`
	OperationID string     `json:"operation_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

func ensureChannelRelay(conn *sql.Conn, channelID, relayID string) error {
	var existingRelay string
	err := conn.QueryRowContext(context.Background(), `
		SELECT instance_id FROM port_leases WHERE channel_id = ? ORDER BY created_at, port LIMIT 1`, channelID).Scan(&existingRelay)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if existingRelay != strings.TrimSpace(relayID) {
		return fmt.Errorf("%w: channel relay instance is immutable", ErrInvalidInput)
	}
	return nil
}

func reservePort(conn *sql.Conn, channelID string, requested *int, relay protocol.RelayInstance, operationID string, now time.Time) (int, error) {
	relay.RelayInstanceID = strings.TrimSpace(relay.RelayInstanceID)
	start, end := relay.RemotePortRange.Start, relay.RemotePortRange.End
	if relay.RelayInstanceID == "" || start < 1 || end > 65535 || end < start {
		return 0, ErrPortRangeRequired
	}
	if requested != nil && (*requested < start || *requested > end) {
		return 0, ErrPortOutOfRange
	}
	used := make(map[int]string)
	rows, err := conn.QueryContext(context.Background(), `
		SELECT port, channel_id FROM port_leases
		WHERE instance_id = ? AND port BETWEEN ? AND ?`, relay.RelayInstanceID, start, end)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var port int
		var owner string
		if err := rows.Scan(&port, &owner); err != nil {
			rows.Close()
			return 0, err
		}
		used[port] = owner
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	port := 0
	if requested != nil {
		port = *requested
		if owner, exists := used[port]; exists && owner != channelID {
			return 0, fmt.Errorf("%w: %d", ErrPortConflict, port)
		}
	} else {
		for candidate := start; candidate <= end; candidate++ {
			if _, exists := used[candidate]; !exists {
				port = candidate
				break
			}
		}
		if port == 0 {
			return 0, ErrPortPoolExhausted
		}
	}
	nowNanos := timeNanos(now)
	result, err := conn.ExecContext(context.Background(), `
		UPDATE port_leases SET state = ?, operation_id = ?, updated_at = ?
		WHERE instance_id = ? AND port = ? AND channel_id = ?`,
		LeaseReserved, operationID, nowNanos, relay.RelayInstanceID, port, channelID)
	if err != nil {
		return 0, err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return 0, err
	} else if affected == 1 {
		return port, nil
	}
	_, err = conn.ExecContext(context.Background(), `
		INSERT INTO port_leases (instance_id, port, channel_id, state, operation_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		relay.RelayInstanceID, port, channelID, LeaseReserved, operationID, nowNanos, nowNanos)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
			return 0, fmt.Errorf("%w: %d", ErrPortConflict, port)
		}
		return 0, err
	}
	return port, nil
}

func markCurrentLease(conn *sql.Conn, channel Channel, state LeaseState, operationID string, now time.Time) error {
	if channel.RemotePort == nil {
		return fmt.Errorf("%w: TCP channel has no remote port", ErrPortLeaseState)
	}
	// The instance is identified by the channel's current lease, avoiding trust in
	// a caller-supplied relay ID during disable and delete operations.
	result, err := conn.ExecContext(context.Background(), `
		UPDATE port_leases SET state = ?, operation_id = ?, updated_at = ?
		WHERE channel_id = ? AND port = ?`,
		state, operationID, timeNanos(now), channel.ChannelID, *channel.RemotePort)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return err
	} else if affected != 1 {
		return fmt.Errorf("%w: current TCP lease is missing", ErrPortLeaseState)
	}
	return nil
}

func markOtherLeases(conn *sql.Conn, channel Channel, operationID string, now time.Time) error {
	if channel.RemotePort == nil {
		return fmt.Errorf("%w: TCP channel has no remote port", ErrPortLeaseState)
	}
	_, err := conn.ExecContext(context.Background(), `
		UPDATE port_leases SET state = ?, operation_id = ?, updated_at = ?
		WHERE channel_id = ? AND port <> ?`,
		LeaseReleasing, operationID, timeNanos(now), channel.ChannelID, *channel.RemotePort)
	return err
}

// ListPortLeases returns durable allocations in deterministic port order.
func (s *Store) ListPortLeases(instanceID string) ([]PortLease, error) {
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	rows, err := conn.QueryContext(context.Background(), `
		SELECT instance_id, port, channel_id, state, operation_id, created_at, updated_at
		FROM port_leases WHERE instance_id = ? ORDER BY port`, strings.TrimSpace(instanceID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	leases := make([]PortLease, 0)
	for rows.Next() {
		var lease PortLease
		var createdAt, updatedAt int64
		if err := rows.Scan(&lease.InstanceID, &lease.Port, &lease.ChannelID, &lease.State,
			&lease.OperationID, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		lease.CreatedAt = fromNanos(createdAt)
		lease.UpdatedAt = fromNanos(updatedAt)
		leases = append(leases, lease)
	}
	return leases, rows.Err()
}

// SetPortLeaseState records fenced apply progress. A late report from an old
// operation cannot overwrite a releasing lease after disable, delete or reallocation.
func (s *Store) SetPortLeaseState(instanceID string, port int, state LeaseState, operationID string) error {
	switch state {
	case LeaseApplying, LeaseActive, LeaseFailed:
	default:
		return ErrPortLeaseState
	}
	return s.transaction(func(conn *sql.Conn) error {
		var currentState LeaseState
		var currentOperation string
		err := conn.QueryRowContext(context.Background(), `
			SELECT state, operation_id FROM port_leases WHERE instance_id = ? AND port = ?`, instanceID, port).Scan(&currentState, &currentOperation)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if operationID == "" || currentOperation != operationID {
			return fmt.Errorf("%w: stale port lease operation", ErrRevisionConflict)
		}
		if currentState == LeaseReleasing {
			return fmt.Errorf("%w: releasing lease cannot become %s", ErrPortLeaseState, state)
		}
		result, err := conn.ExecContext(context.Background(), `
			UPDATE port_leases SET state = ?, updated_at = ?
			WHERE instance_id = ? AND port = ? AND state = ? AND operation_id = ?`,
			state, timeNanos(s.now().UTC()), instanceID, port, currentState, operationID)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil {
			return err
		} else if affected != 1 {
			return ErrRevisionConflict
		}
		return nil
	})
}

// ReleasePortLease requires an explicit releasing state, listener-closed evidence
// from the caller, and proof that this is not an enabled channel's current port.
func (s *Store) ReleasePortLease(instanceID string, port int) error {
	return s.transaction(func(conn *sql.Conn) error {
		var state LeaseState
		var channelID string
		err := conn.QueryRowContext(context.Background(), `
			SELECT state, channel_id FROM port_leases WHERE instance_id = ? AND port = ?`, instanceID, port).Scan(&state, &channelID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != LeaseReleasing {
			return fmt.Errorf("%w: %s must be releasing", ErrPortLeaseState, state)
		}
		var current int
		if err := conn.QueryRowContext(context.Background(), `
			SELECT COUNT(*) FROM channels WHERE channel_id = ? AND enabled = 1 AND remote_port = ?`,
			channelID, port).Scan(&current); err != nil {
			return err
		}
		if current != 0 {
			return fmt.Errorf("%w: cannot release an enabled channel's current port", ErrPortLeaseState)
		}
		result, err := conn.ExecContext(context.Background(), `
			DELETE FROM port_leases WHERE instance_id = ? AND port = ? AND state = ?`, instanceID, port, LeaseReleasing)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil {
			return err
		} else if affected != 1 {
			return ErrRevisionConflict
		}
		return nil
	})
}

// ReconcilePortLeases marks allocations whose channel disappeared as releasing.
func (s *Store) ReconcilePortLeases() error {
	return s.transaction(func(conn *sql.Conn) error {
		_, err := conn.ExecContext(context.Background(), `
			UPDATE port_leases SET state = ?, updated_at = ?
			WHERE state <> ? AND channel_id NOT IN (SELECT channel_id FROM channels)`,
			LeaseReleasing, timeNanos(s.now().UTC()), LeaseReleasing)
		return err
	})
}

func validOperationID(value string) bool {
	return value == "" || (utf8.RuneCountInString(value) <= 128 && validText(value))
}
