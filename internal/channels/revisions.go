package channels

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"yunqiao/internal/syncmodel"
)

// Publish validates and durably appends one complete desired configuration.
// The caller must set Revision to exactly latest+1 and calculate ConfigHash
// with syncmodel.ConfigEnvelope.Hash. No control-plane device row is modified.
func (s *Store) Publish(envelope syncmodel.ConfigEnvelope) error {
	if err := envelope.ValidateHash(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("encode config envelope: %w", err)
	}
	return s.transaction(func(conn *sql.Conn) error {
		return publish(conn, envelope, encoded)
	})
}

func publish(conn *sql.Conn, envelope syncmodel.ConfigEnvelope, encoded []byte) error {
	expected, err := nextRevision(conn, envelope.DeviceID)
	if err != nil {
		return err
	}
	if envelope.Revision != expected {
		return fmt.Errorf("%w: got %d, want %d", ErrRevisionConflict, envelope.Revision, expected)
	}
	if envelope.RollbackOf != nil {
		failedRevision := *envelope.RollbackOf
		if failedRevision == 0 || failedRevision >= envelope.Revision {
			return fmt.Errorf("%w: rollback_of must identify an earlier failed revision", ErrRevisionConflict)
		}
		if _, err := getRevision(conn, envelope.DeviceID, failedRevision); err != nil {
			if errors.Is(err, ErrNotFound) {
				return fmt.Errorf("%w: rollback source %d does not exist", ErrRevisionConflict, failedRevision)
			}
			return err
		}
	}
	var rollbackOf interface{}
	if envelope.RollbackOf != nil {
		if *envelope.RollbackOf > math.MaxInt64 {
			return fmt.Errorf("%w: rollback revision exceeds SQLite integer range", ErrInvalidInput)
		}
		rollbackOf = int64(*envelope.RollbackOf)
	}
	_, err = conn.ExecContext(context.Background(), `
		INSERT INTO config_revisions (
			device_id, revision, envelope_json, config_hash, rollback_of, created_at
		) VALUES (?, ?, ?, ?, ?, ?)`,
		envelope.DeviceID, int64(envelope.Revision), encoded, envelope.ConfigHash,
		rollbackOf, timeNanos(envelope.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert config revision: %w", err)
	}
	return nil
}

// Latest returns the newest immutable ConfigEnvelope for deviceID.
func (s *Store) Latest(deviceID string) (syncmodel.ConfigEnvelope, error) {
	if deviceID == "" {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("%w: device ID is required", ErrInvalidInput)
	}
	if s == nil || s.db == nil {
		return syncmodel.ConfigEnvelope{}, sql.ErrConnDone
	}
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	defer conn.Close()
	return getLatestRevision(conn, deviceID)
}

// Get returns one immutable device revision.
func (s *Store) Get(deviceID string, revision uint64) (syncmodel.ConfigEnvelope, error) {
	if deviceID == "" || revision == 0 {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("%w: device ID and positive revision are required", ErrInvalidInput)
	}
	if s == nil || s.db == nil {
		return syncmodel.ConfigEnvelope{}, sql.ErrConnDone
	}
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	defer conn.Close()
	return getRevision(conn, deviceID, revision)
}

// Rollback creates a new desired revision from a known-good stored snapshot.
// The returned revision is strictly higher than every existing revision and
// RollbackOf points to failedRevision. The old revision is never reused.
func (s *Store) Rollback(deviceID string, failedRevision, goodRevision uint64) (syncmodel.ConfigEnvelope, error) {
	if deviceID == "" || failedRevision == 0 || goodRevision == 0 || failedRevision == goodRevision {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("%w: distinct device, failed and good revisions are required", ErrInvalidInput)
	}
	var rollback syncmodel.ConfigEnvelope
	err := s.transaction(func(conn *sql.Conn) error {
		latest, err := getLatestRevision(conn, deviceID)
		if err != nil {
			return err
		}
		if latest.Revision >= math.MaxInt64 {
			return fmt.Errorf("%w: revision overflow", ErrRevisionConflict)
		}
		good, err := getRevision(conn, deviceID, goodRevision)
		if err != nil {
			return err
		}
		if _, err := getRevision(conn, deviceID, failedRevision); err != nil {
			return err
		}
		if failedRevision > latest.Revision || goodRevision > latest.Revision {
			return fmt.Errorf("%w: rollback references a future revision", ErrRevisionConflict)
		}
		rollback = good
		rollback.Revision = latest.Revision + 1
		rollback.CreatedAt = s.now().UTC()
		rollback.RollbackOf = &failedRevision
		rollback.ConfigHash = ""
		hash, err := rollback.Hash()
		if err != nil {
			return err
		}
		rollback.ConfigHash = hash
		if err := rollback.ValidateHash(); err != nil {
			return fmt.Errorf("%w: rollback snapshot: %v", ErrInvalidInput, err)
		}
		encoded, err := json.Marshal(rollback)
		if err != nil {
			return err
		}
		return publish(conn, rollback, encoded)
	})
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	return rollback, nil
}

func nextRevision(conn *sql.Conn, deviceID string) (uint64, error) {
	var latest int64
	if err := conn.QueryRowContext(context.Background(), `
		SELECT COALESCE(MAX(revision), 0) FROM config_revisions WHERE device_id = ?`,
		deviceID).Scan(&latest); err != nil {
		return 0, err
	}
	if latest < 0 || latest >= math.MaxInt64 {
		return 0, fmt.Errorf("%w: device revision space exhausted", ErrRevisionConflict)
	}
	return uint64(latest) + 1, nil
}

func getLatestRevision(conn *sql.Conn, deviceID string) (syncmodel.ConfigEnvelope, error) {
	var encoded []byte
	err := conn.QueryRowContext(context.Background(), `
		SELECT envelope_json FROM config_revisions
		WHERE device_id = ? ORDER BY revision DESC LIMIT 1`, deviceID).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return syncmodel.ConfigEnvelope{}, ErrNotFound
	}
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	return decodeEnvelope(encoded)
}

func getRevision(conn *sql.Conn, deviceID string, revision uint64) (syncmodel.ConfigEnvelope, error) {
	if revision > math.MaxInt64 {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("%w: revision exceeds SQLite integer range", ErrInvalidInput)
	}
	var encoded []byte
	err := conn.QueryRowContext(context.Background(), `
		SELECT envelope_json FROM config_revisions WHERE device_id = ? AND revision = ?`,
		deviceID, int64(revision)).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return syncmodel.ConfigEnvelope{}, ErrNotFound
	}
	if err != nil {
		return syncmodel.ConfigEnvelope{}, err
	}
	return decodeEnvelope(encoded)
}

func decodeEnvelope(encoded []byte) (syncmodel.ConfigEnvelope, error) {
	var envelope syncmodel.ConfigEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("decode stored config envelope: %w", err)
	}
	if err := envelope.ValidateHash(); err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("validate stored config envelope: %w", err)
	}
	return envelope, nil
}
