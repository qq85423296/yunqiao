package persist

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
)

var (
	ErrAttemptExists      = errors.New("attempt already exists")
	ErrEnrollmentNotFound = errors.New("enrollment not found")
	ErrEnrollmentUsed     = errors.New("enrollment already used")
	ErrEnrollmentExpired  = errors.New("enrollment expired")
	ErrInvalidSecret      = errors.New("invalid enrollment secret")
	ErrAllocatorExhausted = errors.New("allocator exhausted")
	ErrDeviceNotFound     = errors.New("device not found")
	ErrDeviceNotRevoked   = errors.New("device not revoked")
)

// CommitExchange verifies and consumes the enrollment, reserves an allocation,
// and commits device, relay, encrypted attempt and success audit atomically.
func (s *Store) CommitExchange(params ExchangeParams) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var existing string
	err = tx.QueryRow("SELECT attempt_id FROM attempts WHERE attempt_id = ?", params.AttemptID).Scan(&existing)
	if err == nil {
		return ErrAttemptExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	var secretHash []byte
	var expiresAt int64
	var consumed int
	err = tx.QueryRow(`
		SELECT secret_hash, expires_at, consumed FROM enrollments
		WHERE enrollment_id = ?`, params.EnrollmentID).Scan(&secretHash, &expiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrEnrollmentNotFound
	}
	if err != nil {
		return err
	}
	if consumed != 0 {
		return ErrEnrollmentUsed
	}
	if !params.Now.UTC().Before(fromNanos(expiresAt)) {
		return ErrEnrollmentExpired
	}
	if len(secretHash) != len(params.SecretHash) ||
		subtle.ConstantTimeCompare(secretHash, params.SecretHash[:]) != 1 {
		return ErrInvalidSecret
	}

	var allocationIndex int
	err = tx.QueryRow(`
		UPDATE allocator_state SET next_index = next_index + 1
		WHERE id = 1 AND next_index < ?
		RETURNING next_index - 1`, params.MaxInstances).Scan(&allocationIndex)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAllocatorExhausted
	}
	if err != nil {
		return fmt.Errorf("reserve relay allocation: %w", err)
	}
	write, err := params.Build(allocationIndex)
	if err != nil {
		return err
	}

	result, err := tx.Exec(`
		UPDATE enrollments
		SET consumed = 1, consumed_at = ?, failed_attempts = 0, locked_until = 0
		WHERE enrollment_id = ? AND consumed = 0`,
		params.Now.UTC().UnixNano(), params.EnrollmentID)
	if err != nil {
		return err
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		return ErrEnrollmentUsed
	}

	device := write.Device
	attempt := write.Attempt
	if device.EnrollmentID != params.EnrollmentID || attempt.EnrollmentID != params.EnrollmentID ||
		attempt.AttemptID != params.AttemptID || attempt.DeviceID != device.DeviceID {
		return errors.New("inconsistent exchange transaction records")
	}
	if _, err := tx.Exec(`
		INSERT INTO devices (
			device_id, enrollment_id, name, platform, arch, created_at,
			control_token_hash, data_token_hash, data_token_nonce, data_token_ciphertext,
			status, start_disabled, revocation_epoch, desired_revision, observed_revision,
			last_error, local_cleanup, data_plane_state, control_revoked, external_access, revoked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		device.DeviceID, device.EnrollmentID, device.Name, device.Platform, device.Arch,
		device.CreatedAt.UnixNano(), device.ControlTokenHash[:], device.DataTokenHash[:],
		device.DataTokenNonce, device.DataTokenCiphertext, device.Status,
		boolInt(device.StartDisabled), device.RevocationEpoch, device.DesiredRevision,
		device.ObservedRevision, device.LastError, device.LocalCleanup, device.DataPlaneState,
		boolInt(device.ControlRevoked), device.ExternalAccess, timeNanos(device.RevokedAt),
	); err != nil {
		return err
	}
	relay := device.Relay
	if _, err := tx.Exec(`
		INSERT INTO relay_allocations (
			relay_instance_id, device_id, allocation_index, bind_port, vhost_http_port,
			remote_port_start, remote_port_end, desired_state, engine_state
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		relay.RelayInstanceID, device.DeviceID, relay.AllocationIndex, relay.BindPort,
		relay.VhostHTTPPort, relay.RemotePortStart, relay.RemotePortEnd,
		relay.DesiredState, relay.EngineState,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO attempts (
			attempt_id, enrollment_id, device_id, request_hash, secret_hash,
			response_nonce, response_ciphertext, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		attempt.AttemptID, attempt.EnrollmentID, attempt.DeviceID, attempt.RequestHash[:],
		attempt.SecretHash[:], attempt.ResponseNonce, attempt.ResponseCiphertext,
		attempt.CreatedAt.UnixNano(),
	); err != nil {
		return err
	}

	audit := params.Audit
	audit.ObjectType = "device"
	audit.ObjectID = device.DeviceID
	audit.DeviceID = device.DeviceID
	audit.RelayInstanceID = relay.RelayInstanceID
	audit.Revision = device.DesiredRevision
	audit.AttemptID = attempt.AttemptID
	audit.Result = "success"
	audit.ErrorCode = ""
	if err := appendAuditTx(tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// GetAttempt returns encrypted idempotency material.
func (s *Store) GetAttempt(attemptID string) (Attempt, error) {
	row := s.db.QueryRow(`
		SELECT attempt_id, enrollment_id, device_id, request_hash, secret_hash,
		       response_nonce, response_ciphertext, created_at
		FROM attempts WHERE attempt_id = ?`, attemptID)
	return scanAttempt(row)
}

// LoadAttempts restores encrypted responses without decrypting them.
func (s *Store) LoadAttempts() ([]Attempt, error) {
	rows, err := s.db.Query(`
		SELECT attempt_id, enrollment_id, device_id, request_hash, secret_hash,
		       response_nonce, response_ciphertext, created_at
		FROM attempts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var attempts []Attempt
	for rows.Next() {
		attempt, err := scanAttempt(rows)
		if err != nil {
			return nil, err
		}
		attempts = append(attempts, attempt)
	}
	return attempts, rows.Err()
}

type scanner interface {
	Scan(dest ...interface{}) error
}

func scanAttempt(row scanner) (Attempt, error) {
	var attempt Attempt
	var requestHash, secretHash []byte
	var createdAt int64
	if err := row.Scan(&attempt.AttemptID, &attempt.EnrollmentID, &attempt.DeviceID,
		&requestHash, &secretHash, &attempt.ResponseNonce, &attempt.ResponseCiphertext,
		&createdAt); err != nil {
		return Attempt{}, err
	}
	if err := copyHash(attempt.RequestHash[:], requestHash); err != nil {
		return Attempt{}, err
	}
	if err := copyHash(attempt.SecretHash[:], secretHash); err != nil {
		return Attempt{}, err
	}
	attempt.CreatedAt = fromNanos(createdAt)
	return attempt, nil
}
