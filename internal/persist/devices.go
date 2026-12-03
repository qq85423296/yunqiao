package persist

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"yunqiao/internal/privateaccess"
)

const deviceColumns = `
	d.device_id, d.enrollment_id, d.name, d.platform, d.arch, d.created_at,
	d.control_token_hash, d.data_token_hash, d.data_token_nonce, d.data_token_ciphertext,
	d.status, d.start_disabled, d.revocation_epoch, d.desired_revision, d.observed_revision,
	d.last_error, d.local_cleanup, d.data_plane_state, d.control_revoked, d.external_access,
	d.agent_version, d.capabilities, d.service_state, d.network_phase, d.platform_capabilities, d.revoked_at, r.relay_instance_id, r.allocation_index, r.bind_port, r.vhost_http_port,
	r.remote_port_start, r.remote_port_end, r.desired_state, r.engine_state`

// LoadDevices restores private device records and their relay allocations.
func (s *Store) LoadDevices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT ` + deviceColumns + `
		FROM devices d JOIN relay_allocations r ON r.device_id = d.device_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var devices []Device
	for rows.Next() {
		device, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		devices = append(devices, device)
	}
	return devices, rows.Err()
}

// RevokeDevice creates a permanent tombstone, increments the epoch and desired
// revision once, disables future starts and erases reusable device credentials.
// A colocated private ledger is revoked in the same transaction, including when
// the public device is already revoked. It records stop_pending; an external
// lifecycle owner must perform and attest any real relay process stop.
func (s *Store) RevokeDevice(deviceID string, now time.Time, audit AuditEntry) (Device, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Device{}, err
	}
	defer tx.Rollback()
	row := tx.QueryRow(`SELECT `+deviceColumns+`
		FROM devices d JOIN relay_allocations r ON r.device_id = d.device_id
		WHERE d.device_id = ?`, deviceID)
	device, err := scanDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrDeviceNotFound
	}
	if err != nil {
		return Device{}, err
	}
	audit.Action = "device_revoke"
	audit.ObjectType = "device"
	audit.ObjectID = device.DeviceID
	audit.DeviceID = device.DeviceID
	audit.RelayInstanceID = device.Relay.RelayInstanceID
	audit.CreatedAt = now.UTC()
	audit.ErrorCode = ""
	if device.Status == "revoked" && device.StartDisabled && device.ControlRevoked {
		audit.Revision = device.DesiredRevision
		audit.Result = "noop"
		if err := revokePrivateDeviceTx(tx, device.DeviceID, now.UTC()); err != nil {
			return Device{}, err
		}
		if err := appendAuditTx(tx, audit); err != nil {
			return Device{}, err
		}
		return device, tx.Commit()
	}

	device.Status = "revoked"
	device.StartDisabled = true
	device.RevocationEpoch++
	device.DesiredRevision++
	device.DataPlaneState = "stop_pending"
	device.ControlRevoked = true
	device.LocalCleanup = "unconfirmed"
	device.RevokedAt = now.UTC()
	device.ControlTokenHash = [32]byte{}
	device.DataTokenHash = [32]byte{}
	device.DataTokenNonce = nil
	device.DataTokenCiphertext = nil
	device.Relay.DesiredState = "desired_stopped"

	_, err = tx.Exec(`
		UPDATE devices SET
			status = 'revoked', start_disabled = 1, revocation_epoch = ?,
			desired_revision = ?, data_plane_state = ?, control_revoked = 1,
			local_cleanup = 'unconfirmed', revoked_at = ?, control_token_hash = ?, data_token_hash = ?,
			data_token_nonce = NULL, data_token_ciphertext = NULL
		WHERE device_id = ?`,
		device.RevocationEpoch, device.DesiredRevision, device.DataPlaneState,
		timeNanos(device.RevokedAt), device.ControlTokenHash[:], device.DataTokenHash[:], deviceID,
	)
	if err != nil {
		return Device{}, err
	}
	if _, err := tx.Exec(`
		UPDATE relay_allocations SET desired_state = 'desired_stopped' WHERE device_id = ?`,
		deviceID); err != nil {
		return Device{}, err
	}
	if err := revokePrivateDeviceTx(tx, device.DeviceID, now.UTC()); err != nil {
		return Device{}, err
	}
	audit.Revision = device.DesiredRevision
	audit.Result = "success"
	if err := appendAuditTx(tx, audit); err != nil {
		return Device{}, err
	}
	return device, tx.Commit()
}

// revokePrivateDeviceTx preserves standalone persist databases only when all
// private-ledger objects are absent. A missing marker with residual private
// state, or any error after a valid marker is found, fails the whole transaction.
func revokePrivateDeviceTx(tx *sql.Tx, deviceID string, now time.Time) error {
	var privateObjectsExist, schemaExists bool
	if err := tx.QueryRow(`SELECT
		EXISTS(SELECT 1 FROM sqlite_master WHERE name IN (
			'private_ledger_schema',
			'private_services',
			'access_grants',
			'private_ledger_operations',
			'private_ledger_evidence',
			'private_ledger_leases',
			'private_ledger_device_tombstones',
			'private_experimental_endpoints',
			'private_relay_instances'
		)),
		EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'private_ledger_schema')`).Scan(
		&privateObjectsExist, &schemaExists); err != nil {
		return fmt.Errorf("check private ledger schema: %w", err)
	}
	if !privateObjectsExist {
		return nil
	}
	if !schemaExists {
		return errors.New("private ledger schema marker missing or invalid while private objects remain")
	}
	if err := privateaccess.RevokeDeviceInTx(context.Background(), tx, deviceID, now); err != nil {
		return fmt.Errorf("revoke private device in transaction: %w", err)
	}
	return nil
}

// DeleteDevice removes a revoked device and its relay allocation permanently.
// It refuses to delete a device that is not revoked, and records an audit entry.
func (s *Store) DeleteDevice(deviceID string, now time.Time, audit AuditEntry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	row := tx.QueryRow(`SELECT `+deviceColumns+`
		FROM devices d JOIN relay_allocations r ON r.device_id = d.device_id
		WHERE d.device_id = ?`, deviceID)
	device, err := scanDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDeviceNotFound
	}
	if err != nil {
		return err
	}
	if device.Status != "revoked" || !device.ControlRevoked {
		return fmt.Errorf("%w: device must be revoked before it can be deleted", ErrDeviceNotRevoked)
	}
	audit.Action = "device_delete"
	audit.ObjectType = "device"
	audit.ObjectID = deviceID
	audit.DeviceID = deviceID
	audit.RelayInstanceID = device.Relay.RelayInstanceID
	audit.CreatedAt = now.UTC()
	audit.Result = "success"
	if err := appendAuditTx(tx, audit); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM relay_allocations WHERE device_id = ?`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM attempts WHERE device_id = ?`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM devices WHERE device_id = ?`, deviceID); err != nil {
		return err
	}
	return tx.Commit()
}

func scanDevice(row scanner) (Device, error) {
	var device Device
	var controlHash, dataHash []byte
	var capabilitiesJSON string
	var platformCapabilitiesJSON string
	var createdAt, revokedAt int64
	var startDisabled, controlRevoked int
	err := row.Scan(
		&device.DeviceID, &device.EnrollmentID, &device.Name, &device.Platform, &device.Arch,
		&createdAt, &controlHash, &dataHash, &device.DataTokenNonce, &device.DataTokenCiphertext,
		&device.Status, &startDisabled, &device.RevocationEpoch, &device.DesiredRevision,
		&device.ObservedRevision, &device.LastError, &device.LocalCleanup, &device.DataPlaneState,
		&controlRevoked, &device.ExternalAccess, &device.AgentVersion, &capabilitiesJSON, &device.ServiceState, &device.NetworkPhase, &platformCapabilitiesJSON, &revokedAt, &device.Relay.RelayInstanceID,
		&device.Relay.AllocationIndex, &device.Relay.BindPort, &device.Relay.VhostHTTPPort,
		&device.Relay.RemotePortStart, &device.Relay.RemotePortEnd, &device.Relay.DesiredState,
		&device.Relay.EngineState,
	)
	if err != nil {
		return Device{}, err
	}
	if capabilitiesJSON != "" {
		if err := json.Unmarshal([]byte(capabilitiesJSON), &device.Capabilities); err != nil {
			return Device{}, fmt.Errorf("decode device capabilities: %w", err)
		}
	}
	if platformCapabilitiesJSON != "" {
		if err := json.Unmarshal([]byte(platformCapabilitiesJSON), &device.PlatformCapabilities); err != nil {
			return Device{}, fmt.Errorf("decode device platform capabilities: %w", err)
		}
	}
	if err := copyHash(device.ControlTokenHash[:], controlHash); err != nil {
		return Device{}, err
	}
	if err := copyHash(device.DataTokenHash[:], dataHash); err != nil {
		return Device{}, err
	}
	device.CreatedAt = fromNanos(createdAt)
	device.RevokedAt = fromNanos(revokedAt)
	device.StartDisabled = startDisabled != 0
	device.ControlRevoked = controlRevoked != 0
	return device, nil
}
