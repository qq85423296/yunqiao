package persist

import (
	"database/sql"
	"errors"
)

// UpdateDeviceProgress persists desired/observed state without touching credentials.
func (s *Store) UpdateDeviceProgress(deviceID string, desired, observed uint64, dataPlaneState, engineState, lastError string) error {
	result, err := s.db.Exec(`UPDATE devices SET desired_revision = ?, observed_revision = ?, data_plane_state = ?, last_error = ? WHERE device_id = ?`,
		desired, observed, dataPlaneState, lastError, deviceID)
	if err != nil {
		return err
	}
	if err := updateAffected(result); err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE relay_allocations SET engine_state = ? WHERE device_id = ?`, engineState, deviceID)
	return err
}

// MarkRelayStopped attests an externally observed relay stop without claiming external reachability.
func (s *Store) MarkRelayStopped(deviceID string) error {
	_, err := s.db.Exec(`UPDATE devices SET data_plane_state = 'disabled_by_relay' WHERE device_id = ?`, deviceID)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE relay_allocations SET engine_state = 'stopped', desired_state = 'desired_stopped' WHERE device_id = ?`, deviceID)
	return err
}

func updateAffected(result sql.Result) error {
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrDeviceNotFound
	}
	return nil
}

// IsDeviceNotFound reports whether an error represents an absent durable device.
func IsDeviceNotFound(err error) bool { return errors.Is(err, ErrDeviceNotFound) }
