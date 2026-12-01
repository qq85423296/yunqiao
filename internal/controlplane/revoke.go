package controlplane

import (
	"errors"
	"net/http"
	"time"

	"yunqiao/internal/persist"
	"yunqiao/internal/protocol"
)

// RevocationResult contains the relay identity and ports a lifecycle owner
// needs to stop the real process. It intentionally contains no credentials.
type RevocationResult struct {
	DeviceID         string                 `json:"device_id"`
	RelayInstance    protocol.RelayInstance `json:"relay_instance"`
	RevocationEpoch  uint64                 `json:"revocation_epoch"`
	DesiredRevision  uint64                 `json:"desired_revision"`
	ObservedRevision uint64                 `json:"observed_revision"`
	StartDisabled    bool                   `json:"start_disabled"`
	ControlRevoked   bool                   `json:"control_revoked"`
	DataPlaneState   string                 `json:"data_plane_state"`
	LocalCleanup     string                 `json:"local_cleanup"`
	ExternalAccess   string                 `json:"external_access"`
	RevokedAt        time.Time              `json:"revoked_at"`
}

// RevokeDeviceResult is retained as a descriptive alias for integrations.
type RevokeDeviceResult = RevocationResult

// RevokeDevice persists a tombstone and stop intent. It does not start, stop or
// signal a real frp process; the returned relay information is for lead's
// lifecycle integration. Repeated calls do not advance epoch or revision.
func (s *Service) RevokeDevice(deviceID string) (RevocationResult, error) {
	return s.RevokeDeviceFrom(deviceID, "")
}

// RevokeDeviceFrom also records the administrator source IP.
func (s *Service) RevokeDeviceFrom(deviceID, sourceIP string) (RevocationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	if s.store != nil {
		stored, err := s.store.RevokeDevice(deviceID, now, persist.AuditEntry{SourceIP: sourceIP})
		if errors.Is(err, persist.ErrDeviceNotFound) {
			return RevocationResult{}, &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
		}
		if err != nil {
			return RevocationResult{}, internalError()
		}
		record := deviceFromPersist(stored)
		s.devices[deviceID] = record
		return revocationResult(record), nil
	}

	record, exists := s.devices[deviceID]
	if !exists {
		return RevocationResult{}, &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
	}
	result := "noop"
	if !(record.status == "revoked" && record.startDisabled && record.controlRevoked) {
		result = "success"
		record.status = "revoked"
		record.startDisabled = true
		record.revocationEpoch++
		record.desiredRevision++
		record.dataPlaneState = "stop_pending"
		record.controlRevoked = true
		record.localCleanup = "unconfirmed"
		record.revokedAt = now
		record.controlTokenHash = [32]byte{}
		record.dataTokenHash = [32]byte{}
		record.dataToken = ""
		record.dataTokenNonce = nil
		record.dataTokenCiphertext = nil
		record.relay.DesiredState = "desired_stopped"
		s.devices[deviceID] = record
	}
	if err := s.appendAuditLocked(persist.AuditEntry{
		Action:          "device_revoke",
		ObjectType:      "device",
		ObjectID:        deviceID,
		DeviceID:        deviceID,
		RelayInstanceID: record.relay.RelayInstanceID,
		Revision:        record.desiredRevision,
		SourceIP:        sourceIP,
		Result:          result,
		CreatedAt:       now,
	}); err != nil {
		return RevocationResult{}, internalError()
	}
	return revocationResult(record), nil
}

func revocationResult(record deviceRecord) RevocationResult {
	return RevocationResult{
		DeviceID:         record.deviceID,
		RelayInstance:    record.relay,
		RevocationEpoch:  record.revocationEpoch,
		DesiredRevision:  record.desiredRevision,
		ObservedRevision: record.observedRevision,
		StartDisabled:    record.startDisabled,
		ControlRevoked:   record.controlRevoked,
		DataPlaneState:   record.dataPlaneState,
		LocalCleanup:     record.localCleanup,
		ExternalAccess:   record.externalAccess,
		RevokedAt:        record.revokedAt,
	}
}

// DeleteDevice removes a revoked device permanently. It refuses to delete a
// device that has not been revoked.
func (s *Service) DeleteDevice(deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store != nil {
		now := s.now().UTC()
		if err := s.store.DeleteDevice(deviceID, now, persist.AuditEntry{}); errors.Is(err, persist.ErrDeviceNotFound) {
			return &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
		} else if err != nil {
			return internalError()
		}
		delete(s.devices, deviceID)
		return nil
	}
	record, exists := s.devices[deviceID]
	if !exists {
		return &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
	}
	if record.status != "revoked" || !record.controlRevoked {
		return &Error{Code: "device_not_revoked", Status: http.StatusPreconditionFailed, Message: "device must be revoked before it can be deleted"}
	}
	delete(s.devices, deviceID)
	return nil
}
