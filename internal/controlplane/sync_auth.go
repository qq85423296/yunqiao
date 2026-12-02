package controlplane

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"yunqiao/internal/protocol"
)

// DeviceByID returns the credential-free public view of one device.
func (s *Service) DeviceByID(deviceID string) (protocol.Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if !exists {
		return protocol.Device{}, false
	}
	return publicDevice(record), true
}

// AuthenticateDevice verifies a connector control token without exposing it.
func (s *Service) AuthenticateDevice(deviceID, token string) (protocol.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if !exists || record.controlRevoked || record.startDisabled || record.status == "revoked" {
		return protocol.Device{}, &Error{Code: "device_unauthorized", Status: http.StatusUnauthorized, Message: "device credential is revoked or invalid"}
	}
	presented := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(record.controlTokenHash[:], presented[:]) != 1 {
		return protocol.Device{}, &Error{Code: "device_unauthorized", Status: http.StatusUnauthorized, Message: "device credential is revoked or invalid"}
	}
	return publicDevice(record), nil
}

// SetDesiredRevision persists a manager-published desired revision.
func (s *Service) SetDesiredRevision(deviceID string, revision uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if !exists {
		return &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
	}
	if record.startDisabled || record.controlRevoked || record.status == "revoked" {
		return &Error{Code: "device_revoked", Status: http.StatusConflict, Message: "revoked devices cannot receive new configuration"}
	}
	if revision < record.desiredRevision {
		return &Error{Code: "revision_regression", Status: http.StatusConflict, Message: "desired revision must not move backwards"}
	}
	if s.store != nil {
		if err := s.store.UpdateDeviceProgress(deviceID, revision, record.observedRevision, record.dataPlaneState, record.relay.EngineState, record.lastError); err != nil {
			return internalError()
		}
	}
	record.desiredRevision = revision
	s.devices[deviceID] = record
	return nil
}

// RecordObservedState persists the current connector projection without secrets.
func (s *Service) RecordObservedState(deviceID string, observed uint64, applyState, lastError string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if !exists {
		return &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
	}
	engineState := record.relay.EngineState
	if applyState == "observed_healthy" {
		engineState = "running"
	} else if applyState == "apply_failed" || applyState == "health_failed" || applyState == "verify_failed" {
		engineState = "degraded"
	}
	if s.store != nil {
		if err := s.store.UpdateDeviceProgress(deviceID, record.desiredRevision, observed, applyState, engineState, lastError); err != nil {
			return internalError()
		}
	}
	record.observedRevision = observed
	record.dataPlaneState = applyState
	record.lastError = lastError
	record.relay.EngineState = engineState
	s.devices[deviceID] = record
	return nil
}

// MarkRelayStopped records an actual lifecycle stop, not public unreachability.
func (s *Service) MarkRelayStopped(deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if !exists {
		return &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
	}
	if s.store != nil {
		if err := s.store.MarkRelayStopped(deviceID); err != nil {
			return internalError()
		}
	}
	record.dataPlaneState = "disabled_by_relay"
	record.relay.EngineState = "stopped"
	record.relay.DesiredState = "desired_stopped"
	s.devices[deviceID] = record
	return nil
}

// RecordAgentMetadata persists secret-free agent contract and service state from
// an already authenticated device. Empty values preserve legacy-agent compatibility.
func (s *Service) RecordAgentMetadata(deviceID, agentVersion string, capabilities []string, serviceState string, platformCapabilities []string, networkPhase string) error {
	agentVersion = strings.TrimSpace(agentVersion)
	serviceState = strings.TrimSpace(serviceState)
	networkPhase = strings.TrimSpace(networkPhase)
	switch networkPhase {
	case "", "waiting_network", "reconnecting", "connected", "revoked":
	default:
		return &Error{Code: "invalid_agent_metadata", Status: http.StatusBadRequest, Message: "network phase is unsupported"}
	}
	if !validAgentMetadataText(agentVersion, 64) || !validAgentMetadataText(serviceState, 32) || len(capabilities) > 16 || len(platformCapabilities) > 16 {
		return &Error{Code: "invalid_agent_metadata", Status: http.StatusBadRequest, Message: "agent metadata exceeds its safe schema"}
	}
	for _, list := range [][]string{capabilities, platformCapabilities} {
		for _, capability := range list {
			if !validAgentMetadataText(capability, 32) {
				return &Error{Code: "invalid_agent_metadata", Status: http.StatusBadRequest, Message: "agent capability contains invalid characters"}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if !exists {
		return &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
	}
	if s.store != nil {
		if err := s.store.UpdateAgentMetadata(deviceID, agentVersion, capabilities, serviceState, platformCapabilities, networkPhase); err != nil {
			return internalError()
		}
	}
	record.agentVersion = agentVersion
	record.capabilities = append([]string(nil), capabilities...)
	record.serviceState = serviceState
	record.platformCapabilities = append([]string(nil), platformCapabilities...)
	record.networkPhase = networkPhase
	s.devices[deviceID] = record
	return nil
}

func validAgentMetadataText(value string, maximum int) bool {
	if utf8.RuneCountInString(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

// TouchDeviceManagement records a successful connector management call.
func (s *Service) TouchDeviceManagement(deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if exists {
		record.lastError = ""
		record.lastManagementAt = s.now().UTC()
		s.devices[deviceID] = record
	}
}

// Now exposes the service clock for lease and sync timestamps.
func (s *Service) Now() time.Time { return s.now().UTC() }

// IsUnauthorized reports whether an error represents a device auth failure.
func IsUnauthorized(err error) bool {
	var apiError *Error
	return errors.As(err, &apiError) && apiError.Status == http.StatusUnauthorized
}
