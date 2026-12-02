package connector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"yunqiao/internal/syncmodel"
)

const (
	syncStateFilename      = "sync-state.json"
	lastGoodConfigFilename = "last-good-config.json"
	rebindBackupDirectory  = "rebind-backups"
)

// SyncState is the durable, secret-free synchronization cursor. CurrentRevision
// is the last known effective revision; AttemptRevision can be newer and failed.
type SyncState struct {
	AgentBootID          string     `json:"agentBootID"`
	ReportSeq            uint64     `json:"reportSeq"`
	CurrentRevision      uint64     `json:"currentRevision"`
	AttemptID            string     `json:"attemptID,omitempty"`
	AttemptDeviceID      string     `json:"attemptDeviceID,omitempty"`
	AttemptRevision      uint64     `json:"attemptRevision,omitempty"`
	EffectiveHash        string     `json:"effectiveHash,omitempty"`
	LastError            string     `json:"lastError,omitempty"`
	LastSyncTime         *time.Time `json:"lastSyncTime,omitempty"`
	ApplyState           string     `json:"applyState,omitempty"`
	NetworkPhase         string     `json:"network_phase,omitempty"`
	Revoked              bool       `json:"revoked,omitempty"`
	CompletedDiagnostics []string   `json:"completedDiagnostics,omitempty"`
}

func (s SyncState) validate() error {
	if !validAttemptID(s.AgentBootID) {
		return fmt.Errorf("sync state agent boot ID is missing or invalid")
	}
	if s.AttemptID != "" && (!validAttemptID(s.AttemptID) || !validCredentialText(s.AttemptDeviceID, 1, 128) || s.AttemptRevision == 0) {
		return fmt.Errorf("sync state apply attempt is incomplete or invalid")
	}
	if s.AttemptID == "" && (s.AttemptDeviceID != "" || s.AttemptRevision != 0) {
		return fmt.Errorf("sync state apply attempt metadata is orphaned")
	}
	if s.LastSyncTime != nil && s.LastSyncTime.IsZero() {
		return fmt.Errorf("sync state last sync time is invalid")
	}
	switch s.NetworkPhase {
	case "", "waiting_network", "reconnecting", "connected", "revoked":
	default:
		return fmt.Errorf("sync state network phase is invalid")
	}
	if s.Revoked != (s.NetworkPhase == "revoked") {
		return fmt.Errorf("sync state revocation and network phase disagree")
	}
	seen := make(map[string]struct{}, len(s.CompletedDiagnostics))
	for _, taskID := range s.CompletedDiagnostics {
		if !validCredentialText(taskID, 1, 128) {
			return fmt.Errorf("sync state diagnostic task ID is invalid")
		}
		if _, exists := seen[taskID]; exists {
			return fmt.Errorf("sync state diagnostic task IDs are duplicated")
		}
		seen[taskID] = struct{}{}
	}
	return nil
}

// SaveSyncState atomically persists the complete cursor with mode 0600.
func (s *Store) SaveSyncState(state SyncState) error {
	if err := state.validate(); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sync state: %w", err)
	}
	return s.writeAtomic(syncStateFilename, append(encoded, '\n'))
}

// LoadSyncState rejects malformed state without including file contents in errors.
func (s *Store) LoadSyncState() (SyncState, error) {
	encoded, err := os.ReadFile(filepath.Join(s.dir, syncStateFilename))
	if err != nil {
		return SyncState{}, fmt.Errorf("read sync state: %w", err)
	}
	state, err := decodeSyncState(encoded)
	if err != nil {
		return SyncState{}, err
	}
	return state, nil
}

func decodeSyncState(encoded []byte) (SyncState, error) {
	var state SyncState
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return SyncState{}, fmt.Errorf("decode sync state safely: malformed or unsupported JSON")
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return SyncState{}, fmt.Errorf("decode sync state safely: trailing or malformed JSON data")
	}
	if err := state.validate(); err != nil {
		return SyncState{}, fmt.Errorf("validate sync state: %w", err)
	}
	return state, nil
}

// SaveLastGoodConfig stores only an actually applied, hash-valid configuration.
func (s *Store) SaveLastGoodConfig(envelope syncmodel.ConfigEnvelope) error {
	if err := envelope.ValidateHash(); err != nil {
		return fmt.Errorf("validate last good configuration: %w", err)
	}
	encoded, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return fmt.Errorf("encode last good configuration: %w", err)
	}
	return s.writeAtomic(lastGoodConfigFilename, append(encoded, '\n'))
}

// LoadLastGoodConfig validates both syntax and integrity before exposing a cache.
func (s *Store) LoadLastGoodConfig() (syncmodel.ConfigEnvelope, error) {
	encoded, err := os.ReadFile(filepath.Join(s.dir, lastGoodConfigFilename))
	if err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("read last good configuration: %w", err)
	}
	var envelope syncmodel.ConfigEnvelope
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("decode last good configuration safely: malformed or unsupported JSON")
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("decode last good configuration safely: trailing or malformed JSON data")
	}
	if err := envelope.ValidateHash(); err != nil {
		return syncmodel.ConfigEnvelope{}, fmt.Errorf("validate last good configuration: invalid or tampered envelope")
	}
	return envelope, nil
}

// BackupForRebind quarantines active identity and managed cache before any new
// exchange. Renaming, rather than copying, prevents an automatic old-data-plane
// recovery if the subsequent pairing attempt fails or the process restarts.
func (s *Store) BackupForRebind(now time.Time) (string, error) {
	suffix, err := randomHex(4)
	if err != nil {
		return "", fmt.Errorf("generate rebind backup ID: %w", err)
	}
	backupDir := filepath.Join(s.dir, rebindBackupDirectory, now.UTC().Format("20060102T150405.000000000Z")+"-"+suffix)
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return "", fmt.Errorf("create rebind backup: %w", err)
	}
	if err := os.Chmod(backupDir, 0700); err != nil {
		return "", fmt.Errorf("secure rebind backup: %w", err)
	}
	for _, name := range []string{
		credentialsFilename, credentialBlobFilename, attemptFilename, syncStateFilename, lastGoodConfigFilename,
		"frpc.toml", "frpc-boot-id", "managed-frpc.toml", "managed-frpc.backup", "managed", "engine",
	} {
		source := filepath.Join(s.dir, name)
		if _, err := os.Lstat(source); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("inspect managed rebind state: %w", err)
		}
		if err := os.Rename(source, filepath.Join(backupDir, name)); err != nil {
			return "", fmt.Errorf("quarantine managed rebind state: %w", err)
		}
	}
	return backupDir, nil
}
