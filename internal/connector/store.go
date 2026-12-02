package connector

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"yunqiao/internal/protocol"
)

const (
	credentialsFilename    = "credentials.json"
	credentialBlobFilename = "credential_blob"
	attemptFilename        = "pairing-attempt"
	repairTokenFilename    = "local-repair-token"
)

// Credentials is the secret local state needed after a successful exchange.
type Credentials struct {
	DeviceID         string                 `json:"device_id"`
	ControlToken     string                 `json:"control_token"`
	DataToken        string                 `json:"data_token"`
	RelayInstance    protocol.RelayInstance `json:"relay_instance"`
	DesiredRevision  uint64                 `json:"desired_revision"`
	ObservedRevision uint64                 `json:"observed_revision"`
	ManagerURL       string                 `json:"manager_url"`
}

// CredentialsFromExchange converts a wire response and supplies the configured URL fallback.
func CredentialsFromExchange(response protocol.ExchangeResponse, managerURL string) Credentials {
	if response.ManagerURL == "" {
		response.ManagerURL = managerURL
	}
	return Credentials{
		DeviceID:         response.DeviceID,
		ControlToken:     response.ControlToken,
		DataToken:        response.DataToken,
		RelayInstance:    response.RelayInstance,
		DesiredRevision:  response.DesiredRevision,
		ObservedRevision: response.ObservedRevision,
		ManagerURL:       response.ManagerURL,
	}
}

// Validate rejects incomplete or unsafe credential state without printing secret values.
func (c Credentials) Validate() error {
	if !validCredentialText(c.DeviceID, 1, 128) {
		return fmt.Errorf("credential device ID is missing or invalid")
	}
	if !validToken(c.ControlToken) || !validToken(c.DataToken) {
		return fmt.Errorf("credential tokens must be independent 32-byte hexadecimal values")
	}
	if c.ControlToken == c.DataToken {
		return fmt.Errorf("control and data tokens must be different")
	}
	if !validCredentialText(c.RelayInstance.RelayInstanceID, 1, 128) {
		return fmt.Errorf("relay instance ID is missing or invalid")
	}
	if !validPort(c.RelayInstance.BindPort) || !validPort(c.RelayInstance.VhostHTTPPort) {
		return fmt.Errorf("relay listener ports are invalid")
	}
	if c.RelayInstance.BindPort == c.RelayInstance.VhostHTTPPort {
		return fmt.Errorf("relay listener ports must be different")
	}
	remoteRange := c.RelayInstance.RemotePortRange
	if !validPort(remoteRange.Start) || !validPort(remoteRange.End) || remoteRange.Start > remoteRange.End {
		return fmt.Errorf("relay remote port range is invalid")
	}
	if portInRange(c.RelayInstance.BindPort, remoteRange) || portInRange(c.RelayInstance.VhostHTTPPort, remoteRange) {
		return fmt.Errorf("relay listener ports overlap the remote port range")
	}
	if c.RelayInstance.DesiredState == "" || c.RelayInstance.EngineState == "" {
		return fmt.Errorf("relay instance states are required")
	}
	if c.DesiredRevision == 0 || c.ObservedRevision > c.DesiredRevision {
		return fmt.Errorf("credential revisions are invalid")
	}
	if _, err := normalizeManagerURL(c.ManagerURL); err != nil {
		return err
	}
	return nil
}

// Store persists credentials and pairing attempts in one private directory.
type Store struct {
	dir string
}

// NewStore creates or tightens the private data directory to mode 0700.
func NewStore(dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("data directory is required")
	}
	store := &Store{dir: filepath.Clean(dataDir)}
	if err := os.MkdirAll(store.dir, 0700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	if err := os.Chmod(store.dir, 0700); err != nil {
		return nil, fmt.Errorf("secure data directory: %w", err)
	}
	return store, nil
}

// SaveCredentials validates and atomically replaces the platform credential
// store. Windows uses DPAPI credential_blob; other platforms retain 0600 JSON.
func (s *Store) SaveCredentials(credentials Credentials) error {
	if err := credentials.Validate(); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(credentials, "", "  ")
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	encoded = append(encoded, '\n')
	name, payload, err := protectCredentialPayload(encoded)
	if err != nil {
		return err
	}
	if err := s.writeAtomic(name, payload); err != nil {
		return err
	}
	if name != credentialsFilename {
		if err := s.verifyProtectedCredentials(credentials); err != nil {
			return fmt.Errorf("verify protected credential migration: %w", err)
		}
		if err := os.Remove(filepath.Join(s.dir, credentialsFilename)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove legacy plaintext credentials after verified migration: %w", err)
		}
	}
	return nil
}

func (s *Store) verifyProtectedCredentials(expected Credentials) error {
	encoded, err := os.ReadFile(filepath.Join(s.dir, credentialBlobFilename))
	if err != nil {
		return err
	}
	plaintext, err := unprotectCredentialPayload(encoded)
	if err != nil {
		return err
	}
	actual, err := decodeCredentials(plaintext)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(expected, actual) {
		return fmt.Errorf("protected credential content differs after migration")
	}
	return nil
}

// LoadCredentials prefers the protected blob, then validates a legacy JSON file.
// A valid legacy file is migrated only after the new protected file round-trips.
func (s *Store) LoadCredentials() (Credentials, error) {
	encoded, err := os.ReadFile(filepath.Join(s.dir, credentialBlobFilename))
	legacyMigration := false
	if err == nil {
		encoded, err = unprotectCredentialPayload(encoded)
		if err != nil {
			return Credentials{}, fmt.Errorf("decrypt credential blob: %w", err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		legacyMigration = protectedCredentialsAvailable
		encoded, err = os.ReadFile(filepath.Join(s.dir, credentialsFilename))
	}
	if err != nil {
		return Credentials{}, fmt.Errorf("read credentials: %w", err)
	}
	credentials, err := decodeCredentials(encoded)
	if err != nil {
		return Credentials{}, err
	}
	if legacyMigration {
		if err := s.SaveCredentials(credentials); err != nil {
			return Credentials{}, fmt.Errorf("migrate credentials to protected storage: %w", err)
		}
	}
	return credentials, nil
}

func decodeCredentials(encoded []byte) (Credentials, error) {
	var credentials Credentials
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credentials); err != nil {
		return Credentials{}, fmt.Errorf("decode credentials safely: malformed or unsupported JSON")
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Credentials{}, fmt.Errorf("decode credentials safely: trailing or malformed JSON data")
	}
	if err := credentials.Validate(); err != nil {
		return Credentials{}, fmt.Errorf("validate credentials: %w", err)
	}
	return credentials, nil
}

// PrepareAttempt returns an explicit attempt or reuses/creates the persisted attempt.
// The attempt is saved before the caller performs an exchange and is never auto-deleted.
func (s *Store) PrepareAttempt(explicit string) (string, error) {
	if explicit != "" {
		if !validAttemptID(explicit) {
			return "", fmt.Errorf("attempt ID must contain 8 to 128 characters and no control characters")
		}
		if err := s.writeAtomic(attemptFilename, []byte(explicit+"\n")); err != nil {
			return "", err
		}
		return explicit, nil
	}
	attempt, err := s.LoadAttempt()
	if err == nil {
		return attempt, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	attempt, err = randomHex(32)
	if err != nil {
		return "", fmt.Errorf("generate pairing attempt: %w", err)
	}
	if err := s.writeAtomic(attemptFilename, []byte(attempt+"\n")); err != nil {
		return "", err
	}
	return attempt, nil
}

// LoadAttempt loads the persisted retry identity.
func (s *Store) LoadAttempt() (string, error) {
	encoded, err := os.ReadFile(filepath.Join(s.dir, attemptFilename))
	if err != nil {
		return "", fmt.Errorf("read pairing attempt: %w", err)
	}
	attempt := strings.TrimSuffix(string(encoded), "\n")
	attempt = strings.TrimSuffix(attempt, "\r")
	if !validAttemptID(attempt) || strings.ContainsAny(attempt, "\r\n") {
		return "", fmt.Errorf("pairing attempt file is invalid")
	}
	return attempt, nil
}

// LocalRepairToken returns a stable 256-bit secret for loopback service repair.
// It is stored separately from manager credentials and never included in status.
func (s *Store) LocalRepairToken() (string, error) {
	path := filepath.Join(s.dir, repairTokenFilename)
	encoded, err := os.ReadFile(path)
	if err == nil {
		token := strings.TrimSpace(string(encoded))
		if !validToken(token) {
			return "", fmt.Errorf("local repair token is invalid")
		}
		return token, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read local repair token: %w", err)
	}
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	token := hex.EncodeToString(value)
	if err := s.writeAtomic(repairTokenFilename, []byte(token+"\n")); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) writeAtomic(name string, contents []byte) error {
	temporary, err := os.CreateTemp(s.dir, "."+name+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	temporaryName := temporary.Name()
	closed := false
	defer func() {
		if !closed {
			_ = temporary.Close()
		}
		_ = os.Remove(temporaryName)
	}()
	if err := temporary.Chmod(0600); err != nil {
		return fmt.Errorf("secure temporary file: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		closed = true
		return fmt.Errorf("close temporary file: %w", err)
	}
	closed = true
	if err := os.Rename(temporaryName, filepath.Join(s.dir, name)); err != nil {
		return fmt.Errorf("replace %s: %w", name, err)
	}
	return nil
}

func validToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validCredentialText(value string, minimum, maximum int) bool {
	if !utf8.ValidString(value) {
		return false
	}
	length := utf8.RuneCountInString(value)
	if length < minimum || length > maximum {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validAttemptID(value string) bool {
	return validCredentialText(value, 8, 128)
}

func validPort(port int) bool {
	return port >= 1 && port <= 65535
}

func portInRange(port int, portRange protocol.PortRange) bool {
	return port >= portRange.Start && port <= portRange.End
}

func randomHex(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}
