package manager

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

var errSetupAlreadyComplete = errors.New("initial administrator setup is already complete")

// PasswordAuth owns only the administrator password hash and one-time setup
// secret. Daily API Bearer tokens remain outside this type and are returned by
// the handler only after a verified password login.
type PasswordAuth struct {
	mu            sync.Mutex
	passwordFile  string
	bootstrapFile string
	hash          string
	setupRequired bool
	PublicURL     string
	RelayAddr     string
}

func LoadPasswordAuth(workDir string) (*PasswordAuth, error) {
	auth := &PasswordAuth{
		passwordFile:  filepath.Join(workDir, "admin-password.json"),
		bootstrapFile: filepath.Join(workDir, "setup-bootstrap"),
	}
	encoded, err := os.ReadFile(auth.passwordFile)
	if err == nil {
		var stored struct {
			BcryptHash string `json:"bcrypt_hash"`
			PublicURL  string `json:"public_url"`
			RelayAddr  string `json:"relay_addr"`
		}
		if err := json.Unmarshal(encoded, &stored); err != nil {
			return nil, fmt.Errorf("decode administrator password file: %w", err)
		}
		if !strings.HasPrefix(stored.BcryptHash, "$2") {
			return nil, fmt.Errorf("administrator password hash is invalid")
		}
		auth.hash = stored.BcryptHash
		auth.PublicURL = stored.PublicURL
		auth.RelayAddr = stored.RelayAddr
		return auth, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read administrator password file: %w", err)
	}
	auth.setupRequired = true
	_ = os.Remove(auth.bootstrapFile) // clean the legacy random-link flow
	return auth, nil
}

func (a *PasswordAuth) SetupRequired() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.setupRequired
}

func (a *PasswordAuth) Setup(password, publicURL, relayAddr string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.setupRequired {
		return errSetupAlreadyComplete
	}
	if err := validateAdminPassword(password); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword(passwordDigest(password), 12)
	if err != nil {
		return fmt.Errorf("hash administrator password: %w", err)
	}
	encoded, err := json.Marshal(struct {
		BcryptHash string `json:"bcrypt_hash"`
		PublicURL  string `json:"public_url"`
		RelayAddr  string `json:"relay_addr"`
	}{BcryptHash: string(hash), PublicURL: publicURL, RelayAddr: relayAddr})
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := writePrivateFileAtomic(a.passwordFile, encoded); err != nil {
		return err
	}
	if err := os.Remove(a.bootstrapFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(a.passwordFile)
		return fmt.Errorf("consume setup bootstrap: %w", err)
	}
	a.hash = string(hash)
	a.PublicURL = publicURL
	a.RelayAddr = relayAddr
	a.setupRequired = false
	return nil
}

func (a *PasswordAuth) Verify(password string) bool {
	a.mu.Lock()
	hash := a.hash
	required := a.setupRequired
	a.mu.Unlock()
	if required || hash == "" || validateAdminPassword(password) != nil {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), passwordDigest(password)) == nil
}

func normalizePublicEndpoint(raw string) (string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", "", fmt.Errorf("manager address must be a clean HTTP or HTTPS URL")
	}
	ip := net.ParseIP(parsed.Hostname())
	if ip == nil || ip.To4() == nil {
		return "", "", fmt.Errorf("manager address must contain a public IPv4 address for this deployment")
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("manager address must include a valid port")
	}
	host := ip.To4().String()
	return parsed.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)), host, nil
}

func validateAdminPassword(password string) error {
	if password == "" {
		return fmt.Errorf("password must not be empty")
	}
	return nil
}

func passwordDigest(password string) []byte {
	digest := sha256.Sum256([]byte(password))
	return digest[:]
}

func writePrivateFileAtomic(filename string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(filename), ".auth-*.tmp")
	if err != nil {
		return fmt.Errorf("create private auth file: %w", err)
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write private auth file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, filename); err != nil {
		return fmt.Errorf("replace private auth file: %w", err)
	}
	return os.Chmod(filename, 0600)
}
