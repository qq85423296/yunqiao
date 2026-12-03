package privateaccess

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const vaultRefPrefix = "vault:"
const vaultSecretSize = 32
const vaultPendingPrefix = ".pending-"

var (
	ErrInvalidVaultRef = errors.New("invalid private credential reference")
	ErrVaultClosed     = errors.New("private credential vault is closed")
	ErrVaultUnsafe     = errors.New("private credential vault has unsafe filesystem state")
	ErrVaultNotFound   = errors.New("private credential not found")
	ErrVaultIO         = errors.New("private credential vault filesystem operation failed")
)

// Vault is a manager-only, independent disk credential store. Only opaque
// references may enter database records, API responses or call logs. It is not
// connected to the manager, engine, or existing public credential mechanisms.
//
// The caller supplies one absolute directory under its control, with an existing
// parent. Existing roots must already be 0700; files must already be 0600. These
// permissions are a plaintext disk storage boundary, not encryption at rest.
// Windows is refused until native ACL protection has been implemented and tested.
// The manager OS account and directory ancestors must be trusted: this does not
// defend against root or another process running as the manager account.
//
// No secret is retained in the struct, including unexported fields. The directory
// handle prevents a renamed or replaced ancestor from redirecting file I/O.
// Closing a vault does not remove persisted credentials.
type Vault struct {
	mu   sync.Mutex
	root *os.Root
	dir  string
}

// NewVault opens or creates a single fixed private directory. It refuses relative
// paths, path normalization, symlinks in any component and unsafe existing modes.
// It does not chmod existing files or create arbitrary ancestor directories.
func NewVault(rootDir string) (*Vault, error) {
	if runtime.GOOS == "windows" {
		return nil, errors.New("private manager credential vault requires verified Unix permissions; Windows is unsupported")
	}
	if rootDir == "" || !filepath.IsAbs(rootDir) || filepath.Clean(rootDir) != rootDir || rootDir == string(filepath.Separator) {
		return nil, ErrVaultUnsafe
	}
	if _, err := vaultPathInfo(rootDir, true); err != nil {
		return nil, err
	}
	if err := os.Mkdir(rootDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ErrVaultIO
	}
	info, err := vaultPathInfo(rootDir, false)
	if err != nil {
		return nil, err
	}
	if !privateVaultDirectory(info) {
		return nil, ErrVaultUnsafe
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, ErrVaultIO
	}
	v := &Vault{root: root, dir: rootDir}
	if err := v.checkRoot(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return v, nil
}

// Generate creates a new cryptographically random 32-byte credential and an
// independent random opaque reference. It never returns plaintext. References
// have no caller-chosen filename or path component and never overwrite a file.
func (v *Vault) Generate() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkRoot(); err != nil {
		return "", err
	}
	secret := make([]byte, vaultSecretSize)
	defer clear(secret)
	if _, err := rand.Read(secret); err != nil {
		return "", errors.New("private credential randomness unavailable")
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return "", errors.New("private credential reference randomness unavailable")
	}
	name := hex.EncodeToString(id)
	if err := v.publish(name, secret); err != nil {
		return "", err
	}
	return vaultRefPrefix + name, nil
}

// Resolve is exclusively for a trusted engine adapter. Do not expose it through
// an HTTP handler, serialization or logging. The returned bytes belong to the
// caller, which must clear them after use. This foundation provides no engine
// authorization gate; production wiring remains pending protocol acceptance.
func (v *Vault) Resolve(ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkRoot(); err != nil {
		return nil, err
	}
	name, err := vaultRefName(ref)
	if err != nil {
		return nil, err
	}
	before, err := v.credentialInfo(name)
	if err != nil {
		return nil, err
	}
	file, err := v.root.Open(name)
	if err != nil {
		return nil, ErrVaultIO
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !privateVaultCredential(opened) || !os.SameFile(before, opened) {
		return nil, ErrVaultUnsafe
	}
	// Check the pathname again before reading, so a replaced symlink cannot be
	// accepted merely because it points to the same inode inside the directory.
	after, err := v.credentialInfo(name)
	if err != nil || !os.SameFile(opened, after) {
		return nil, ErrVaultUnsafe
	}
	secret, err := io.ReadAll(io.LimitReader(file, vaultSecretSize+1))
	if err != nil || len(secret) != vaultSecretSize {
		clear(secret)
		return nil, ErrVaultUnsafe
	}
	if err := file.Close(); err != nil {
		clear(secret)
		return nil, ErrVaultIO
	}
	return secret, nil
}

// Delete is idempotent for a missing valid reference. It only unlinks a verified
// regular credential file under the opened vault directory; it never traverses,
// follows a symlink, deletes a directory, or performs recursive removal. Disk
// deletion is not a guarantee of physical secure erasure on the backing storage.
func (v *Vault) Delete(ref string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkRoot(); err != nil {
		return err
	}
	name, err := vaultRefName(ref)
	if err != nil {
		return err
	}
	if _, err := v.credentialInfo(name); err != nil {
		if errors.Is(err, ErrVaultNotFound) {
			return nil
		}
		return err
	}
	// name is exactly 64 lowercase hex characters, and checkRoot has verified
	// the absolute directory identity. Remove is relative to that fixed handle.
	if err := v.removeFile(name); err != nil {
		return err
	}
	return v.syncDirectory()
}

// Close serializes with active operations and is idempotent. It retains no secret
// bytes and does not remove the directory or its credential files.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.root == nil {
		return nil
	}
	err := v.root.Close()
	v.root = nil
	if err != nil {
		return ErrVaultIO
	}
	return nil
}

func vaultRefName(ref string) (string, error) {
	if !strings.HasPrefix(ref, vaultRefPrefix) {
		return "", ErrInvalidVaultRef
	}
	name := strings.TrimPrefix(ref, vaultRefPrefix)
	if !vaultHexName(name) {
		return "", ErrInvalidVaultRef
	}
	return name, nil
}

func vaultHexName(name string) bool {
	if len(name) != 64 {
		return false
	}
	for _, c := range name {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func privateVaultDirectory(info os.FileInfo) bool {
	return info != nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm() == 0700 && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}

func privateVaultCredential(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 && info.Size() == vaultSecretSize
}

// vaultPathInfo walks absolute path components without following symlinks. Only
// the final component may be missing during creation; ancestor modes belong to
// the manager deployment boundary and are not changed here.
func vaultPathInfo(path string, allowMissing bool) (os.FileInfo, error) {
	var components []string
	for next := path; ; next = filepath.Dir(next) {
		components = append(components, next)
		if next == filepath.Dir(next) {
			break
		}
	}
	var info os.FileInfo
	for i := len(components) - 1; i >= 0; i-- {
		current, err := os.Lstat(components[i])
		if err != nil {
			if allowMissing && i == 0 && errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, ErrVaultUnsafe
		}
		if !current.IsDir() || current.Mode()&os.ModeSymlink != 0 {
			return nil, ErrVaultUnsafe
		}
		info = current
	}
	return info, nil
}

func (v *Vault) checkRoot() error {
	if v.root == nil {
		return ErrVaultClosed
	}
	pathInfo, err := vaultPathInfo(v.dir, false)
	if err != nil || !privateVaultDirectory(pathInfo) {
		return ErrVaultUnsafe
	}
	opened, err := v.root.Stat(".")
	if err != nil || !privateVaultDirectory(opened) || !os.SameFile(pathInfo, opened) {
		return ErrVaultUnsafe
	}
	return nil
}

func (v *Vault) credentialInfo(name string) (os.FileInfo, error) {
	if !vaultHexName(name) {
		return nil, ErrInvalidVaultRef
	}
	info, err := v.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrVaultNotFound
	}
	if err != nil {
		return nil, ErrVaultIO
	}
	if !privateVaultCredential(info) {
		return nil, ErrVaultUnsafe
	}
	return info, nil
}

// publish requires the vault lock and a checked root. A same-directory private
// temporary file is fully written, synced and closed before atomic hard-link
// publication. Link refuses an existing destination, including symlinks. Only
// complete 0600 credentials ever appear under a reference; no rename overwrite
// is possible even when separate vault handles generate concurrently.
func (v *Vault) publish(name string, secret []byte) (result error) {
	if !vaultHexName(name) || len(secret) != vaultSecretSize {
		return ErrVaultUnsafe
	}
	pendingID := make([]byte, 32)
	if _, err := rand.Read(pendingID); err != nil {
		return ErrVaultIO
	}
	pending := vaultPendingPrefix + hex.EncodeToString(pendingID)
	file, err := v.root.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrVaultIO
	}
	closed := false
	published := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
		if err := v.removeFile(pending); err != nil {
			result = ErrVaultIO
		}
		if result != nil && published {
			_ = v.removeFile(name)
		}
	}()
	// Some filesystems inherit owner execute or ACL state despite the requested
	// create mode. Tighten through this new file handle before writing any secret.
	if err := file.Chmod(0600); err != nil {
		return ErrVaultIO
	}
	created, err := file.Stat()
	if err != nil || !created.Mode().IsRegular() || created.Mode().Perm() != 0600 || created.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return ErrVaultUnsafe
	}
	if n, err := file.Write(secret); err != nil || n != len(secret) {
		return ErrVaultIO
	}
	complete, err := file.Stat()
	if err != nil || !privateVaultCredential(complete) {
		return ErrVaultUnsafe
	}
	if err := file.Sync(); err != nil {
		return ErrVaultIO
	}
	if err := file.Close(); err != nil {
		closed = true
		return ErrVaultIO
	}
	closed = true
	if err := v.root.Link(pending, name); err != nil {
		return ErrVaultIO
	}
	published = true
	if err := v.removeFile(pending); err != nil {
		return err
	}
	return v.syncDirectory()
}

// removeFile accepts only a validated opaque filename or a generated temporary
// filename. os.Root.Remove unlinks one entry and cannot escape the fixed root.
func (v *Vault) removeFile(name string) error {
	if !vaultHexName(name) && !(strings.HasPrefix(name, vaultPendingPrefix) && vaultHexName(strings.TrimPrefix(name, vaultPendingPrefix))) {
		return ErrInvalidVaultRef
	}
	if err := v.root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrVaultIO
	}
	return nil
}

func (v *Vault) syncDirectory() error {
	dir, err := v.root.Open(".")
	if err != nil {
		return ErrVaultIO
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil || closeErr != nil {
		return ErrVaultIO
	}
	return nil
}
