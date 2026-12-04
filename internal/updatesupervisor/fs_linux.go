//go:build linux

package updatesupervisor

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var releaseIDPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-[0-9a-f]{16}$`)

func trustedUID() int { return os.Geteuid() }

func ensureTrustedDirectory(path string, mode os.FileMode, create bool) error {
	if err := validateTrustedParentChain(path); err != nil {
		return err
	}
	if create {
		if err := os.MkdirAll(path, mode); err != nil {
			return err
		}
	}
	if err := validateTrustedParentChain(path); err != nil {
		return err
	}
	if err := rejectSymlinkComponents(path, false); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || fileUID(info) != trustedUID() || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("directory %s must be owned by uid %d and not group/other writable", path, trustedUID())
	}
	if !create && info.Mode().Perm() != mode {
		return fmt.Errorf("directory %s mode is %04o, want %04o", path, info.Mode().Perm(), mode)
	}
	if create && info.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
	}
	return nil
}

func ensureChildDirectory(path string, cfg Config, create bool) error {
	if path == cfg.DataDir {
		if err := validateTrustedParentChain(path); err != nil {
			return err
		}
	}
	if create {
		if err := rejectSymlinkComponents(path, true); err != nil {
			return err
		}
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
	}
	if path == cfg.DataDir {
		if err := validateTrustedParentChain(path); err != nil {
			return err
		}
	}
	if err := rejectSymlinkComponents(path, false); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if create && (fileUID(info) != cfg.ChildUID || fileGID(info) != cfg.ChildGID || info.Mode().Perm() != 0o700) {
		if err := os.Chown(path, cfg.ChildUID, cfg.ChildGID); err != nil {
			return fmt.Errorf("chown child directory %s: %w", path, err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
	}
	if !create && (fileUID(info) != cfg.ChildUID || fileGID(info) != cfg.ChildGID || info.Mode().Perm() != 0o700) {
		return fmt.Errorf("child directory %s must be 0700 and owned by configured child uid/gid", path)
	}
	info, err = os.Lstat(path)
	if err != nil || fileUID(info) != cfg.ChildUID || fileGID(info) != cfg.ChildGID || info.Mode().Perm() != 0o700 {
		return fmt.Errorf("child directory %s ownership/mode verification failed", path)
	}
	return nil
}

func ensureRunLayout(cfg Config) error {
	if err := ensureTrustedDirectory(cfg.Root, 0o755, false); err != nil {
		return fmt.Errorf("unsafe root: %w", err)
	}
	if err := ensureTrustedDirectory(filepath.Join(cfg.Root, "releases"), 0o755, false); err != nil {
		return err
	}
	if err := ensureTrustedDirectory(filepath.Join(cfg.Root, ".staging"), 0o711, false); err != nil {
		return err
	}
	if err := ensureChildDirectory(cfg.DataDir, cfg, false); err != nil {
		return fmt.Errorf("unsafe data_dir: %w", err)
	}
	return ensureChildDirectory(filepath.Join(cfg.DataDir, "run"), cfg, false)
}

func secureReadFile(path string, limit int64, owner int) ([]byte, error) {
	if err := rejectSymlinkComponents(path, false); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file within %d bytes", path, limit)
	}
	if owner >= 0 && fileUID(info) != owner {
		return nil, fmt.Errorf("%s has unsafe owner", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return raw, nil
}

func requireTrustedFileMode(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || fileUID(info) != trustedUID() || info.Mode().Perm() != mode {
		return fmt.Errorf("file %s must be regular, supervisor-owned and mode %04o (got mode %04o uid %d regular=%t)", path, mode, info.Mode().Perm(), fileUID(info), info.Mode().IsRegular())
	}
	return nil
}

func writeFileSync(path string, raw []byte, mode os.FileMode, exclusive bool) error {
	flags := os.O_WRONLY | os.O_CREATE
	if exclusive {
		flags |= os.O_EXCL
	} else {
		flags |= os.O_TRUNC
	}
	file, err := os.OpenFile(path, flags, mode)
	if err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(raw); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func atomicWriteJSON(path string, value any) error {
	if err := rejectSymlinkComponents(filepath.Dir(path), false); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || fileUID(info) != trustedUID() || info.Mode().Perm() != 0o600 {
			return fmt.Errorf("unsafe existing state file %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	random := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return err
	}
	temporary := path + ".tmp." + hex.EncodeToString(random)
	if err := writeFileSync(temporary, raw, 0o600, true); err != nil {
		return err
	}
	defer os.Remove(temporary)
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	return fsyncDir(filepath.Dir(path))
}

func fsyncDir(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func fsyncTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != root && entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink in verified release: %s", path)
		}
		if entry.IsDir() {
			return fsyncDir(path)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("non-regular release member: %s", path)
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		syncErr := file.Sync()
		closeErr := file.Close()
		return errors.Join(syncErr, closeErr)
	})
}

func releaseTarget(id string) (string, error) {
	if !releaseIDPattern.MatchString(id) {
		return "", fmt.Errorf("invalid release id %q", id)
	}
	return filepath.Join("releases", id), nil
}

func resolveCurrent(root string) (string, error) {
	path := filepath.Join(root, "current")
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 || fileUID(info) != trustedUID() {
		return "", fmt.Errorf("current must be a supervisor-owned symlink")
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(target) || filepath.Clean(target) != target || strings.Count(target, string(filepath.Separator)) != 1 {
		return "", fmt.Errorf("current target must be one relative releases/<id> path")
	}
	if !strings.HasPrefix(target, "releases"+string(filepath.Separator)) {
		return "", fmt.Errorf("current target escapes releases")
	}
	id := strings.TrimPrefix(target, "releases"+string(filepath.Separator))
	if _, err := releaseTarget(id); err != nil {
		return "", err
	}
	return id, nil
}

func switchCurrent(root, id string) error {
	target, err := releaseTarget(id)
	if err != nil {
		return err
	}
	if err := ensureTrustedDirectory(filepath.Join(root, "releases", id), 0o555, false); err != nil {
		return err
	}
	random := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return err
	}
	temporary := filepath.Join(root, ".current.tmp."+hex.EncodeToString(random))
	if err := os.Symlink(target, temporary); err != nil {
		return err
	}
	defer os.Remove(temporary)
	if err := os.Rename(temporary, filepath.Join(root, "current")); err != nil {
		return err
	}
	return fsyncDir(root)
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fsyncDir(filepath.Dir(path))
}

func validateAnchoredChildDirectory(root *os.Root, name string, cfg Config) error {
	if name != "." && (filepath.IsAbs(name) || filepath.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../")) {
		return fmt.Errorf("unsafe root-relative child directory %q", name)
	}
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || fileUID(info) != cfg.ChildUID || fileGID(info) != cfg.ChildGID {
		return fmt.Errorf("anchored child directory %s must be non-symlink 0700 and owned by configured child uid/gid", name)
	}
	return nil
}

func openDataAnchorWithoutRun(cfg Config) (*os.Root, error) {
	root, err := os.OpenRoot(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if err := validateAnchoredChildDirectory(root, ".", cfg); err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

func ensureAnchoredRunBase(root *os.Root, cfg Config) error {
	info, err := root.Lstat("run")
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := root.Mkdir("run", 0o700); err != nil {
			return err
		}
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		// Reject before Chown/Chmod can perform even an anchored operation on a
		// replacement. Absolute/external symlink targets are never followed.
		return fmt.Errorf("bootstrap run base must be a real directory")
	}
	if err := root.Lchown("run", cfg.ChildUID, cfg.ChildGID); err != nil {
		return err
	}
	if err := root.Chmod("run", 0o700); err != nil {
		return err
	}
	return validateAnchoredChildDirectory(root, "run", cfg)
}

func openDataAnchor(cfg Config) (*os.Root, error) {
	root, err := openDataAnchorWithoutRun(cfg)
	if err != nil {
		return nil, err
	}
	if err := validateAnchoredChildDirectory(root, "run", cfg); err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

func createAnchoredRunDir(root *os.Root, name string, cfg Config) error {
	if err := root.Mkdir(name, 0o700); err != nil {
		return err
	}
	if err := root.Lchown(name, cfg.ChildUID, cfg.ChildGID); err != nil {
		return err
	}
	if err := root.Chmod(name, 0o700); err != nil {
		return err
	}
	return validateAnchoredChildDirectory(root, name, cfg)
}

func removeAnchoredRunDir(root *os.Root, name string) error {
	return root.RemoveAll(name)
}

func removeTree(path string) error {
	// Verified releases are 0555/0444. Before deleting a known staging/test
	// tree, restore owner write on directories only; never follow symlinks.
	_ = filepath.WalkDir(path, func(current string, entry os.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_ = os.Chmod(current, 0o700)
		}
		return nil
	})
	return os.RemoveAll(path)
}

func acquireLock(root string) (*os.File, error) {
	path := filepath.Join(root, "lock")
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || fileUID(info) != trustedUID() || info.Mode().Perm() != 0o600 {
			return nil, fmt.Errorf("unsafe lock file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || fileUID(openedInfo) != trustedUID() {
		file.Close()
		return nil, fmt.Errorf("unsafe opened lock file")
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrAlreadyRunning
		}
		return nil, err
	}
	return file, nil
}
