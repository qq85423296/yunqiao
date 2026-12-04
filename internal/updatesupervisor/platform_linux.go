//go:build linux

package updatesupervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func osGetuid() int { return os.Getuid() }
func osGetgid() int { return os.Getgid() }

func (c Config) validateIdentity(uid, gid int) error {
	if uid == 0 {
		if c.ChildUID <= 0 || c.ChildGID <= 0 {
			return fmt.Errorf("root supervisor requires child_uid and child_gid greater than zero")
		}
		return nil
	}
	if c.ChildUID != uid || c.ChildGID != gid {
		return fmt.Errorf("non-root supervisor can only use its current uid/gid")
	}
	return nil
}

func validateTrustedParentChain(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("trusted path must be clean and absolute")
	}
	for current := filepath.Dir(path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				// init may create missing directories; every newly created parent is
				// checked again before any candidate or child operation.
				if current == "/" {
					return err
				}
				continue
			}
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || fileUID(info) != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("root deployment ancestor %s must be root-owned, non-symlink and not group/other writable", current)
		}
		if current == "/" {
			break
		}
	}
	return nil
}

func platformConfigFile(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("config path must be absolute")
	}
	if err := rejectSymlinkComponents(path, false); err != nil {
		return fmt.Errorf("unsafe config path: %w", err)
	}
	if err := validateTrustedParentChain(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("config must be a regular 0600/0400 file")
	}
	if fileUID(info) != os.Geteuid() {
		return fmt.Errorf("config must be owned by the supervisor uid")
	}
	return nil
}

func rejectSymlinkComponents(path string, allowMissing bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("path must be clean and absolute")
	}
	current := string(filepath.Separator)
	components := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for _, component := range components {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			if allowMissing && os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink component %s", current)
		}
	}
	return nil
}

func fileUID(info os.FileInfo) int {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(stat.Uid)
}

func fileGID(info os.FileInfo) int {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(stat.Gid)
}

func syscallKill(pid, signal int) error {
	return syscall.Kill(pid, syscall.Signal(signal))
}
