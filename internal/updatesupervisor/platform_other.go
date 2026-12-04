//go:build !linux

package updatesupervisor

import "fmt"

func osGetuid() int { return -1 }
func osGetgid() int { return -1 }

func (c Config) validateIdentity(uid, gid int) error { return ErrUnsupported }
func platformConfigFile(path string) error           { return ErrUnsupported }
func syscallKill(pid, signal int) error              { return ErrUnsupported }

func unsupportedPlatformError() error {
	return fmt.Errorf("%w: automatic process supervision is unsupported", ErrUnsupported)
}
