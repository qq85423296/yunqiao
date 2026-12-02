//go:build !windows

package frp

import "os/exec"

type clientProcessJob interface{ Close() error }

func newClientProcessJob() (clientProcessJob, error)        { return nil, nil }
func assignClientProcess(clientProcessJob, *exec.Cmd) error { return nil }
