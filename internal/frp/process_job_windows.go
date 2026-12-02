//go:build windows

package frp

import (
	"fmt"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type clientProcessJob interface{ Close() error }

type windowsClientJob struct {
	handle windows.Handle
	once   sync.Once
	err    error
}

func newClientProcessJob() (clientProcessJob, error) {
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create frpc job object: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(handle, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("set frpc job kill-on-close: %w", err)
	}
	return &windowsClientJob{handle: handle}, nil
}

func assignClientProcess(job clientProcessJob, command *exec.Cmd) error {
	if job == nil {
		return fmt.Errorf("Windows frpc job is required")
	}
	managed, ok := job.(*windowsClientJob)
	if !ok || command.Process == nil {
		return fmt.Errorf("invalid Windows frpc job or process")
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(command.Process.Pid))
	if err != nil {
		return fmt.Errorf("open frpc process for job assignment: %w", err)
	}
	defer windows.CloseHandle(process)
	if err := windows.AssignProcessToJobObject(managed.handle, process); err != nil {
		return fmt.Errorf("assign frpc to job object: %w", err)
	}
	return nil
}

func (j *windowsClientJob) Close() error {
	j.once.Do(func() {
		j.err = windows.CloseHandle(j.handle)
	})
	return j.err
}
