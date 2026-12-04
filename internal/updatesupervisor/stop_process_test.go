package updatesupervisor

import (
	"errors"
	"testing"
	"time"
)

type completedChildStub struct {
	done    chan error
	signals int
}

func (p *completedChildStub) PID() int                      { return 4242 }
func (p *completedChildStub) Done() <-chan error            { return p.done }
func (p *completedChildStub) ExecutableMatches(string) bool { return false }
func (p *completedChildStub) Terminate() error              { p.signals++; return nil }
func (p *completedChildStub) Kill() error                   { p.signals++; return nil }
func (p *completedChildStub) KillGroup() error              { p.signals++; return nil }

func completedChild(err error) *completedChildStub {
	done := make(chan error, 1)
	done <- err
	close(done)
	return &completedChildStub{done: done}
}

func TestStopProcessReadyDonePreservesCleanupError(t *testing.T) {
	cleanupErr := errors.New("private child wait/group cleanup failed")
	process := completedChild(cleanupErr)
	supervisor := &Supervisor{cfg: Config{StopTimeout: time.Millisecond}}
	if err := supervisor.stopProcess(process); !errors.Is(err, cleanupErr) {
		t.Fatalf("stopProcess error = %v, want preserved cleanup error", err)
	}
	if process.signals != 0 {
		t.Fatalf("already completed child received %d additional signals", process.signals)
	}
}

func TestStopProcessReadyDoneCleanChildIsIdempotent(t *testing.T) {
	process := completedChild(nil)
	supervisor := &Supervisor{cfg: Config{StopTimeout: time.Millisecond}}
	if err := supervisor.stopProcess(process); err != nil {
		t.Fatalf("clean completed child stop = %v, want nil", err)
	}
	if process.signals != 0 {
		t.Fatalf("clean completed child received %d additional signals", process.signals)
	}
}
