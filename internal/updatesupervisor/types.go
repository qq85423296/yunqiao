package updatesupervisor

import (
	"context"
	"errors"
	"log"
	"time"

	"yunqiao/internal/autoupdate"
)

var (
	ErrAlreadyRunning   = errors.New("update supervisor already running")
	ErrRecoveryRequired = errors.New("update supervisor recovery_required")
	ErrUnsupported      = errors.New("updatesupervisor requires linux")
)

const (
	HealthSocketEnvironment = "YUNQIAO_UPDATE_HEALTH_SOCKET"
	LaunchIDEnvironment     = "YUNQIAO_UPDATE_LAUNCH_ID"
)

// UpdateClient is deliberately small so automatic-loop tests never need real
// network access. Candidate.Signature is the already verified raw detached
// signature returned by Discover and is persisted with RawManifest.
type UpdateClient interface {
	Discover(ctx context.Context, role, goos, arch string) (autoupdate.Candidate, error)
	Download(ctx context.Context, candidate autoupdate.Candidate, destination string) error
}

// ProcessSpec contains only supervisor-controlled process settings. Args are
// already expanded and are passed directly to execve, never through a shell.
type ProcessSpec struct {
	Binary string
	Dir    string
	Args   []string
	Env    []string
	UID    int
	GID    int
}

// ChildProcess owns exactly one exec.Cmd and one Wait result channel.
type ChildProcess interface {
	PID() int
	Done() <-chan error
	Terminate() error
	Kill() error
	KillGroup() error
	ExecutableMatches(path string) bool
}

type ProcessStarter interface {
	Start(ctx context.Context, spec ProcessSpec) (ChildProcess, error)
}

type Dependencies struct {
	Client  UpdateClient
	Now     func() time.Time
	Logger  *log.Logger
	Ticks   <-chan time.Time
	Starter ProcessStarter
}

type InitOptions struct {
	ManifestPath  string
	SignaturePath string
	PackagePath   string
	Now           func() time.Time
}

// Release is the durable identity of one verified installed package.
type Release struct {
	ID             string `json:"id"`
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	ReleaseSeq     uint64 `json:"release_seq"`
	Commit         string `json:"commit"`
	DataSchema     string `json:"data_schema"`
	AppSHA256      string `json:"app_sha256"`
	EngineSHA256   string `json:"engine_sha256"`
}

type State struct {
	Schema        int               `json:"schema"`
	Current       Release           `json:"current"`
	Previous      *Release          `json:"previous,omitempty"`
	HighestSeq    uint64            `json:"highest_seq"`
	HighestDigest string            `json:"highest_digest"`
	Seen          map[string]string `json:"seen"`
	FailedDigests map[string]bool   `json:"failed_digests"`
}

type Journal struct {
	Schema int     `json:"schema"`
	Phase  string  `json:"phase"`
	From   Release `json:"from"`
	To     Release `json:"to"`
}
