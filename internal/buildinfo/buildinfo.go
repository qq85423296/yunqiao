// Package buildinfo exposes immutable release identity and the private health
// handshake used by an update supervisor. It never opens the application state.
package buildinfo

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
)

const (
	// RoleManager and RoleConnector are the only release identities emitted by
	// this module. The updater must select an artifact using the same role.
	RoleManager   = "manager"
	RoleConnector = "connector"

	// These are persistent-data compatibility baselines, not application or wire
	// versions. manager-m1-http-tcp-private-ledger-6 covers the public device and
	// enrollment tables, HTTP/TCP channels and apps, and private ledger schema 6.
	// connector-local-state-syncmodel-1-credential-1 covers the local JSON state,
	// last-good syncmodel envelope 1, and credential blob format 1.
	//
	// Any breaking persistent format, migration, or rollback-compatibility change
	// must update the corresponding identifier after recording an explicit
	// compatibility decision. Never substitute Version for either identifier.
	managerDataSchema   = "manager-m1-http-tcp-private-ledger-6"
	connectorDataSchema = "connector-local-state-syncmodel-1-credential-1"
)

// These variables are replaced by release builds with -X. ReleaseSeq remains a
// string at the link boundary so a malformed injection can be rejected before
// any application state or listener is opened.
var (
	Version    = "dev"
	Commit     = "unknown"
	ReleaseSeq = "0"
)

// Info is the signed-release identity reported by version and private health.
// OS and Arch describe the executable, not a user-overridden device label.
type Info struct {
	App        string `json:"app"`
	Role       string `json:"role"`
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	ReleaseSeq uint64 `json:"release_seq"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	DataSchema string `json:"data_schema"`
}

// Current returns the compiled identity. Entry points that expose it use
// validatedCurrent so malformed link-time metadata fails closed.
func Current(role string) Info {
	sequence, _ := parseReleaseSeq(ReleaseSeq)
	schema := ""
	switch role {
	case RoleManager:
		schema = managerDataSchema
	case RoleConnector:
		schema = connectorDataSchema
	}
	return Info{
		App: "yunqiao", Role: role, Version: Version, Commit: Commit,
		ReleaseSeq: sequence, OS: runtime.GOOS, Arch: runtime.GOARCH, DataSchema: schema,
	}
}

// PrintVersion writes one JSON object and performs no application initialization.
func PrintVersion(w io.Writer, role string) error {
	if w == nil {
		return fmt.Errorf("version output writer is required")
	}
	info, err := validatedCurrent(role)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(w).Encode(info); err != nil {
		return fmt.Errorf("encode version metadata: %w", err)
	}
	return nil
}

func validatedCurrent(role string) (Info, error) {
	info := Current(role)
	if info.DataSchema == "" {
		return Info{}, fmt.Errorf("unsupported Yunqiao release role %q", role)
	}
	sequence, err := parseReleaseSeq(ReleaseSeq)
	if err != nil {
		return Info{}, fmt.Errorf("invalid linked release sequence: %w", err)
	}
	if strings.TrimSpace(info.Version) == "" {
		return Info{}, fmt.Errorf("linked version is empty")
	}
	if strings.TrimSpace(info.Commit) == "" {
		return Info{}, fmt.Errorf("linked commit is empty")
	}
	info.ReleaseSeq = sequence
	return info, nil
}

func parseReleaseSeq(value string) (uint64, error) {
	if value == "" {
		return 0, fmt.Errorf("value is empty")
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("value must contain decimal digits only")
		}
	}
	sequence, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, err
	}
	return sequence, nil
}
