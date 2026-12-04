package buildinfo

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestCurrentRoleIdentities(t *testing.T) {
	for _, test := range []struct {
		role   string
		schema string
	}{
		{RoleManager, "manager-m1-http-tcp-private-ledger-6"},
		{RoleConnector, "connector-local-state-syncmodel-1-credential-1"},
	} {
		info := Current(test.role)
		if info.App != "yunqiao" || info.Role != test.role || info.DataSchema != test.schema {
			t.Fatalf("Current(%q) = %+v", test.role, info)
		}
		if info.Version != "dev" || info.Commit != "unknown" || info.ReleaseSeq != 0 {
			t.Fatalf("default release identity = %+v", info)
		}
		if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH {
			t.Fatalf("platform identity = %s/%s, want %s/%s", info.OS, info.Arch, runtime.GOOS, runtime.GOARCH)
		}
	}
	if info := Current("other"); info.DataSchema != "" {
		t.Fatalf("unsupported role received schema %q", info.DataSchema)
	}
}

func TestPrintVersionUsesSnakeCaseAndLinkedValues(t *testing.T) {
	restoreLinkedValues(t)
	Version = "v1.2.3"
	Commit = "0123456789abcdef"
	ReleaseSeq = "42"

	var output bytes.Buffer
	if err := PrintVersion(&output, RoleConnector); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	var info Info
	if err := decoder.Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info.Version != Version || info.Commit != Commit || info.ReleaseSeq != 42 || info.Role != RoleConnector {
		t.Fatalf("decoded version = %+v", info)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		t.Fatalf("version output has trailing data: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(output.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app", "role", "version", "commit", "release_seq", "os", "arch", "data_schema"} {
		if _, exists := fields[name]; !exists {
			t.Errorf("version JSON lacks %q: %s", name, output.Bytes())
		}
	}
	if _, exists := fields["ReleaseSeq"]; exists {
		t.Fatalf("version JSON is not snake_case: %s", output.Bytes())
	}
}

func TestPrintVersionRejectsInvalidMetadata(t *testing.T) {
	restoreLinkedValues(t)
	for _, test := range []struct {
		name  string
		role  string
		seq   string
		value string
	}{
		{"role", "unknown", "0", ""},
		{"empty sequence", RoleManager, "", ""},
		{"signed sequence", RoleManager, "+1", ""},
		{"non-numeric sequence", RoleManager, "1.0", ""},
		{"overflow", RoleManager, "18446744073709551616", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			ReleaseSeq = test.seq
			if err := PrintVersion(io.Discard, test.role); err == nil {
				t.Fatal("PrintVersion accepted invalid metadata")
			}
		})
	}
	ReleaseSeq = "0"
	Version = ""
	if err := PrintVersion(io.Discard, RoleManager); err == nil {
		t.Fatal("PrintVersion accepted an empty version")
	}
}

func TestPrintVersionPropagatesWriterFailure(t *testing.T) {
	if err := PrintVersion(failingWriter{}, RoleManager); err == nil || !strings.Contains(err.Error(), "encode version metadata") {
		t.Fatalf("writer failure = %v", err)
	}
	if err := PrintVersion(nil, RoleManager); err == nil {
		t.Fatal("PrintVersion accepted a nil writer")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func restoreLinkedValues(t *testing.T) {
	t.Helper()
	version, commit, sequence := Version, Commit, ReleaseSeq
	t.Cleanup(func() {
		Version, Commit, ReleaseSeq = version, commit, sequence
	})
	Version, Commit, ReleaseSeq = "dev", "unknown", "0"
}
