package main

import (
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"yunqiao/internal/buildinfo"
	"yunqiao/internal/connector"
)

func TestVersionFlagNeedsNoConfigurationOrState(t *testing.T) {
	workingDirectory := t.TempDir()
	command := exec.Command(os.Args[0], "-test.run=^TestConnectorVersionHelperProcess$")
	command.Dir = workingDirectory
	command.Env = append(os.Environ(), "YUNQIAO_TEST_VERSION_HELPER=connector")
	output, err := command.Output()
	if err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	var info buildinfo.Info
	if err := json.Unmarshal(output, &info); err != nil {
		t.Fatalf("--version output %q: %v", output, err)
	}
	if info.App != "yunqiao" || info.Role != buildinfo.RoleConnector || info.Version != "dev" || info.Commit != "unknown" || info.ReleaseSeq != 0 {
		t.Fatalf("--version identity = %+v", info)
	}
	if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH || info.DataSchema != "connector-local-state-syncmodel-1-credential-1" {
		t.Fatalf("--version platform/schema = %+v", info)
	}
	entries, err := os.ReadDir(workingDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("--version created state: %v", entries)
	}
}

func TestReleaseAgentVersionFallback(t *testing.T) {
	original := buildinfo.Version
	t.Cleanup(func() { buildinfo.Version = original })
	buildinfo.Version = "dev"
	if version := releaseAgentVersion(); version != connector.CurrentAgentVersion {
		t.Fatalf("development agent version = %q, want %q", version, connector.CurrentAgentVersion)
	}
	buildinfo.Version = "v0.4.0"
	if version := releaseAgentVersion(); version != "v0.4.0" {
		t.Fatalf("linked agent version = %q", version)
	}
}

func TestConnectorVersionHelperProcess(t *testing.T) {
	if os.Getenv("YUNQIAO_TEST_VERSION_HELPER") != "connector" {
		return
	}
	os.Args = []string{"yunqiao-connector", "--version"}
	flag.CommandLine = flag.NewFlagSet("yunqiao-connector", flag.ContinueOnError)
	main()
	os.Exit(0)
}
