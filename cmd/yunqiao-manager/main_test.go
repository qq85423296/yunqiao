package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"yunqiao/internal/buildinfo"
	"yunqiao/internal/manager"
	"yunqiao/internal/tlsconfig"
)

func TestVersionFlagNeedsNoConfigurationOrState(t *testing.T) {
	workingDirectory := t.TempDir()
	command := exec.Command(os.Args[0], "-test.run=^TestManagerVersionHelperProcess$")
	command.Dir = workingDirectory
	command.Env = append(os.Environ(),
		"YUNQIAO_TEST_VERSION_HELPER=manager",
		"YUNQIAO_TEST_VERSION_TLS_DIR="+workingDirectory,
	)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	var info buildinfo.Info
	if err := json.Unmarshal(output, &info); err != nil {
		t.Fatalf("--version output %q: %v", output, err)
	}
	if info.App != "yunqiao" || info.Role != buildinfo.RoleManager || info.Version != "dev" || info.Commit != "unknown" || info.ReleaseSeq != 0 {
		t.Fatalf("--version identity = %+v", info)
	}
	if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH || info.DataSchema != "manager-m1-http-tcp-private-ledger-6" {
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

func TestInvalidTLSCertificateDoesNotStartUpdateHealth(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(root, "invalid.crt")
	keyFile := filepath.Join(root, "invalid.key")
	if err := os.WriteFile(certFile, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	unsetManagerUpdateEnvironment(t)
	socketPath := filepath.Join(root, "health.sock")
	t.Setenv("YUNQIAO_UPDATE_HEALTH_SOCKET", socketPath)
	t.Setenv("YUNQIAO_UPDATE_LAUNCH_ID", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	closer, err := startManagerUpdateHealth(context.Background(), &http.Server{}, manager.Config{TLSCertFile: certFile, TLSKeyFile: keyFile})
	if err == nil {
		if closer != nil {
			_ = closer.Close()
		}
		t.Fatal("invalid TLS certificate was accepted")
	}
	if closer != nil {
		t.Fatal("TLS failure returned a health closer")
	}
	if _, statErr := os.Lstat(socketPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("private health socket exists after TLS failure: %v", statErr)
	}
}

func TestManagerTLSCertificateIsPreloaded(t *testing.T) {
	unsetManagerUpdateEnvironment(t)
	files, err := tlsconfig.EnsureDevelopmentCertificates(t.TempDir(), []string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{}
	closer, err := startManagerUpdateHealth(context.Background(), server, manager.Config{
		TLSCertFile: files.ServerCertFile,
		TLSKeyFile:  files.ServerKeyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	if server.TLSConfig == nil || len(server.TLSConfig.Certificates) != 1 || len(server.TLSConfig.Certificates[0].Certificate) == 0 {
		t.Fatalf("TLS certificate was not preloaded: %+v", server.TLSConfig)
	}
}

func unsetManagerUpdateEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{"YUNQIAO_UPDATE_HEALTH_SOCKET", "YUNQIAO_UPDATE_LAUNCH_ID"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagerVersionHelperProcess(t *testing.T) {
	if os.Getenv("YUNQIAO_TEST_VERSION_HELPER") != "manager" {
		return
	}
	os.Args = []string{"yunqiao-manager", "--version"}
	if directory := os.Getenv("YUNQIAO_TEST_VERSION_TLS_DIR"); directory != "" {
		os.Args = append(os.Args,
			"-tls-cert-file", filepath.Join(directory, "missing.crt"),
			"-tls-key-file", filepath.Join(directory, "missing.key"),
		)
	}
	flag.CommandLine = flag.NewFlagSet("yunqiao-manager", flag.ContinueOnError)
	main()
	os.Exit(0)
}
