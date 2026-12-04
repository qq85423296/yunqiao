//go:build unix

package buildinfo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testLaunchID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestServeHealthDisabledIsNoop(t *testing.T) {
	clearUpdateEnvironment(t)
	closer, err := ServeHealth(context.Background(), "not-a-release-role")
	if err != nil {
		t.Fatal(err)
	}
	if closer == nil || closer.Close() != nil || closer.Close() != nil {
		t.Fatal("disabled health closer is nil or not idempotent")
	}
}

func TestServeHealthRejectsIncompleteOrInvalidEnvironment(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	validSocket := filepath.Join(root, "health.sock")
	for _, test := range []struct {
		name   string
		socket *string
		launch *string
	}{
		{"socket only", &validSocket, nil},
		{"launch only", nil, stringPointer(testLaunchID)},
		{"empty socket", stringPointer(""), stringPointer(testLaunchID)},
		{"relative socket", stringPointer("health.sock"), stringPointer(testLaunchID)},
		{"non-canonical socket", stringPointer(root + "/./health.sock"), stringPointer(testLaunchID)},
		{"short launch", &validSocket, stringPointer("abcd")},
		{"non-hex launch", &validSocket, stringPointer(strings.Repeat("z", 64))},
	} {
		t.Run(test.name, func(t *testing.T) {
			clearUpdateEnvironment(t)
			if test.socket != nil {
				t.Setenv(updateHealthSocketEnvironment, *test.socket)
			}
			if test.launch != nil {
				t.Setenv(updateLaunchIDEnvironment, *test.launch)
			}
			if closer, err := ServeHealth(context.Background(), RoleManager); err == nil {
				_ = closer.Close()
				t.Fatal("ServeHealth accepted invalid environment")
			}
		})
	}
}

func TestServeHealthRequiresPrivateOwnedParent(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0777, 0701} {
		t.Run(mode.String(), func(t *testing.T) {
			clearUpdateEnvironment(t)
			root := t.TempDir()
			if err := os.Chmod(root, mode); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "health.sock")
			t.Setenv(updateHealthSocketEnvironment, path)
			t.Setenv(updateLaunchIDEnvironment, testLaunchID)
			if _, err := ServeHealth(context.Background(), RoleManager); err == nil || !strings.Contains(err.Error(), "0700") {
				t.Fatalf("parent mode %s error = %v", mode, err)
			}
		})
	}
}

func TestServeHealthRejectsSymlinkParent(t *testing.T) {
	clearUpdateEnvironment(t)
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv(updateHealthSocketEnvironment, filepath.Join(link, "health.sock"))
	t.Setenv(updateLaunchIDEnvironment, testLaunchID)
	if _, err := ServeHealth(context.Background(), RoleManager); err == nil {
		t.Fatal("ServeHealth followed a symlink parent")
	}
}

func TestServeHealthRefusesExistingPaths(t *testing.T) {
	for _, socket := range []bool{false, true} {
		t.Run(map[bool]string{false: "regular file", true: "unix socket"}[socket], func(t *testing.T) {
			clearUpdateEnvironment(t)
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "health.sock")
			if socket {
				listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = listener.Close() })
			} else if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(updateHealthSocketEnvironment, path)
			t.Setenv(updateLaunchIDEnvironment, testLaunchID)
			if closer, err := ServeHealth(context.Background(), RoleManager); err == nil {
				_ = closer.Close()
				t.Fatal("ServeHealth replaced an existing path")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("existing path was removed: %v", err)
			}
			if !socket {
				content, err := os.ReadFile(path)
				if err != nil || string(content) != "keep" {
					t.Fatalf("existing content = %q, %v", content, err)
				}
			}
		})
	}
}

func TestServeHealthHandshakeAndClose(t *testing.T) {
	clearUpdateEnvironment(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "health.sock")
	t.Setenv(updateHealthSocketEnvironment, path)
	t.Setenv(updateLaunchIDEnvironment, testLaunchID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	closer, err := ServeHealth(ctx, RoleConnector)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		t.Fatalf("socket mode = %v", info.Mode())
	}
	client := unixHealthClient(path)
	defer client.CloseIdleConnections()

	for _, header := range []string{"", strings.Repeat("0", 64), testLaunchID} {
		request, err := http.NewRequest(http.MethodGet, "http://localhost/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		if header != "" {
			request.Header.Set("X-Yunqiao-Launch-ID", header)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if header != testLaunchID {
			if response.StatusCode != http.StatusForbidden || bytes.Contains(body, []byte(testLaunchID)) {
				t.Fatalf("invalid launch response = %d %q", response.StatusCode, body)
			}
			continue
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("health status = %d, body %q", response.StatusCode, body)
		}
		var decoded updateHealthResponse
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Info != Current(RoleConnector) || decoded.LaunchID != testLaunchID || !decoded.Ready {
			t.Fatalf("health response = %+v", decoded)
		}
	}

	request, err := http.NewRequest(http.MethodPost, "http://localhost/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Yunqiao-Launch-ID", testLaunchID)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST health status = %d", response.StatusCode)
	}

	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned socket remains after Close: %v", err)
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestServeHealthContextCancellationRemovesSocket(t *testing.T) {
	clearUpdateEnvironment(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "health.sock")
	t.Setenv(updateHealthSocketEnvironment, path)
	t.Setenv(updateLaunchIDEnvironment, testLaunchID)
	ctx, cancel := context.WithCancel(context.Background())
	closer, err := ServeHealth(ctx, RoleManager)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket was not removed after cancellation: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestServeHealthCloseDoesNotRemoveReplacement(t *testing.T) {
	clearUpdateEnvironment(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "health.sock")
	t.Setenv(updateHealthSocketEnvironment, path)
	t.Setenv(updateLaunchIDEnvironment, testLaunchID)
	closer, err := ServeHealth(context.Background(), RoleManager)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := closer.Close(); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("Close replacement error = %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "replacement" {
		t.Fatalf("replacement was changed: %q, %v", content, err)
	}
}

func unixHealthClient(path string) *http.Client {
	transport := &http.Transport{}
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}
}

func clearUpdateEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{updateHealthSocketEnvironment, updateLaunchIDEnvironment} {
		value, exists := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
		key, value, exists := key, value, exists
		t.Cleanup(func() {
			if exists {
				_ = os.Setenv(key, value)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}

func stringPointer(value string) *string { return &value }
