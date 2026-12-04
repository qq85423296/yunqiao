package updatesupervisor

// The helper in this file is copied into signed test packages as both the role
// binary and frps/frpc. It deliberately implements the real --version and Unix
// health wire contracts; no TCP listener or real service is used.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"yunqiao/internal/autoupdate"
)

type contractInfo struct {
	App        string `json:"app"`
	Role       string `json:"role"`
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	ReleaseSeq uint64 `json:"release_seq"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	DataSchema string `json:"data_schema"`
}

type helperHealthBehavior struct {
	PreflightWrongVersion   bool   `json:"preflight_wrong_version"`
	SpawnDescendant         bool   `json:"spawn_descendant"`
	CrashOnFile             bool   `json:"crash_on_file"`
	WrongLaunchID           bool   `json:"wrong_launch_id"`
	NotReady                bool   `json:"not_ready"`
	WrongVersion            bool   `json:"wrong_version"`
	WrongRole               bool   `json:"wrong_role"`
	WrongSchema             bool   `json:"wrong_schema"`
	WrongCommit             bool   `json:"wrong_commit"`
	HTTPStatus              int    `json:"http_status"`
	ExtraJSON               string `json:"extra_json"`
	StopAfter               int    `json:"stop_after"`
	HealthSocketModeDelayMS int    `json:"health_socket_mode_delay_ms"`
	PreflightBlockFile      string `json:"preflight_block_file"`
}

type helperHealthResponse struct {
	contractInfo
	LaunchID string `json:"launch_id"`
	Ready    bool   `json:"ready"`
}

func init() {
	if len(os.Args) != 2 || os.Args[1] != "--version" {
		return
	}
	info, err := helperReleaseInfo()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	executable, _ := os.Executable()
	if raw, readErr := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(executable)), "helper-health.json")); readErr == nil {
		var behavior helperHealthBehavior
		if json.Unmarshal(raw, &behavior) == nil {
			if behavior.PreflightBlockFile != "" {
				if _, err := os.Stat(behavior.PreflightBlockFile); err == nil {
					_ = os.Remove(behavior.PreflightBlockFile)
					time.Sleep(5 * time.Second)
				}
			}
			if behavior.PreflightWrongVersion {
				info.Version = "v99.99.99"
			}
		}
	}
	encoded, err := json.Marshal(info)
	if err != nil {
		os.Exit(2)
	}
	_, _ = os.Stdout.Write(append(encoded, '\n'))
	os.Exit(0)
}

func helperReleaseInfo() (contractInfo, error) {
	executable, err := os.Executable()
	if err != nil {
		return contractInfo{}, err
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(executable)), "update-manifest.json"))
	if err != nil {
		return contractInfo{}, err
	}
	var manifest autoupdate.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return contractInfo{}, err
	}
	role := "manager"
	if filepath.Base(executable) == "yunqiao-connector" {
		role = "connector"
	}
	asset, err := manifest.Select(role, "linux", runtime.GOARCH)
	if err != nil {
		return contractInfo{}, err
	}
	return contractInfo{
		App: manifest.App, Role: role, Version: manifest.Version, Commit: manifest.Commit,
		ReleaseSeq: manifest.ReleaseSeq, OS: "linux", Arch: runtime.GOARCH, DataSchema: asset.DataSchema,
	}, nil
}

func TestUpdateSupervisorHelper(t *testing.T) {
	socket := os.Getenv("YUNQIAO_UPDATE_HEALTH_SOCKET")
	launchID := os.Getenv("YUNQIAO_UPDATE_LAUNCH_ID")
	if socket == "" && launchID == "" {
		return
	}
	if socket == "" || len(launchID) != 64 {
		t.Fatalf("invalid helper health environment: socket=%q launch=%q", socket, launchID)
	}
	info, err := helperReleaseInfo()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	release := filepath.Dir(filepath.Dir(executable))
	var behavior helperHealthBehavior
	if raw, readErr := os.ReadFile(filepath.Join(release, "helper-health.json")); readErr == nil {
		if err := json.Unmarshal(raw, &behavior); err != nil {
			t.Fatal(err)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		t.Fatal(readErr)
	}
	dataDir := ""
	for i, arg := range os.Args {
		if arg == "--" && i+2 < len(os.Args) {
			dataDir = os.Args[i+2]
		}
	}
	if dataDir == "" {
		t.Fatal("helper did not receive {release} and {data}")
	}
	if err := os.WriteFile(filepath.Join(dataDir, "helper-pid-"+info.Version), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if behavior.SpawnDescendant {
		sleepPath, err := exec.LookPath("sleep")
		if err != nil {
			t.Fatal(err)
		}
		descendant := exec.Command(sleepPath, "300")
		// No Setpgid: this fake frp engine deliberately inherits the app's
		// private supervisor PGID, just like a directly spawned engine.
		if err := descendant.Start(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "fake-frp-pid-"+info.Version), []byte(strconv.Itoa(descendant.Process.Pid)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if behavior.CrashOnFile {
		go func() {
			for {
				if _, err := os.Stat(filepath.Join(dataDir, "crash-helper-now")); err == nil {
					os.Exit(23)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if behavior.HealthSocketModeDelayMS > 0 {
		time.Sleep(time.Duration(behavior.HealthSocketModeDelayMS) * time.Millisecond)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.Header.Get("X-Yunqiao-Launch-ID") != launchID {
			http.Error(w, "bad launch", http.StatusForbidden)
			return
		}
		responseInfo := info
		if behavior.WrongVersion {
			responseInfo.Version = "v99.99.99"
		}
		if behavior.WrongRole {
			responseInfo.Role = "connector"
			if info.Role == "connector" {
				responseInfo.Role = "manager"
			}
		}
		if behavior.WrongSchema {
			responseInfo.DataSchema = "attacker-schema"
		}
		if behavior.WrongCommit {
			responseInfo.Commit = "0000000000000000000000000000000000000000"
		}
		responseLaunch := launchID
		if behavior.WrongLaunchID {
			responseLaunch = "0000000000000000000000000000000000000000000000000000000000000000"
		}
		status := behavior.HTTPStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(helperHealthResponse{contractInfo: responseInfo, LaunchID: responseLaunch, Ready: !behavior.NotReady})
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	if behavior.StopAfter > 0 {
		go func() {
			time.Sleep(time.Duration(behavior.StopAfter) * time.Millisecond)
			_ = server.Shutdown(context.Background())
			os.Exit(0)
		}()
	}
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("helper health server: %v", err)
	}
}
