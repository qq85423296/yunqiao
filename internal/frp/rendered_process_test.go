package frp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	fakeToken        = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fakeCredential   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	fakeGrant        = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	fakeAdmin        = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	fakePlugin       = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	fakeParentPlugin = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

type renderedFakeObservation struct {
	Action                string
	PID                   int
	ArgCount              int
	ConfigFD              bool
	EnvKeys               []string
	EnvCount              int
	SecretInArgs          bool
	SecretInConfig        bool
	UnexpectedEnv         bool
	ParentPluginInherited bool
}

func TestMain(m *testing.M) {
	base := filepath.Base(os.Args[0])
	if base == "frpc" || base == "frps" {
		os.Exit(runRenderedFakeProcess(base))
	}
	os.Exit(m.Run())
}

func runRenderedFakeProcess(base string) int {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		// verifyRenderedBinary must use an empty environment even for --version.
		if len(os.Environ()) != 0 {
			return 91
		}
		_, _ = io.WriteString(os.Stdout, EngineVersion)
		return 0
	}
	if len(os.Args) < 4 {
		return 92
	}
	action := ""
	if os.Args[1] == "verify" {
		action = "verify"
		if len(os.Args) != 5 || os.Args[2] != "--strict-config=true" || os.Args[3] != "-c" {
			return 93
		}
	} else {
		action = "run"
		if len(os.Args) != 4 || os.Args[1] != "--strict-config=true" || os.Args[2] != "-c" {
			return 94
		}
	}
	configPath := os.Args[len(os.Args)-1]
	config, err := os.ReadFile(configPath)
	if err != nil {
		return 95
	}
	observation := renderedFakeObservation{
		Action: action, PID: os.Getpid(), ArgCount: len(os.Args),
		ConfigFD: configPath == "/proc/self/fd/3", EnvCount: len(os.Environ()),
	}
	var secrets []string
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			observation.UnexpectedEnv = true
			continue
		}
		observation.EnvKeys = append(observation.EnvKeys, key)
		switch key {
		case renderedTokenEnv, renderedAdminEnv:
		case renderedPluginEnv:
			if base != "frps" {
				observation.UnexpectedEnv = true
			}
			if value == fakeParentPlugin {
				observation.ParentPluginInherited = true
			}
		case renderedCredentialEnv, renderedGrantEnv:
			if base == "frps" {
				observation.UnexpectedEnv = true
			}
		default:
			observation.UnexpectedEnv = true
		}
		if validRenderedProcessSecret(value) {
			secrets = append(secrets, value)
		} else {
			observation.UnexpectedEnv = true
		}
		for _, arg := range os.Args {
			if value != "" && strings.Contains(arg, value) {
				observation.SecretInArgs = true
			}
		}
		if value != "" && bytes.Contains(config, []byte(value)) {
			observation.SecretInConfig = true
		}
	}
	sort.Strings(observation.EnvKeys)
	mode := renderedFakeDirective(string(config), "fake-mode")
	var termination chan os.Signal
	if action == "run" {
		switch mode {
		case "ignore-term":
			// SIGKILL remains the only way to terminate this branch. Install the
			// disposition before publishing the ready observation used by Stop tests.
			signalIgnoreSIGTERM()
		case "exit0":
		default:
			// A run observation is the ready barrier: SIGTERM must already be
			// observed rather than retaining its default terminate disposition.
			termination = make(chan os.Signal, 1)
			signal.Notify(termination, syscall.SIGTERM)
		}
	}
	if path := renderedFakeDirective(string(config), "observe"); path != "" {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return 96
		}
		if file.Chmod(0600) != nil || json.NewEncoder(file).Encode(observation) != nil || file.Close() != nil {
			return 97
		}
	}
	if action == "verify" {
		switch mode {
		case "fail-verify":
			// The runner must suppress this deliberately secret-bearing output.
			for _, secret := range secrets {
				_, _ = fmt.Fprintf(os.Stdout, "bad expanded secret: %s\n", secret)
			}
			return 23
		case "block-verify":
			for {
				time.Sleep(time.Second)
			}
		default:
			return 0
		}
	}
	switch mode {
	case "exit0":
		return 0
	case "ignore-term":
		for {
			time.Sleep(time.Second)
		}
	default:
		<-termination
		return 0
	}
}

func renderedFakeDirective(config, name string) string {
	prefix := "# " + name + "="
	for _, line := range strings.Split(config, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	return ""
}

func signalIgnoreSIGTERM() {
	signal.Ignore(syscall.SIGTERM)
}

func requireRenderedLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("not_run: fd-bound rendered process lifecycle requires Linux")
	}
}

func makeRenderedFakeBinary(t *testing.T, name string) string {
	t.Helper()
	requireRenderedLinux(t)
	sourcePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), name)
	if err := os.Link(sourcePath, destination); err == nil {
		return destination
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(target, source); err != nil {
		target.Close()
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	return destination
}

func newRenderedTestRunner(t *testing.T, role PrivateProcessRole, stopTimeout time.Duration) (*RenderedProcessRunner, string) {
	t.Helper()
	binary := "frpc"
	if role == PrivateProcessServer {
		binary = "frps"
	}
	workDir := filepath.Join(t.TempDir(), "owned-process")
	runner, err := NewRenderedProcessRunner(RenderedProcessConfig{
		Role: role, BinaryPath: makeRenderedFakeBinary(t, binary), WorkDir: workDir,
		VerifyTimeout: 2 * time.Second, StopTimeout: stopTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := runner.Close(ctx); err != nil {
			t.Errorf("close rendered runner: %v", err)
		}
	})
	return runner, workDir
}

func renderedTestInput(mode, observe string) RenderedProcessInput {
	secretJSON, _ := json.Marshal(map[string]string{
		renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant,
	})
	return RenderedProcessInput{
		Config:     fmt.Sprintf("# fake-mode=%s\n# observe=%s\nsecret = \"{{ .Envs.YUNQIAO_PRIVATE_TOKEN }}\"\n", mode, observe),
		SecretJSON: secretJSON,
	}
}

func renderedTestSecrets(t *testing.T, values map[string]string) []byte {
	t.Helper()
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func waitRenderedObservations(t *testing.T, path string, count int) []renderedFakeObservation {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			var result []renderedFakeObservation
			complete := true
			for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
				var observation renderedFakeObservation
				if len(line) == 0 {
					continue
				}
				if json.Unmarshal(line, &observation) != nil {
					complete = false
					break
				}
				result = append(result, observation)
			}
			if complete && len(result) >= count {
				return result
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for fake process observations")
	return nil
}

func TestRenderedProcessLifecycleAndSecretBoundary(t *testing.T) {
	requireRenderedLinux(t)
	runner, workDir := newRenderedTestRunner(t, PrivateProcessProvider, 500*time.Millisecond)
	observe := filepath.Join(t.TempDir(), "observations.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := runner.Start(ctx, renderedTestInput("block", observe)); err != nil {
		t.Fatal(err)
	}
	events := waitRenderedObservations(t, observe, 2)
	for _, event := range events[:2] {
		expectedArgs := 4
		if event.Action == "verify" {
			expectedArgs = 5
		}
		if event.PID <= 0 || event.ArgCount != expectedArgs || !event.ConfigFD || event.EnvCount != 3 || event.SecretInArgs || event.SecretInConfig || event.UnexpectedEnv {
			t.Fatal("fake process observed an unsafe argv, env, or config boundary")
		}
		expected := []string{renderedCredentialEnv, renderedGrantEnv, renderedTokenEnv}
		sort.Strings(expected)
		if !slices.Equal(event.EnvKeys, expected) {
			t.Fatal("child environment did not match the fixed private allowlist")
		}
	}
	if !runner.Running() || runner.PID() != events[1].PID {
		t.Fatal("managed process is not running")
	}
	info, err := os.Stat(workDir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("work directory is not 0700")
	}
	configInfo, err := os.Lstat(filepath.Join(workDir, "private-frpc.toml"))
	if err != nil || configInfo.Mode().Perm() != 0600 || !configInfo.Mode().IsRegular() {
		t.Fatal("config is not a 0600 regular file")
	}
	entries, err := os.ReadDir(workDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "private-frpc.toml" {
		t.Fatal("runner persisted an unexpected envfile or log")
	}
	if err := runner.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runner.Running() || runner.PID() != 0 {
		t.Fatal("Stop returned before process reconciliation")
	}
	if _, err := os.Lstat(filepath.Join(workDir, "private-frpc.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Stop did not remove the runner-owned config")
	}
	if err := runner.Stop(context.Background()); err != nil {
		t.Fatal("idempotent Stop failed:", err)
	}
	if err := runner.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := runner.Start(context.Background(), renderedTestInput("block", observe)); !errors.Is(err, ErrRenderedProcessClosed) {
		t.Fatal("Start after Close was not rejected")
	}
}

func TestRenderedProcessStrictSecretJSON(t *testing.T) {
	valid := renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant})
	upper := renderedTestSecrets(t, map[string]string{renderedTokenEnv: strings.ToUpper(fakeToken), renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant})
	tests := []struct {
		name string
		role PrivateProcessRole
		data []byte
		ok   bool
	}{
		{name: "provider valid", role: PrivateProcessProvider, data: valid, ok: true},
		{name: "visitor valid uppercase", role: PrivateProcessVisitor, data: upper, ok: true},
		{name: "server valid", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin}), ok: true},
		{name: "provider valid admin", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant, renderedAdminEnv: fakeAdmin}), ok: true},
		{name: "server valid admin", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin, renderedAdminEnv: fakeAdmin}), ok: true},
		{name: "empty", role: PrivateProcessProvider, data: nil},
		{name: "unknown key", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant, "YUNQIAO_FRP_DATA_TOKEN": "dddd"})},
		{name: "public shape rejected", role: PrivateProcessProvider, data: []byte(`{"data_token":"aaaaaaaa","admin_password":"bbbbbbbb"}`)},
		{name: "duplicate key", role: PrivateProcessProvider, data: []byte(`{"YUNQIAO_PRIVATE_TOKEN":"` + fakeToken + `","YUNQIAO_PRIVATE_TOKEN":"` + fakeCredential + `"}`)},
		{name: "trailing object", role: PrivateProcessProvider, data: append(append([]byte(nil), valid...), []byte(` {}`)...)},
		{name: "non string", role: PrivateProcessProvider, data: []byte(`{"YUNQIAO_PRIVATE_TOKEN":123}`)},
		{name: "non hex", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: strings.Repeat("x", 64), renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant})},
		{name: "short", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: "abcd", renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant})},
		{name: "missing grant", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential})},
		{name: "server credential forbidden", role: PrivateProcessServer, data: valid},
		{name: "server missing plugin", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken})},
		{name: "server empty object", role: PrivateProcessServer, data: []byte(`{}`)},
		{name: "server malformed plugin", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: strings.Repeat("x", 64)})},
		{name: "server short plugin", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: strings.Repeat("e", 63)})},
		{name: "server non string plugin", role: PrivateProcessServer, data: []byte(`{"YUNQIAO_PRIVATE_TOKEN":"` + fakeToken + `","YUNQIAO_PRIVATE_PLUGIN":123}`)},
		{name: "server duplicate plugin key", role: PrivateProcessServer, data: []byte(`{"YUNQIAO_PRIVATE_TOKEN":"` + fakeToken + `","YUNQIAO_PRIVATE_PLUGIN":"` + fakePlugin + `","YUNQIAO_PRIVATE_PLUGIN":"` + fakeAdmin + `"}`)},
		{name: "server token plugin duplicate values", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakeToken})},
		{name: "server admin plugin duplicate values", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin, renderedAdminEnv: fakePlugin})},
		{name: "server unknown key", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin, "YUNQIAO_FRP_DATA_TOKEN": fakeAdmin})},
		{name: "server oversized secrets", role: PrivateProcessServer, data: bytes.Repeat([]byte(" "), maxRenderedProcessSecret+1)},
		{name: "provider plugin forbidden", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant, renderedPluginEnv: fakePlugin})},
		{name: "visitor plugin forbidden", role: PrivateProcessVisitor, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant, renderedPluginEnv: fakePlugin})},
		{name: "provider token credential case alias", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: strings.ToUpper(fakeToken), renderedGrantEnv: fakeGrant})},
		{name: "visitor credential grant case alias", role: PrivateProcessVisitor, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: strings.ToUpper(fakeCredential)})},
		{name: "server token plugin case alias", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: strings.ToUpper(fakeToken)})},
		{name: "server admin plugin case alias", role: PrivateProcessServer, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin, renderedAdminEnv: strings.ToUpper(fakePlugin)})},
		{name: "duplicate values", role: PrivateProcessProvider, data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeToken, renderedGrantEnv: fakeGrant})},
		{name: "array", role: PrivateProcessProvider, data: []byte(`[]`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env, err := parseRenderedProcessSecrets(test.role, test.data)
			if test.ok && err != nil {
				t.Fatal("valid renderer-shaped secrets rejected")
			}
			if !test.ok {
				if !errors.Is(err, ErrRenderedProcessSecrets) {
					t.Fatal("invalid secrets were accepted or returned an unsafe detailed error")
				}
				for _, secret := range []string{fakeToken, fakeCredential, fakeGrant, fakeAdmin, fakePlugin, fakeParentPlugin} {
					if strings.Contains(err.Error(), secret) {
						t.Fatal("secret parser error exposed plaintext")
					}
				}
			}
			clear(env)
		})
	}
}

func TestRenderedProcessExactRoleSecretEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name string
		role PrivateProcessRole
		data []byte
		want []string
	}{
		{
			name: "provider", role: PrivateProcessProvider,
			data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant}),
			want: []string{renderedTokenEnv + "=" + fakeToken, renderedCredentialEnv + "=" + fakeCredential, renderedGrantEnv + "=" + fakeGrant},
		},
		{
			name: "visitor with admin", role: PrivateProcessVisitor,
			data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant, renderedAdminEnv: fakeAdmin}),
			want: []string{renderedTokenEnv + "=" + fakeToken, renderedCredentialEnv + "=" + fakeCredential, renderedGrantEnv + "=" + fakeGrant, renderedAdminEnv + "=" + fakeAdmin},
		},
		{
			name: "server", role: PrivateProcessServer,
			data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin}),
			want: []string{renderedTokenEnv + "=" + fakeToken, renderedPluginEnv + "=" + fakePlugin},
		},
		{
			name: "server with admin", role: PrivateProcessServer,
			data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin, renderedAdminEnv: fakeAdmin}),
			want: []string{renderedTokenEnv + "=" + fakeToken, renderedPluginEnv + "=" + fakePlugin, renderedAdminEnv + "=" + fakeAdmin},
		},
		{
			name: "visitor distinct uppercase preserved", role: PrivateProcessVisitor,
			data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: strings.ToUpper(fakeToken), renderedCredentialEnv: fakeCredential, renderedGrantEnv: fakeGrant}),
			want: []string{renderedTokenEnv + "=" + strings.ToUpper(fakeToken), renderedCredentialEnv + "=" + fakeCredential, renderedGrantEnv + "=" + fakeGrant},
		},
		{
			name: "server distinct uppercase plugin preserved", role: PrivateProcessServer,
			data: renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: strings.ToUpper(fakePlugin)}),
			want: []string{renderedTokenEnv + "=" + fakeToken, renderedPluginEnv + "=" + strings.ToUpper(fakePlugin)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, err := parseRenderedProcessSecrets(tc.role, tc.data)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(env)
			if !slices.Equal(env, tc.want) {
				t.Fatal("role environment differs from the exact ordered allowlist")
			}
		})
	}
}

func TestRenderedProcessStartFailureSuppressesSecrets(t *testing.T) {
	requireRenderedLinux(t)
	runner, workDir := newRenderedTestRunner(t, PrivateProcessProvider, 200*time.Millisecond)
	observe := filepath.Join(t.TempDir(), "observations.jsonl")
	input := renderedTestInput("fail-verify", observe)
	err := runner.Start(context.Background(), input)
	if err == nil {
		t.Fatal("failed official verify was accepted")
	}
	for _, secret := range []string{fakeToken, fakeCredential, fakeGrant, fakeAdmin, fakePlugin, fakeParentPlugin} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("verify error exposed a secret")
		}
	}
	if runner.Running() || runner.PID() != 0 {
		t.Fatal("verify failure left a process handle")
	}
	entries, readErr := os.ReadDir(workDir)
	if readErr != nil || len(entries) != 0 {
		t.Fatal("verify failure left config or secret files")
	}
	events := waitRenderedObservations(t, observe, 1)
	if len(events) != 1 || events[0].Action != "verify" || events[0].SecretInArgs || events[0].SecretInConfig {
		t.Fatal("failed verify violated the process secret boundary")
	}
	plaintext := renderedTestInput("block", observe)
	plaintext.Config += "# plaintext=" + fakeToken + "\n"
	if err := runner.Start(context.Background(), plaintext); err == nil || strings.Contains(err.Error(), fakeToken) {
		t.Fatal("plaintext config secret was accepted or exposed")
	}
}

func TestRenderedProcessContextCancelDuringVerify(t *testing.T) {
	requireRenderedLinux(t)
	runner, workDir := newRenderedTestRunner(t, PrivateProcessProvider, 200*time.Millisecond)
	observe := filepath.Join(t.TempDir(), "observations.jsonl")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := runner.Start(ctx, renderedTestInput("block-verify", observe))
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("verify cancellation did not propagate")
	}
	if time.Since(started) > 2*time.Second || runner.Running() || runner.PID() != 0 {
		t.Fatal("canceled verify was not synchronously reaped")
	}
	entries, readErr := os.ReadDir(workDir)
	if readErr != nil || len(entries) != 0 {
		t.Fatal("canceled verify left files")
	}
	events := waitRenderedObservations(t, observe, 1)
	if len(events) != 1 || events[0].Action != "verify" {
		t.Fatal("canceled verify unexpectedly started the main process")
	}
}

func TestRenderedProcessContextCancelReapsRunningProcess(t *testing.T) {
	requireRenderedLinux(t)
	runner, workDir := newRenderedTestRunner(t, PrivateProcessProvider, 100*time.Millisecond)
	observe := filepath.Join(t.TempDir(), "observations.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	if err := runner.Start(ctx, renderedTestInput("ignore-term", observe)); err != nil {
		t.Fatal(err)
	}
	waitRenderedObservations(t, observe, 2)
	cancel()
	if err := runner.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runner.Running() || runner.PID() != 0 {
		t.Fatal("context cancellation left a live handle")
	}
	if _, err := os.Lstat(filepath.Join(workDir, "private-frpc.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("context cancellation left config residue")
	}
}

func TestRenderedProcessStopEscalatesAndWaits(t *testing.T) {
	requireRenderedLinux(t)
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("canceled=%t", canceled), func(t *testing.T) {
			runner, _ := newRenderedTestRunner(t, PrivateProcessProvider, 100*time.Millisecond)
			observe := filepath.Join(t.TempDir(), "observations.jsonl")
			if err := runner.Start(context.Background(), renderedTestInput("ignore-term", observe)); err != nil {
				t.Fatal(err)
			}
			waitRenderedObservations(t, observe, 2)
			ctx := context.Context(context.Background())
			cancel := func() {}
			if canceled {
				ctx, cancel = context.WithCancel(context.Background())
				cancel()
			}
			defer cancel()
			started := time.Now()
			if err := runner.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			if !canceled && time.Since(started) < 75*time.Millisecond {
				t.Fatal("Stop did not wait for SIGTERM timeout before SIGKILL")
			}
			if runner.Running() || runner.PID() != 0 {
				t.Fatal("Stop returned before Wait completed")
			}
		})
	}
}

func TestRenderedProcessRoleLifecycle(t *testing.T) {
	requireRenderedLinux(t)
	t.Setenv(renderedPluginEnv, fakeParentPlugin)
	for _, role := range []PrivateProcessRole{PrivateProcessProvider, PrivateProcessVisitor, PrivateProcessServer} {
		t.Run(string(role), func(t *testing.T) {
			runner, _ := newRenderedTestRunner(t, role, 300*time.Millisecond)
			observe := filepath.Join(t.TempDir(), "observations.jsonl")
			input := renderedTestInput("block", observe)
			if role == PrivateProcessServer {
				input.SecretJSON = renderedTestSecrets(t, map[string]string{renderedTokenEnv: fakeToken, renderedPluginEnv: fakePlugin})
			}
			if err := runner.Start(context.Background(), input); err != nil {
				t.Fatal(err)
			}
			events := waitRenderedObservations(t, observe, 2)
			expectedEnv := 3
			expectedKeys := []string{renderedCredentialEnv, renderedGrantEnv, renderedTokenEnv}
			if role == PrivateProcessServer {
				expectedEnv = 2
				expectedKeys = []string{renderedPluginEnv, renderedTokenEnv}
			}
			sort.Strings(expectedKeys)
			for _, event := range events {
				if event.EnvCount != expectedEnv || event.UnexpectedEnv || event.ParentPluginInherited || event.SecretInArgs || event.SecretInConfig || !event.ConfigFD || !slices.Equal(event.EnvKeys, expectedKeys) {
					t.Fatal("role lifecycle violated its executable/env boundary")
				}
			}
			if !runner.Running() {
				t.Fatal("role process did not remain running before Stop")
			}
			if err := runner.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
			if runner.Running() || runner.PID() != 0 {
				t.Fatal("role process was not reaped")
			}
		})
	}
}

func TestRenderedProcessConcurrentStartStopAndExitZero(t *testing.T) {
	requireRenderedLinux(t)
	t.Run("concurrent lifecycle", func(t *testing.T) {
		runner, _ := newRenderedTestRunner(t, PrivateProcessProvider, time.Second)
		observe := filepath.Join(t.TempDir(), "observations.jsonl")
		if err := runner.Start(context.Background(), renderedTestInput("block", observe)); err != nil {
			t.Fatal(err)
		}
		waitRenderedObservations(t, observe, 2)
		const callers = 6
		var wg sync.WaitGroup
		errs := make(chan error, callers)
		for range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- runner.Start(context.Background(), renderedTestInput("block", observe))
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if !errors.Is(err, ErrRenderedProcessExists) {
				t.Fatal("concurrent Start replaced or duplicated a process")
			}
		}
		var stopWG sync.WaitGroup
		stopErrs := make(chan error, 2)
		for range 2 {
			stopWG.Add(1)
			go func() {
				defer stopWG.Done()
				stopErrs <- runner.Stop(context.Background())
			}()
		}
		stopWG.Wait()
		close(stopErrs)
		for err := range stopErrs {
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("exit zero remains stopped", func(t *testing.T) {
		runner, workDir := newRenderedTestRunner(t, PrivateProcessProvider, time.Second)
		observe := filepath.Join(t.TempDir(), "observations.jsonl")
		if err := runner.Start(context.Background(), renderedTestInput("exit0", observe)); err != nil {
			t.Fatal(err)
		}
		waitRenderedObservations(t, observe, 2)
		deadline := time.Now().Add(2 * time.Second)
		for runner.Running() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if runner.Running() || runner.PID() != 0 {
			t.Fatal("exit 0 process still appears live")
		}
		time.Sleep(150 * time.Millisecond)
		if after := waitRenderedObservations(t, observe, 2); len(after) != 2 {
			t.Fatal("process was automatically restarted after exit 0")
		}
		if err := runner.Start(context.Background(), renderedTestInput("exit0", observe)); !errors.Is(err, ErrRenderedProcessExists) {
			t.Fatal("exited handle was replaced before Stop")
		}
		if _, err := os.Lstat(filepath.Join(workDir, "private-frpc.toml")); err != nil {
			t.Fatal("exited handle was reconciled without Stop")
		}
		if err := runner.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRenderedProcessDirectoryOwnershipAndReplacement(t *testing.T) {
	requireRenderedLinux(t)
	binary := makeRenderedFakeBinary(t, "frpc")
	t.Run("existing objects untouched", func(t *testing.T) {
		existing := filepath.Join(t.TempDir(), "existing")
		if err := os.Mkdir(existing, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := NewRenderedProcessRunner(RenderedProcessConfig{Role: PrivateProcessProvider, BinaryPath: binary, WorkDir: existing}); err == nil {
			t.Fatal("existing work directory was reused")
		}
		info, err := os.Stat(existing)
		if err != nil || info.Mode().Perm() != 0755 {
			t.Fatal("constructor chmodded an existing caller directory")
		}
		target := t.TempDir()
		linkParent := t.TempDir()
		link := filepath.Join(linkParent, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := NewRenderedProcessRunner(RenderedProcessConfig{Role: PrivateProcessProvider, BinaryPath: binary, WorkDir: filepath.Join(link, "child")}); err == nil {
			t.Fatal("symlink ancestor was accepted")
		}
	})
	t.Run("rename and replace after open", func(t *testing.T) {
		parent := t.TempDir()
		workDir := filepath.Join(parent, "owned")
		runner, err := NewRenderedProcessRunner(RenderedProcessConfig{Role: PrivateProcessProvider, BinaryPath: binary, WorkDir: workDir, StopTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer runner.Close(context.Background())
		moved := filepath.Join(parent, "moved")
		if err := os.Rename(workDir, moved); err != nil {
			t.Fatal(err)
		}
		replacement := filepath.Join(parent, "replacement")
		if err := os.Mkdir(replacement, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(replacement, workDir); err != nil {
			t.Fatal(err)
		}
		observe := filepath.Join(t.TempDir(), "observations.jsonl")
		if err := runner.Start(context.Background(), renderedTestInput("block", observe)); err != nil {
			t.Fatal(err)
		}
		waitRenderedObservations(t, observe, 2)
		if _, err := os.Lstat(filepath.Join(replacement, "private-frpc.toml")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("config escaped the opened directory into its replacement")
		}
		configPath := filepath.Join(moved, "private-frpc.toml")
		info, err := os.Lstat(configPath)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("owned directory did not retain the safe config")
		}
		if err := runner.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(configPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("Stop failed to clean the moved owned config")
		}
		replacementInfo, err := os.Stat(replacement)
		if err != nil || replacementInfo.Mode().Perm() != 0755 {
			t.Fatal("runner modified the replacement caller directory")
		}
	})
}

func TestRenderedProcessNonLinuxFailsClosed(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux covered by fd-bound lifecycle tests")
	}
	_, err := NewRenderedProcessRunner(RenderedProcessConfig{Role: PrivateProcessProvider, BinaryPath: "/frpc", WorkDir: "/private"})
	if err == nil {
		t.Fatal("non-Linux constructor did not fail closed")
	}
}

// TestRenderedProcessOfficialVerifyOnly executes official --version and config
// verify through the runner's fd/env helpers. It never enters the main Start
// branch, starts no listener, and is not evidence of a running or connected proxy.
func TestRenderedProcessOfficialVerifyOnly(t *testing.T) {
	requireRenderedLinux(t)
	dir := os.Getenv("YQ_FRP_BIN_DIR")
	if dir == "" {
		var err error
		dir, err = filepath.Abs("../../.cache/review/frp-official/frp_0.72.0_linux_amd64")
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range []PrivateProcessRole{PrivateProcessServer, PrivateProcessProvider, PrivateProcessVisitor} {
		t.Run(string(role), func(t *testing.T) {
			binary := "frpc"
			if role == PrivateProcessServer {
				binary = "frps"
			}
			binaryPath := filepath.Join(dir, binary)
			if _, err := os.Stat(binaryPath); err != nil {
				t.Skip("not_run: existing official binary unavailable")
			}
			runner, err := NewRenderedProcessRunner(RenderedProcessConfig{Role: role, BinaryPath: binaryPath, WorkDir: filepath.Join(t.TempDir(), "owned"), VerifyTimeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer runner.Close(context.Background())
			input := officialRenderedFixture(t, role)
			env, err := parseRenderedProcessSecrets(role, input.SecretJSON)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(env)
			if err := runner.verifyRenderedBinary(context.Background()); err != nil {
				t.Fatal(err)
			}
			configName := "private-frpc.toml"
			if role == PrivateProcessServer {
				configName = "private-frps.toml"
			}
			if err := runner.createRenderedConfig(configName, input.Config); err != nil {
				t.Fatal(err)
			}
			defer runner.root.Remove(configName)
			if err := runner.verifyRenderedConfig(context.Background(), configName, env); err != nil {
				t.Fatal("official config verify failed; output suppressed:", err)
			}
			if runner.Running() || runner.PID() != 0 {
				t.Fatal("verify-only path started a main process")
			}
			t.Log("official v0.72.0 config verify passed; no listener or proxy started")
		})
	}
}

func officialRenderedFixture(t *testing.T, role PrivateProcessRole) RenderedProcessInput {
	t.Helper()
	secrets := map[string]string{renderedTokenEnv: fakeToken}
	var config string
	switch role {
	case PrivateProcessServer:
		secrets[renderedPluginEnv] = fakePlugin
		config = `bindAddr = "127.0.0.1"
bindPort = 37001
auth.method = "token"
auth.token = "{{ .Envs.YUNQIAO_PRIVATE_TOKEN }}"

[[httpPlugins]]
name = "private-access"
addr = "127.0.0.1:37005"
path = "/private-access/private_i/{{ .Envs.YUNQIAO_PRIVATE_PLUGIN }}"
ops = ["Login", "NewProxy", "CloseProxy", "Ping", "NewWorkConn", "NewUserConn"]
`
	case PrivateProcessProvider, PrivateProcessVisitor:
		secrets[renderedCredentialEnv] = fakeCredential
		secrets[renderedGrantEnv] = fakeGrant
		user := "provider_device"
		if role == PrivateProcessVisitor {
			user = "visitor_client"
		}
		config = fmt.Sprintf(`serverAddr = "127.0.0.1"
serverPort = 37001
user = %q
transport.protocol = "tcp"
auth.method = "token"
auth.token = "{{ .Envs.YUNQIAO_PRIVATE_TOKEN }}"
metadatas.purpose = "private-access"
metadatas.instance_id = "private_i"
metadatas.device_id = "device"
metadatas.client_id = "client"
metadatas.grant_id = "g1"
metadatas.role = %q
metadatas.epoch = "1"
metadatas.credential = "{{ .Envs.YUNQIAO_PRIVATE_CREDENTIAL }}"
`, user, role)
		if role == PrivateProcessProvider {
			config += `
[[proxies]]
name = "grant_g1_s"
type = "stcp"
localIP = "127.0.0.1"
localPort = 37002
secretKey = "{{ .Envs.YUNQIAO_PRIVATE_GRANT_SECRET }}"
allowUsers = ["visitor_client"]
`
		} else {
			config += `
[[visitors]]
name = "visit_g1"
type = "stcp"
serverUser = "provider_device"
serverName = "grant_g1_s"
secretKey = "{{ .Envs.YUNQIAO_PRIVATE_GRANT_SECRET }}"
bindAddr = "127.0.0.1"
bindPort = 37003
`
		}
	}
	return RenderedProcessInput{Config: config, SecretJSON: renderedTestSecrets(t, secrets)}
}
