package updatesupervisor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"yunqiao/internal/autoupdate"
)

func TestPermanentCandidateClassificationExcludesLocalRetryableErrors(t *testing.T) {
	retryable := []error{
		context.Canceled, context.DeadlineExceeded,
		syscall.ENOSPC, syscall.EDQUOT, syscall.EIO,
		syscall.EMFILE, syscall.ENFILE, syscall.EROFS,
	}
	for _, cause := range retryable {
		t.Run(cause.Error(), func(t *testing.T) {
			wrapped := fmt.Errorf("candidate preflight: %w", cause)
			got := permanentlyInvalidCandidate(wrapped)
			var permanent *permanentCandidateError
			if errors.As(got, &permanent) || !errors.Is(got, cause) {
				t.Fatalf("local error became permanent or lost identity: %v", got)
			}
		})
	}
	got := permanentlyInvalidCandidate(errors.New("signed identity mismatch"))
	var permanent *permanentCandidateError
	if !errors.As(got, &permanent) {
		t.Fatalf("candidate content error is not permanent: %v", got)
	}
}

func TestHighWaterAllowsOnlySameDigestAtEqualSequence(t *testing.T) {
	candidate := autoupdate.Candidate{Manifest: autoupdate.Manifest{ReleaseSeq: 11}, ManifestSHA256: "same"}
	state := State{HighestSeq: 11, HighestDigest: "same"}
	if err := validateCandidateHighWater(state, candidate); err != nil {
		t.Fatalf("same seq/digest must remain retryable: %v", err)
	}
	candidate.ManifestSHA256 = "different"
	if err := validateCandidateHighWater(state, candidate); err == nil {
		t.Fatal("same seq with different digest was accepted")
	}
	candidate.Manifest.ReleaseSeq = 10
	candidate.ManifestSHA256 = "same"
	if err := validateCandidateHighWater(state, candidate); err == nil {
		t.Fatal("older release_seq was accepted")
	}
	candidate.Manifest.ReleaseSeq = 12
	candidate.ManifestSHA256 = "newer"
	if err := validateCandidateHighWater(state, candidate); err != nil {
		t.Fatalf("newer release sequence rejected: %v", err)
	}
}

func TestRetryableDownloadFailureSucceedsWithSameDigestOnNextTick(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	b := newTestRelease(t, cfg, "v1.1.0", 11, nil)
	client := &fakeUpdateClient{
		releases:       map[string]testRelease{b.candidate.ManifestSHA256: b},
		outcomes:       []fakeCheck{{candidate: b.candidate}, {candidate: b.candidate}},
		downloadErrors: []error{errors.New("temporary 503 from every mirror")},
	}
	cancel, done, _, ticks := newRunningSupervisorWithTicks(t, cfg, client)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForCondition(t, "first failed download with durable observation", func() bool {
		_, downloads := client.count()
		state := readTestState(t, cfg.Root)
		return downloads == 1 && state.HighestSeq == 11 && state.Seen[b.manifest.Version] == b.candidate.ManifestSHA256
	})
	pidA := readPIDFile(t, cfg, "v1.0.0")
	state := readTestState(t, cfg.Root)
	if state.Current.Version != "v1.0.0" || state.FailedDigests[b.candidate.ManifestSHA256] || !processAlive(pidA) {
		t.Fatalf("retryable download changed A or permanently suppressed candidate: %+v", state)
	}

	ticks <- time.Now()
	waitForCondition(t, "same sequence and digest succeeds on second tick", func() bool {
		return readTestState(t, cfg.Root).Current.Version == "v1.1.0" && processAlive(readPIDFile(t, cfg, "v1.1.0"))
	})
	_, downloads := client.count()
	if downloads != 2 {
		t.Fatalf("downloads = %d, want initial failure plus one retry", downloads)
	}
	if readPIDFile(t, cfg, "v1.0.0") != pidA {
		t.Fatal("A was needlessly restarted before the successful retry")
	}
}

func TestPreflightDeadlineRetriesSameDigestOnNextTick(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	marker := filepath.Join(cfg.DataDir, "preflight-block-once")
	b := newTestRelease(t, cfg, "v1.3.0", 13, &helperHealthBehavior{PreflightBlockFile: marker})
	if err := os.WriteFile(marker, []byte("block first preflight"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The helper removes the one-shot marker and sleeps 5s. This attempt must
	// hit the unchanged configured preflight deadline; the next attempt is fast.
	cfg.HealthTimeout = 3 * time.Second
	client := &fakeUpdateClient{
		releases: map[string]testRelease{b.candidate.ManifestSHA256: b},
		outcomes: []fakeCheck{{candidate: b.candidate}, {candidate: b.candidate}},
	}
	var logs bytes.Buffer
	ticks := make(chan time.Time, 8)
	supervisor, err := New(cfg, Dependencies{
		Client: client, Now: func() time.Time { return supervisorTestNow },
		Logger: log.New(&logs, "", 0), Ticks: ticks,
	})
	if err != nil {
		t.Fatal(err)
	}
	supervisor.healthPoll = 2 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForCondition(t, "retryable preflight deadline", func() bool {
		return strings.Contains(logs.String(), "retryable download/local I/O/preflight interruption")
	})
	state := readTestState(t, cfg.Root)
	if state.Current.Version != "v1.0.0" || state.FailedDigests[b.candidate.ManifestSHA256] {
		t.Fatalf("preflight deadline permanently suppressed candidate: %+v", state)
	}
	if !processAlive(readPIDFile(t, cfg, "v1.0.0")) {
		t.Fatal("preflight deadline stopped A")
	}
	ticks <- time.Now()
	waitForCondition(t, "same digest succeeds after preflight deadline", func() bool {
		return readTestState(t, cfg.Root).Current.Version == "v1.3.0" && processAlive(readPIDFile(t, cfg, "v1.3.0"))
	})
	_, downloads := client.count()
	if downloads != 2 {
		t.Fatalf("preflight retry downloads = %d, want 2", downloads)
	}
}

func TestRetryableDownloadFailureSucceedsAfterSupervisorRestart(t *testing.T) {
	cfg := newTestConfig(t)
	a := newTestRelease(t, cfg, "v1.0.0", 10, nil)
	initTestRelease(t, a)
	b := newTestRelease(t, cfg, "v1.2.0", 12, nil)
	firstClient := &fakeUpdateClient{
		releases:       map[string]testRelease{b.candidate.ManifestSHA256: b},
		outcomes:       []fakeCheck{{candidate: b.candidate}},
		downloadErrors: []error{errors.New("temporary network timeout")},
	}
	cancel, done, _ := newRunningSupervisor(t, cfg, firstClient)
	waitForCondition(t, "download failure before restart", func() bool {
		_, downloads := firstClient.count()
		return downloads == 1 && readTestState(t, cfg.Root).HighestSeq == 12
	})
	stopRunningSupervisor(t, cancel, done)
	state := readTestState(t, cfg.Root)
	if state.Current.Version != "v1.0.0" || state.FailedDigests[b.candidate.ManifestSHA256] {
		t.Fatalf("invalid state before restart: %+v", state)
	}

	secondClient := &fakeUpdateClient{
		releases: map[string]testRelease{b.candidate.ManifestSHA256: b},
		outcomes: []fakeCheck{{candidate: b.candidate}},
	}
	cancel, done, _ = newRunningSupervisor(t, cfg, secondClient)
	defer func() { stopRunningSupervisor(t, cancel, done) }()
	waitForCondition(t, "same observed digest retries after restart", func() bool {
		return readTestState(t, cfg.Root).Current.Version == "v1.2.0" && processAlive(readPIDFile(t, cfg, "v1.2.0"))
	})
	_, downloads := secondClient.count()
	if downloads != 1 {
		t.Fatalf("restarted supervisor did not retry download exactly once: %d", downloads)
	}
}
