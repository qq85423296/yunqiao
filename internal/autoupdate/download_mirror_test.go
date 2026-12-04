package autoupdate

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func downloadTestMirroredCandidate(payload []byte) Candidate {
	candidate := downloadTestCandidate(payload)
	sources := DefaultSources()
	candidate.Source = sources[0]
	candidate.Mirrors = []Source{sources[1]}
	return candidate
}

func TestDownloadFallsBackToSameDigestMirrorAfterRemoteAssetFailure(t *testing.T) {
	payload := []byte("same signed package on both sources")
	for _, test := range []struct {
		name          string
		primaryBody   []byte
		primaryStatus int
	}{
		{name: "HTTP status", primaryStatus: http.StatusBadGateway},
		{name: "hash corruption", primaryBody: func() []byte { bad := bytes.Clone(payload); bad[0] ^= 0xff; return bad }()},
		{name: "short body", primaryBody: payload[:len(payload)-1]},
		{name: "oversized body", primaryBody: append(bytes.Clone(payload), 'x')},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := downloadTestMirroredCandidate(payload)
			primaryURL := coreTestAssetURL(candidate.Source, candidate.Manifest.Version, candidate.Asset.Name)
			mirrorURL := coreTestAssetURL(candidate.Mirrors[0], candidate.Manifest.Version, candidate.Asset.Name)
			transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
				primaryURL: {status: test.primaryStatus, body: test.primaryBody},
				mirrorURL:  {body: payload},
			}}
			destination := filepath.Join(t.TempDir(), "package.tar.gz")
			client := &Client{HTTP: &http.Client{Transport: transport}}
			if err := client.Download(context.Background(), candidate, destination); err != nil {
				t.Fatalf("Download should recover through same-digest mirror: %v", err)
			}
			got, err := os.ReadFile(destination)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("downloaded %q, %v", got, err)
			}
			if len(transport.requests) != 2 || transport.requests[0] != primaryURL || transport.requests[1] != mirrorURL {
				t.Fatalf("unexpected source attempts: %v", transport.requests)
			}
		})
	}
}

func TestDownloadFallsBackAfterTransportFailure(t *testing.T) {
	payload := []byte("package available from mirror")
	candidate := downloadTestMirroredCandidate(payload)
	// No primary route: the injected RoundTripper returns a transport error.
	transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
		coreTestAssetURL(candidate.Mirrors[0], candidate.Manifest.Version, candidate.Asset.Name): {body: payload},
	}}
	destination := filepath.Join(t.TempDir(), "package.tar.gz")
	client := &Client{HTTP: &http.Client{Transport: transport}}
	if err := client.Download(context.Background(), candidate, destination); err != nil {
		t.Fatalf("Download should recover from transport failure: %v", err)
	}
	if len(transport.requests) != 2 {
		t.Fatalf("got requests %v, want primary then mirror", transport.requests)
	}
}

func TestDownloadBothSourcesBadLeavesNoPartial(t *testing.T) {
	payload := []byte("expected signed package")
	candidate := downloadTestMirroredCandidate(payload)
	primaryBad := bytes.Clone(payload)
	primaryBad[0] ^= 0xff
	mirrorBad := bytes.Clone(payload)
	mirrorBad[1] ^= 0xff
	transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
		coreTestAssetURL(candidate.Source, candidate.Manifest.Version, candidate.Asset.Name):     {body: primaryBad},
		coreTestAssetURL(candidate.Mirrors[0], candidate.Manifest.Version, candidate.Asset.Name): {body: mirrorBad},
	}}
	destination := filepath.Join(t.TempDir(), "package.tar.gz")
	client := &Client{HTTP: &http.Client{Transport: transport}}
	err := client.Download(context.Background(), candidate, destination)
	if err == nil || !strings.Contains(err.Error(), "gitee") || !strings.Contains(err.Error(), "github") {
		t.Fatalf("got %v, want both source failures", err)
	}
	if _, statErr := os.Lstat(destination); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("partial destination remains after both sources failed: %v", statErr)
	}
}

func TestDownloadLocalCreateErrorDoesNotTryMirror(t *testing.T) {
	payload := []byte("signed package")
	candidate := downloadTestMirroredCandidate(payload)
	primaryURL := coreTestAssetURL(candidate.Source, candidate.Manifest.Version, candidate.Asset.Name)
	mirrorURL := coreTestAssetURL(candidate.Mirrors[0], candidate.Manifest.Version, candidate.Asset.Name)
	transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
		primaryURL: {body: payload},
		mirrorURL:  {body: payload},
	}}
	destination := filepath.Join(t.TempDir(), "missing-parent", "package.tar.gz")
	client := &Client{HTTP: &http.Client{Transport: transport}}
	if err := client.Download(context.Background(), candidate, destination); err == nil {
		t.Fatal("expected local destination creation failure")
	}
	if len(transport.requests) != 1 || transport.requests[0] != primaryURL {
		t.Fatalf("local I/O failure blindly tried a mirror: %v", transport.requests)
	}
}

func TestDownloadLocalExclusiveCreateFailureDoesNotTryMirror(t *testing.T) {
	payload := []byte("signed package")
	candidate := downloadTestMirroredCandidate(payload)
	primaryURL := coreTestAssetURL(candidate.Source, candidate.Manifest.Version, candidate.Asset.Name)
	mirrorURL := coreTestAssetURL(candidate.Mirrors[0], candidate.Manifest.Version, candidate.Asset.Name)
	transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
		primaryURL: {body: payload},
		mirrorURL:  {body: payload},
	}}
	destination := filepath.Join(t.TempDir(), "package.tar.gz")
	if err := os.WriteFile(destination, []byte("existing data"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &Client{HTTP: &http.Client{Transport: transport}}
	if err := client.Download(context.Background(), candidate, destination); err == nil {
		t.Fatal("expected local O_EXCL failure")
	}
	if len(transport.requests) != 0 {
		t.Fatalf("local failure should be detected before any source request: %v", transport.requests)
	}
	got, err := os.ReadFile(destination)
	if err != nil || string(got) != "existing data" {
		t.Fatalf("existing destination changed: %q, %v", got, err)
	}
}
