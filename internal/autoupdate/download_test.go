package autoupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type downloadTestRoundTripFunc func(*http.Request) (*http.Response, error)

func (f downloadTestRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func downloadTestCandidate(payload []byte) Candidate {
	digest := sha256.Sum256(payload)
	return Candidate{
		Manifest: Manifest{Version: "v1.2.4", ReleaseSeq: 100},
		Asset: Asset{
			Name: "yunqiao-manager-linux-amd64.tar.gz", Role: "manager", OS: "linux", Arch: "amd64",
			SHA256: hex.EncodeToString(digest[:]), Size: int64(len(payload)),
			DataSchema: "schema-v1", RollbackSafe: true,
		},
		Source: DefaultSources()[1],
	}
}

func downloadTestURL(candidate Candidate) string {
	return coreTestAssetURL(candidate.Source, candidate.Manifest.Version, candidate.Asset.Name)
}

func TestDownloadRejectsHashCorruptionAndCleansPartialFile(t *testing.T) {
	good := []byte("signed package contents")
	candidate := downloadTestCandidate(good)
	corrupt := bytes.Clone(good)
	corrupt[0] ^= 0xff
	transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
		downloadTestURL(candidate): {body: corrupt},
	}}
	client := &Client{HTTP: &http.Client{Transport: transport}}
	destination := filepath.Join(t.TempDir(), "package.tar.gz")

	err := client.Download(context.Background(), candidate, destination)
	if err == nil {
		t.Fatal("accepted SHA256 corruption")
	}
	if _, statErr := os.Lstat(destination); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("partial destination remains: %v", statErr)
	}
}

func TestDownloadRejectsShortAndOversizedBodies(t *testing.T) {
	payload := []byte("expected package")
	for _, test := range []struct {
		name string
		body []byte
	}{
		{name: "short", body: payload[:len(payload)-1]},
		{name: "overlong", body: append(bytes.Clone(payload), 'x')},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := downloadTestCandidate(payload)
			transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
				downloadTestURL(candidate): {body: test.body},
			}}
			destination := filepath.Join(t.TempDir(), "package.tar.gz")
			client := &Client{HTTP: &http.Client{Transport: transport}}
			if err := client.Download(context.Background(), candidate, destination); err == nil {
				t.Fatal("accepted body with incorrect exact size")
			}
			if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial destination remains: %v", err)
			}
		})
	}
}

func TestDownloadNeverOverwritesExistingDestination(t *testing.T) {
	payload := []byte("new package")
	candidate := downloadTestCandidate(payload)
	transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{
		downloadTestURL(candidate): {body: payload},
	}}
	client := &Client{HTTP: &http.Client{Transport: transport}}
	destination := filepath.Join(t.TempDir(), "package.tar.gz")
	if err := os.WriteFile(destination, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.Download(context.Background(), candidate, destination); err == nil {
		t.Fatal("overwrote an existing destination")
	}
	got, err := os.ReadFile(destination)
	if err != nil || string(got) != "keep me" {
		t.Fatalf("existing file changed: %q, %v", got, err)
	}
}

func TestDownloadRejectsUnsafeFixedURLComponents(t *testing.T) {
	payload := []byte("package")
	for _, test := range []struct {
		name   string
		mutate func(*Candidate)
	}{
		{name: "asset traversal", mutate: func(c *Candidate) { c.Asset.Name = "../outside" }},
		{name: "invalid tag", mutate: func(c *Candidate) { c.Manifest.Version = "../outside" }},
		{name: "plain HTTP", mutate: func(c *Candidate) {
			c.Source.DownloadBaseURL = "http://github.com/qq85423296/yunqiao/releases/download"
		}},
		{name: "token query", mutate: func(c *Candidate) { c.Source.DownloadBaseURL += "?access_token=secret" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := downloadTestCandidate(payload)
			test.mutate(&candidate)
			transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{}}
			client := &Client{HTTP: &http.Client{Transport: transport}}
			if err := client.Download(context.Background(), candidate, filepath.Join(t.TempDir(), "out")); err == nil {
				t.Fatal("accepted unsafe download source")
			}
			if len(transport.requests) != 0 {
				t.Fatalf("unexpected request: %v", transport.requests)
			}
		})
	}
}

func TestDownloadRedirectRequiresHTTPSAndTrustedCDN(t *testing.T) {
	payload := []byte("release package")
	for _, test := range []struct {
		name      string
		location  string
		wantError bool
	}{
		{name: "GitHub CDN", location: "https://objects.githubusercontent.com/release-package"},
		{name: "GitHub release assets CDN", location: "https://release-assets.githubusercontent.com/release-package"},
		{name: "Gitee", location: "https://gitee.com/zhpjuyun/yunqiao/releases/download/attached"},
		{name: "plain HTTP", location: "http://objects.githubusercontent.com/release-package", wantError: true},
		{name: "untrusted CDN", location: "https://cdn.example.invalid/release-package", wantError: true},
		{name: "host suffix confusion", location: "https://github.com.attacker.invalid/release-package", wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := downloadTestCandidate(payload)
			initial := downloadTestURL(candidate)
			routes := map[string]coreTestResponse{
				initial: {status: http.StatusFound, headers: http.Header{"Location": []string{test.location}}},
			}
			if !test.wantError {
				routes[test.location] = coreTestResponse{body: payload}
			}
			transport := &coreTestTransport{t: t, routes: routes}
			client := &Client{HTTP: &http.Client{Transport: transport}}
			destination := filepath.Join(t.TempDir(), "package.tar.gz")
			err := client.Download(context.Background(), candidate, destination)
			if test.wantError {
				if err == nil {
					t.Fatal("accepted unsafe redirect")
				}
				if _, statErr := os.Lstat(destination); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("partial destination remains: %v", statErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Download: %v", err)
			}
			got, readErr := os.ReadFile(destination)
			if readErr != nil || !bytes.Equal(got, payload) {
				t.Fatalf("downloaded %q, %v", got, readErr)
			}
		})
	}
}

func TestDownloadDefaultTimeoutIsSixtySeconds(t *testing.T) {
	payload := []byte("package")
	candidate := downloadTestCandidate(payload)
	transport := downloadTestRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != downloadTestURL(candidate) {
			return nil, fmt.Errorf("unexpected URL %s", req.URL)
		}
		deadline, ok := req.Context().Deadline()
		if !ok {
			return nil, errors.New("request has no default timeout")
		}
		remaining := time.Until(deadline)
		if remaining < 59*time.Second || remaining > 61*time.Second {
			return nil, fmt.Errorf("timeout is %s, want about 60s", remaining)
		}
		return &http.Response{
			StatusCode: http.StatusOK, Status: "200 test", Header: make(http.Header),
			Body: io.NopCloser(strings.NewReader(string(payload))), ContentLength: int64(len(payload)), Request: req,
		}, nil
	})
	client := &Client{HTTP: &http.Client{Transport: transport}}
	if err := client.Download(context.Background(), candidate, filepath.Join(t.TempDir(), "out")); err != nil {
		t.Fatalf("Download: %v", err)
	}
}
