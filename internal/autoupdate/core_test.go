package autoupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

var (
	coreTestNow = time.Date(2026, 12, 4, 4, 0, 0, 0, time.UTC)
	coreTestKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
)

type coreTestResponse struct {
	status  int
	body    []byte
	headers http.Header
}

type coreTestTransport struct {
	t        *testing.T
	routes   map[string]coreTestResponse
	requests []string
}

func (s *coreTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.requests = append(s.requests, req.URL.String())
	if req.Method != http.MethodGet {
		return nil, fmt.Errorf("unexpected method %s", req.Method)
	}
	if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
		return nil, errors.New("update request must not carry credentials")
	}
	response, ok := s.routes[req.URL.String()]
	if !ok {
		return nil, fmt.Errorf("unexpected request: %s", req.URL)
	}
	status := response.status
	if status == 0 {
		status = http.StatusOK
	}
	header := response.headers
	if header == nil {
		header = make(http.Header)
	}
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d test", status),
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(response.body)),
		ContentLength: int64(len(response.body)),
		Request:       req,
	}, nil
}

func coreTestManifest(version string) Manifest {
	assets := []Asset{
		{Name: "yunqiao-manager-linux-amd64.tar.gz", Role: "manager", OS: "linux", Arch: "amd64"},
		{Name: "yunqiao-manager-linux-arm64.tar.gz", Role: "manager", OS: "linux", Arch: "arm64"},
		{Name: "yunqiao-connector-linux-amd64.tar.gz", Role: "connector", OS: "linux", Arch: "amd64"},
		{Name: "yunqiao-connector-linux-arm64.tar.gz", Role: "connector", OS: "linux", Arch: "arm64"},
		{Name: "yunqiao-connector-fnos-amd64.fpk", Role: "connector", OS: "fnos", Arch: "amd64"},
		{Name: "yunqiao-connector-fnos-arm64.fpk", Role: "connector", OS: "fnos", Arch: "arm64"},
	}
	for i := range assets {
		assets[i].SHA256 = strings.Repeat("a", 64)
		assets[i].Size = 1024
		assets[i].DataSchema = "schema-v1"
		assets[i].RollbackSafe = true
	}
	return Manifest{
		Schema:      1,
		App:         "yunqiao",
		Version:     version,
		ReleaseSeq:  100,
		Channel:     "stable",
		PublishedAt: coreTestNow.Add(-time.Hour),
		ExpiresAt:   coreTestNow.Add(24 * time.Hour),
		Commit:      strings.Repeat("b", 40),
		Assets:      assets,
	}
}

func coreTestSignedRaw(t *testing.T, raw []byte) []byte {
	t.Helper()
	if len(raw) > maxManifestBytes {
		t.Fatalf("test manifest is unexpectedly oversized: %d", len(raw))
	}
	return ed25519.Sign(coreTestKey, raw)
}

func coreTestSignedManifest(t *testing.T, manifest Manifest) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return raw, coreTestSignedRaw(t, raw)
}

func coreTestMetadata(tag string, draft, prerelease bool) []byte {
	return []byte(fmt.Sprintf(`{"tag_name":%q,"draft":%t,"prerelease":%t,"assets":[{"browser_download_url":"https://attacker.invalid/ignored"}],"extra":"ignored"}`, tag, draft, prerelease))
}

func coreTestAssetURL(source Source, tag, name string) string {
	return strings.TrimRight(source.DownloadBaseURL, "/") + "/" + tag + "/" + name
}

func coreTestRoutes(source Source, tag string, raw, sig []byte, routes map[string]coreTestResponse) {
	routes[source.LatestURL] = coreTestResponse{body: coreTestMetadata(tag, false, false)}
	routes[coreTestAssetURL(source, tag, "update-manifest.json")] = coreTestResponse{body: raw}
	routes[coreTestAssetURL(source, tag, "update-manifest.sig")] = coreTestResponse{body: sig}
}

func coreTestClient(transport http.RoundTripper) *Client {
	return &Client{
		HTTP:      &http.Client{Transport: transport},
		PublicKey: coreTestKey.Public().(ed25519.PublicKey),
		Sources:   DefaultSources(),
		Now:       func() time.Time { return coreTestNow },
	}
}

func TestCoreDefaultSourcesArePinnedAndGiteeFirst(t *testing.T) {
	sources := DefaultSources()
	if len(sources) != 2 {
		t.Fatalf("got %d sources, want 2", len(sources))
	}
	if sources[0].Name != "gitee" || sources[0].LatestURL != "https://gitee.com/api/v5/repos/zhpjuyun/yunqiao/releases/latest" || sources[0].DownloadBaseURL != "https://gitee.com/zhpjuyun/yunqiao/releases/download" {
		t.Fatalf("unexpected Gitee source: %+v", sources[0])
	}
	if sources[1].Name != "github" || sources[1].LatestURL != "https://api.github.com/repos/qq85423296/yunqiao/releases/latest" || sources[1].DownloadBaseURL != "https://github.com/qq85423296/yunqiao/releases/download" {
		t.Fatalf("unexpected GitHub source: %+v", sources[1])
	}
}

func TestCoreCheckFallsBackAfterSignatureTampering(t *testing.T) {
	manifest := coreTestManifest("v1.2.4")
	raw, sig := coreTestSignedManifest(t, manifest)
	badSig := bytes.Clone(sig)
	badSig[0] ^= 0xff
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], "v1.2.4", raw, badSig, routes)
	coreTestRoutes(sources[1], "v1.2.4", raw, sig, routes)
	transport := &coreTestTransport{t: t, routes: routes}

	candidate, err := coreTestClient(transport).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if candidate.Source.Name != "github" || candidate.Manifest.Version != "v1.2.4" || candidate.Asset.Name != "yunqiao-manager-linux-amd64.tar.gz" {
		t.Fatalf("unexpected candidate: %+v", candidate)
	}
	if !bytes.Equal(candidate.RawManifest, raw) || len(candidate.ManifestSHA256) != 64 || !bytes.Equal(candidate.Signature, sig) {
		t.Fatalf("candidate did not retain exact raw manifest, digest, and signature: %+v", candidate)
	}
}

func TestCoreCheckContinuesPastOlderPrimary(t *testing.T) {
	oldRaw, oldSig := coreTestSignedManifest(t, coreTestManifest("v1.2.3"))
	newManifest := coreTestManifest("v1.2.4")
	newManifest.ReleaseSeq = 101
	newRaw, newSig := coreTestSignedManifest(t, newManifest)
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], "v1.2.3", oldRaw, oldSig, routes)
	coreTestRoutes(sources[1], "v1.2.4", newRaw, newSig, routes)
	transport := &coreTestTransport{t: t, routes: routes}

	candidate, err := coreTestClient(transport).Check(context.Background(), "v1.2.3", "connector", "linux", "arm64")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if candidate.Source.Name != "github" || candidate.Manifest.Version != "v1.2.4" {
		t.Fatalf("unexpected candidate: %+v", candidate)
	}
}

func TestCoreCheckReturnsNoUpdateOnlyAfterCheckingFallback(t *testing.T) {
	oldRaw, oldSig := coreTestSignedManifest(t, coreTestManifest("v1.2.3"))
	olderManifest := coreTestManifest("v1.2.2")
	olderManifest.ReleaseSeq = 99
	olderRaw, olderSig := coreTestSignedManifest(t, olderManifest)
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], "v1.2.3", oldRaw, oldSig, routes)
	coreTestRoutes(sources[1], "v1.2.2", olderRaw, olderSig, routes)
	transport := &coreTestTransport{t: t, routes: routes}

	_, err := coreTestClient(transport).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("got %v, want ErrNoUpdate", err)
	}
	if len(transport.requests) != 6 {
		t.Fatalf("got %d requests, want both sources checked: %v", len(transport.requests), transport.requests)
	}
}

func TestCoreCheckRejectsDraftPrereleaseAndTagMismatch(t *testing.T) {
	for _, test := range []struct {
		name     string
		metadata []byte
		mutate   func(*Manifest)
	}{
		{name: "draft", metadata: coreTestMetadata("v1.2.4", true, false)},
		{name: "prerelease", metadata: coreTestMetadata("v1.2.4", false, true)},
		{name: "tag mismatch", metadata: coreTestMetadata("v1.2.4", false, false), mutate: func(m *Manifest) { m.Version = "v1.2.5" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			manifest := coreTestManifest("v1.2.4")
			if test.mutate != nil {
				test.mutate(&manifest)
			}
			raw, sig := coreTestSignedManifest(t, manifest)
			source := DefaultSources()[0]
			routes := map[string]coreTestResponse{
				source.LatestURL: {body: test.metadata},
				coreTestAssetURL(source, "v1.2.4", "update-manifest.json"): {body: raw},
				coreTestAssetURL(source, "v1.2.4", "update-manifest.sig"):  {body: sig},
			}
			transport := &coreTestTransport{t: t, routes: routes}
			client := coreTestClient(transport)
			client.Sources = []Source{source}
			_, err := client.Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
			if err == nil || errors.Is(err, ErrNoUpdate) {
				t.Fatalf("got %v, want source failure", err)
			}
		})
	}
}

func TestCoreCheckWrongPlatformDoesNotSelectAnotherAsset(t *testing.T) {
	raw, sig := coreTestSignedManifest(t, coreTestManifest("v1.2.4"))
	routes := make(map[string]coreTestResponse)
	coreTestRoutes(DefaultSources()[0], "v1.2.4", raw, sig, routes)
	transport := &coreTestTransport{t: t, routes: routes}
	client := coreTestClient(transport)
	client.Sources = DefaultSources()[:1]

	_, err := client.Check(context.Background(), "v1.2.3", "manager", "linux", "s390x")
	if err == nil || errors.Is(err, ErrNoUpdate) {
		t.Fatalf("got %v, want platform error", err)
	}
}

func TestCoreCheckFallsBackWhenMetadataExceedsLimit(t *testing.T) {
	raw, sig := coreTestSignedManifest(t, coreTestManifest("v1.2.4"))
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	routes[sources[0].LatestURL] = coreTestResponse{body: bytes.Repeat([]byte{' '}, maxMetadataBytes+1)}
	coreTestRoutes(sources[1], "v1.2.4", raw, sig, routes)
	transport := &coreTestTransport{t: t, routes: routes}

	candidate, err := coreTestClient(transport).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if candidate.Source.Name != "github" {
		t.Fatalf("unexpected source: %+v", candidate.Source)
	}
}

func TestCoreCheckRejectsInvalidCurrentVersionBeforeNetwork(t *testing.T) {
	transport := &coreTestTransport{t: t, routes: map[string]coreTestResponse{}}
	_, err := coreTestClient(transport).Check(context.Background(), "1.2.3", "manager", "linux", "amd64")
	if err == nil {
		t.Fatal("expected invalid current version error")
	}
	if len(transport.requests) != 0 {
		t.Fatalf("unexpected requests: %v", transport.requests)
	}
}
