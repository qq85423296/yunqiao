package autoupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxManifestBytes   = 128 << 10
	maxMetadataBytes   = 1 << 20
	maxAssetBytes      = int64(512 << 20)
	maxArchiveBytes    = int64(1 << 30)
	maxArchiveEntries  = 10000
	defaultHTTPTimeout = 60 * time.Second
)

var (
	ErrNoUpdate        = errors.New("autoupdate: no newer release")
	ErrReleaseConflict = errors.New("autoupdate: signed release conflict")
)

// Source contains only fixed repository endpoints. Manifest and metadata URLs
// for individual assets are never accepted from remote JSON.
type Source struct {
	Name            string
	LatestURL       string
	DownloadBaseURL string
}

// Candidate retains the exact signed bytes so a supervisor can persist a
// release_seq high-water mark and audit the digest without re-marshalling JSON.
type Candidate struct {
	Manifest       Manifest
	Asset          Asset
	Source         Source
	Mirrors        []Source
	RawManifest    []byte
	ManifestSHA256 string
	Signature      []byte
}

// Client permits fully offline HTTP tests through an injected RoundTripper.
type Client struct {
	HTTP      *http.Client
	PublicKey ed25519.PublicKey
	Sources   []Source
	Now       func() time.Time
}

// DefaultSources returns Gitee first, followed by GitHub.
func DefaultSources() []Source {
	return []Source{
		{
			Name:            "gitee",
			LatestURL:       "https://gitee.com/api/v5/repos/zhpjuyun/yunqiao/releases/latest",
			DownloadBaseURL: "https://gitee.com/zhpjuyun/yunqiao/releases/download",
		},
		{
			Name:            "github",
			LatestURL:       "https://api.github.com/repos/qq85423296/yunqiao/releases/latest",
			DownloadBaseURL: "https://github.com/qq85423296/yunqiao/releases/download",
		},
	}
}

type observedRelease struct {
	manifest  Manifest
	raw       []byte
	signature []byte
	digest    string
	source    Source
}

// Check applies the current-version gate only after Discover has retained and
// checked the highest signed release sequence across every reachable source.
func (c *Client) Check(ctx context.Context, current, role, goos, arch string) (Candidate, error) {
	var zero Candidate
	if _, err := parseVersion(current); err != nil {
		return zero, fmt.Errorf("invalid current version: %w", err)
	}
	candidate, err := c.Discover(ctx, role, goos, arch)
	if err != nil {
		return zero, err
	}
	comparison, err := CompareVersions(candidate.Manifest.Version, current)
	if err != nil {
		return zero, err
	}
	if comparison <= 0 {
		return zero, ErrNoUpdate
	}
	return candidate, nil
}

// Discover returns the highest signed release_seq without filtering same or
// older semantic versions. Supervisors use RawManifest, ManifestSHA256 and
// Signature for persistent high-water and same-tag replacement checks.
func (c *Client) Discover(ctx context.Context, role, goos, arch string) (Candidate, error) {
	var zero Candidate
	if len(c.PublicKey) != ed25519.PublicKeySize {
		return zero, fmt.Errorf("invalid Ed25519 public key length %d", len(c.PublicKey))
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	sources := c.Sources
	if len(sources) == 0 {
		sources = DefaultSources()
	}
	httpClient := c.updateHTTPClient()
	observed := make([]observedRelease, 0, len(sources))
	failures := make([]error, 0)

	for _, source := range sources {
		manifest, raw, signature, err := c.checkSource(ctx, httpClient, source, now)
		if err != nil {
			failures = append(failures, fmt.Errorf("source %q: %w", source.Name, err))
			continue
		}
		digestBytes := sha256.Sum256(raw)
		digest := hex.EncodeToString(digestBytes[:])
		for _, previous := range observed {
			if previous.digest != digest && (previous.manifest.ReleaseSeq == manifest.ReleaseSeq || previous.manifest.Version == manifest.Version) {
				return zero, fmt.Errorf("%w: source %q and %q have same release_seq or tag with different manifest digests", ErrReleaseConflict, previous.source.Name, source.Name)
			}
		}
		observed = append(observed, observedRelease{
			manifest:  manifest,
			raw:       bytes.Clone(raw),
			signature: bytes.Clone(signature),
			digest:    digest,
			source:    source,
		})
	}

	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if len(observed) == 0 {
		if len(failures) == 0 {
			return zero, fmt.Errorf("no update sources configured")
		}
		return zero, errors.Join(failures...)
	}

	best := 0
	for i := 1; i < len(observed); i++ {
		if observed[i].manifest.ReleaseSeq > observed[best].manifest.ReleaseSeq {
			best = i
		}
	}
	selected := observed[best]
	asset, err := selected.manifest.Select(role, goos, arch)
	if err != nil {
		return zero, fmt.Errorf("selected release_seq %d from %q: %w", selected.manifest.ReleaseSeq, selected.source.Name, err)
	}
	var mirrors []Source
	for index, release := range observed {
		if index != best && release.digest == selected.digest && release.source != selected.source {
			mirrors = append(mirrors, release.source)
		}
	}
	return Candidate{
		Manifest:       selected.manifest,
		Asset:          asset,
		Source:         selected.source,
		Mirrors:        mirrors,
		RawManifest:    bytes.Clone(selected.raw),
		ManifestSHA256: selected.digest,
		Signature:      bytes.Clone(selected.signature),
	}, nil
}

type releaseMetadata struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

func (c *Client) checkSource(ctx context.Context, httpClient *http.Client, source Source, now time.Time) (Manifest, []byte, []byte, error) {
	var zero Manifest
	if err := validateFixedURL(source.LatestURL); err != nil {
		return zero, nil, nil, fmt.Errorf("latest metadata URL: %w", err)
	}
	metadataBody, err := fetchLimited(ctx, httpClient, source.LatestURL, maxMetadataBytes)
	if err != nil {
		return zero, nil, nil, fmt.Errorf("fetch latest metadata: %w", err)
	}
	var metadata releaseMetadata
	decoder := json.NewDecoder(bytes.NewReader(metadataBody))
	if err := decoder.Decode(&metadata); err != nil {
		return zero, nil, nil, fmt.Errorf("decode latest metadata: %w", err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return zero, nil, nil, fmt.Errorf("latest metadata: %w", err)
	}
	if metadata.Draft || metadata.Prerelease {
		return zero, nil, nil, fmt.Errorf("latest release is a draft or prerelease")
	}
	if _, err := parseVersion(metadata.TagName); err != nil {
		return zero, nil, nil, fmt.Errorf("latest release tag: %w", err)
	}
	manifestURL, err := fixedReleaseURL(source.DownloadBaseURL, metadata.TagName, "update-manifest.json")
	if err != nil {
		return zero, nil, nil, err
	}
	signatureURL, err := fixedReleaseURL(source.DownloadBaseURL, metadata.TagName, "update-manifest.sig")
	if err != nil {
		return zero, nil, nil, err
	}
	raw, err := fetchLimited(ctx, httpClient, manifestURL, maxManifestBytes)
	if err != nil {
		return zero, nil, nil, fmt.Errorf("fetch signed manifest: %w", err)
	}
	signature, err := fetchLimited(ctx, httpClient, signatureURL, ed25519.SignatureSize)
	if err != nil {
		return zero, nil, nil, fmt.Errorf("fetch detached signature: %w", err)
	}
	manifest, err := VerifyManifest(raw, signature, c.PublicKey, now)
	if err != nil {
		return zero, nil, nil, err
	}
	if manifest.Version != metadata.TagName {
		return zero, nil, nil, fmt.Errorf("manifest version %q does not match release tag %q", manifest.Version, metadata.TagName)
	}
	return manifest, raw, signature, nil
}

func (c *Client) updateHTTPClient() *http.Client {
	var client http.Client
	if c.HTTP != nil {
		client = *c.HTTP
	}
	if client.Timeout <= 0 {
		client.Timeout = defaultHTTPTimeout
	}
	// Credentials and caller redirect policy must not weaken update policy.
	client.Jar = nil
	client.CheckRedirect = validateUpdateRedirect
	return &client
}

func validateUpdateRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return fmt.Errorf("update redirect must use HTTPS without userinfo")
	}
	host := strings.ToLower(req.URL.Hostname())
	if _, allowed := trustedRedirectHosts[host]; !allowed {
		return fmt.Errorf("update redirect host %q is not in the GitHub/Gitee CDN allowlist", host)
	}
	if port := req.URL.Port(); port != "" && port != "443" {
		return fmt.Errorf("update redirect port %q is not allowed", port)
	}
	req.Header.Del("Authorization")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Cookie")
	return nil
}

var trustedRedirectHosts = map[string]struct{}{
	"github.com":                           {},
	"api.github.com":                       {},
	"objects.githubusercontent.com":        {},
	"release-assets.githubusercontent.com": {},
	"gitee.com":                            {},
}

func validateFixedURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("URL must use HTTPS without userinfo")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return fmt.Errorf("fixed update URL must not contain a query or fragment")
	}
	return nil
}

func fixedReleaseURL(base, tag, name string) (string, error) {
	if err := validateFixedURL(base); err != nil {
		return "", fmt.Errorf("download base URL: %w", err)
	}
	if _, err := parseVersion(tag); err != nil {
		return "", fmt.Errorf("invalid release tag: %w", err)
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\\`) {
		return "", fmt.Errorf("unsafe fixed release filename %q", name)
	}
	parsed, _ := url.Parse(strings.TrimRight(base, "/"))
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/" + tag + "/" + name
	parsed.RawPath = ""
	return parsed.String(), nil
}

func fetchLimited(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, application/octet-stream")
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("HTTP status %s", response.Status)
	}
	if response.ContentLength > limit {
		response.Body.Close()
		return nil, fmt.Errorf("response size %d exceeds %d bytes", response.ContentLength, limit)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
	closeErr := response.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return body, nil
}
